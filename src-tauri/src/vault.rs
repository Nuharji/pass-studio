//! The vault: entries (logins, notes) kept in one encrypted file (`.pstudio`).
//!
//! File: a small JSON header in plain text (format, version, key derivation with its salt, nonce) and the entries as
//! one encrypted block. The key comes from the master password with Argon2id (64 MiB, 3 passes); the entries are
//! encrypted with XChaCha20-Poly1305, the header is bound to them as associated data (changing a single byte of the
//! header or the block makes opening fail). Every save uses a fresh random nonce. Nothing in the file says how many
//! entries there are or what they are called.
//!
//! Two computers (the file in iCloud Drive / OneDrive / Dropbox): before saving, a file that changed on disk since it
//! was read is merged in — per entry the newer change wins, deletions are kept as tombstones for that.
//!
//! The master password is never stored. Without it the vault cannot be opened — there is no way back.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

pub const EXT: &str = "pstudio";
const FORMAT: &str = "pass-studio-vault";
const VERSION: u32 = 1;

/// Argon2id costs: memory in KiB, passes, lanes. The stored values are used to open a file (so they can grow later).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub struct Kdf {
    pub m: u32,
    pub t: u32,
    pub p: u32,
}
pub const KDF: Kdf = Kdf { m: 64 * 1024, t: 3, p: 1 };

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Header {
    format: String,
    version: u32,
    kdf: String,
    m: u32,
    t: u32,
    p: u32,
    salt: String,
    cipher: String,
    nonce: String,
    data: String,
}

impl Header {
    /// What the encryption binds: everything but the block itself.
    fn aad(&self) -> Vec<u8> {
        format!("{}|{}|{}|{}|{}|{}|{}|{}|{}", self.format, self.version, self.kdf, self.m, self.t, self.p, self.salt, self.cipher, self.nonce).into_bytes()
    }
}

/// The authenticator part of an entry (TOTP, RFC 6238).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Otp {
    /// Base32, upper case, without spaces or padding.
    pub secret: String,
    #[serde(default = "six")]
    pub digits: u32,
    #[serde(default = "thirty")]
    pub period: u64,
    /// SHA1, SHA256 or SHA512.
    #[serde(default = "sha1")]
    pub algo: String,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub label: String,
}
fn six() -> u32 { 6 }
fn thirty() -> u64 { 30 }
fn sha1() -> String { "SHA1".into() }

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct OldPass {
    pub pass: String,
    pub until: i64,
}

/// A file kept in an entry (a recovery key, a scan, a certificate …) — encrypted with the rest of the vault.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Attachment {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub added: i64,
    /// The content, base64. Left out when the window gets the entry (it asks for one file when it is saved).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub data: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Limits: the whole vault is encrypted (and synced) as one block on every save.
pub const MAX_FILE: u64 = 10 * 1024 * 1024;
pub const MAX_FILES: u64 = 50 * 1024 * 1024;

impl Entry {
    /// The entry for the window: the files without their content.
    pub fn without_data(&self) -> Entry {
        let mut e = self.clone();
        for f in &mut e.files { f.data.zeroize(); }
        e
    }
}

/// A backup (recovery) code a site gave for when the authenticator is lost. Each works once: `used` marks it spent.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct BackupCode {
    pub code: String,
    /// When it was used (ms), 0 = still unused.
    #[serde(default)]
    pub used: i64,
}

/// The backup codes in a pasted text: one per line (or separated by commas, semicolons, tabs or wide spaces, as
/// sites show them in columns). Headings ending in ":" and numbering like "1." or "-" in front are dropped, doubles
/// are left out. A code that was already there keeps its "used" mark.
pub fn parse_backup(text: &str, old: &[BackupCode]) -> Vec<BackupCode> {
    let mut out: Vec<BackupCode> = Vec::new();
    for line in text.lines() {
        let line = line.replace(['\t', ',', ';', '|'], "  ");
        for part in line.split("  ") {
            let mut c = part.trim();
            // "1." / "2)" / "-" / "•" in front of a code.
            if let Some((n, rest)) = c.split_once(['.', ')']) {
                if !n.is_empty() && n.len() <= 2 && n.chars().all(|ch| ch.is_ascii_digit()) && rest.starts_with(' ') { c = rest.trim(); }
            }
            c = c.trim_start_matches(['-', '*', '•', '·']).trim();
            // A heading like "Your backup codes:" is no code.
            if c.is_empty() || c.ends_with(':') || out.iter().any(|b| b.code == c) { continue; }
            let used = old.iter().find(|b| b.code == c).map(|b| b.used).unwrap_or(0);
            out.push(BackupCode { code: c.to_string(), used });
        }
    }
    out
}

/// One entry. Unknown fields (from a newer version) are kept as they are.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Entry {
    pub id: String,
    /// "login" or "note".
    #[serde(default = "login")]
    pub kind: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub pass: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub folder: String,
    #[serde(default)]
    pub fav: bool,
    /// Where this login's passkey is kept ("iPhone · iCloud Keychain", "YubiKey 5C" …); empty = none. Pass Studio
    /// keeps no passkey itself (the private key stays in the device / the system), only the note where it is.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub passkey: String,
    #[serde(default)]
    pub otp: Option<Otp>,
    #[serde(default)]
    pub history: Vec<OldPass>,
    /// Backup codes for the second factor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup: Vec<BackupCode>,
    /// The entry's own Auto-Type sequence (autotype.rs); empty = the default.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub autotype: String,
    /// Attached files. Only `attach` / `detach` change them: what the window sends back is ignored.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<Attachment>,
    #[serde(default)]
    pub created: i64,
    #[serde(default)]
    pub updated: i64,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
fn login() -> String { "login".into() }

impl Entry {
    /// Overwrites the secrets in memory (when the vault is locked).
    pub fn wipe(&mut self) {
        self.pass.zeroize();
        self.notes.zeroize();
        if let Some(o) = self.otp.as_mut() { o.secret.zeroize(); }
        for h in &mut self.history { h.pass.zeroize(); }
        for f in &mut self.files { f.data.zeroize(); }
        for b in &mut self.backup { b.code.zeroize(); }
    }

    /// How many backup codes are still unused.
    pub fn backup_left(&self) -> usize { self.backup.iter().filter(|b| b.used == 0).count() }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Tombstone {
    pub id: String,
    pub at: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Vault {
    #[serde(default)]
    pub entries: Vec<Entry>,
    #[serde(default)]
    pub deleted: Vec<Tombstone>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("the system has no random numbers");
    b
}

pub fn new_id() -> String {
    random::<12>().iter().map(|b| format!("{b:02x}")).collect()
}

fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}
fn unb64(s: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(s).map_err(|_| "the vault file is damaged".to_string())
}

pub type Key = Zeroizing<[u8; 32]>;

pub fn derive(password: &str, salt: &[u8], kdf: Kdf) -> Result<Key, String> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(kdf.m, kdf.t, kdf.p, Some(32)).map_err(|e| e.to_string())?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(password.as_bytes(), salt, key.as_mut()).map_err(|e| e.to_string())?;
    Ok(key)
}

/// An open vault: where it lives, its key and salt (kept to save again without the password), and its content.
pub struct Open {
    pub path: PathBuf,
    pub key: Key,
    pub salt: Vec<u8>,
    pub kdf: Kdf,
    pub vault: Vault,
    /// The file as it was last read or written (to notice changes from another computer).
    pub seen: Option<Vec<u8>>,
    pub backed_up: bool,
}

/// Errors that the window turns into its own texts.
pub const WRONG: &str = "wrong-password";
pub const NOT_VAULT: &str = "not-a-vault";

fn parse_header(bytes: &[u8]) -> Result<Header, String> {
    let h: Header = serde_json::from_slice(bytes).map_err(|_| NOT_VAULT.to_string())?;
    if h.format != FORMAT { return Err(NOT_VAULT.into()); }
    if h.version > VERSION { return Err(format!("This vault was made by a newer Pass Studio (format {}). Please update.", h.version)); }
    if h.kdf != "argon2id" || h.cipher != "xchacha20poly1305" { return Err(NOT_VAULT.into()); }
    // Costs from the file decide how much memory opening takes: refuse absurd ones (a crafted file).
    if h.m < 8 * 1024 || h.m > 2 * 1024 * 1024 || h.t == 0 || h.t > 64 || h.p == 0 || h.p > 16 { return Err(NOT_VAULT.into()); }
    Ok(h)
}

/// Is this file a vault at all (without the password)?
pub fn is_vault(path: &Path) -> bool {
    std::fs::read(path).ok().is_some_and(|b| parse_header(&b).is_ok())
}

/// Format version and key settings of a vault file (from the plain header; nothing is decrypted).
pub fn info(path: &Path) -> Option<(u32, Kdf)> {
    let h = parse_header(&std::fs::read(path).ok()?).ok()?;
    Some((h.version, Kdf { m: h.m, t: h.t, p: h.p }))
}

fn decrypt(bytes: &[u8], key: &[u8; 32]) -> Result<(Vault, Header), String> {
    let h = parse_header(bytes)?;
    let nonce = unb64(&h.nonce)?;
    if nonce.len() != 24 { return Err(NOT_VAULT.into()); }
    let data = unb64(&h.data)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|e| e.to_string())?;
    let aad = h.aad();
    let plain = Zeroizing::new(cipher.decrypt(XNonce::from_slice(&nonce), Payload { msg: &data, aad: &aad }).map_err(|_| WRONG.to_string())?);
    let vault: Vault = serde_json::from_slice(&plain).map_err(|_| "the vault file is damaged".to_string())?;
    Ok((vault, h))
}

fn encrypt(vault: &Vault, key: &[u8; 32], salt: &[u8], kdf: Kdf) -> Result<Vec<u8>, String> {
    let nonce = random::<24>();
    let mut h = Header {
        format: FORMAT.into(), version: VERSION, kdf: "argon2id".into(), m: kdf.m, t: kdf.t, p: kdf.p,
        salt: b64(salt), cipher: "xchacha20poly1305".into(), nonce: b64(&nonce), data: String::new(),
    };
    let plain = Zeroizing::new(serde_json::to_vec(vault).map_err(|e| e.to_string())?);
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|e| e.to_string())?;
    let aad = h.aad();
    let data = cipher.encrypt(XNonce::from_slice(&nonce), Payload { msg: &plain, aad: &aad }).map_err(|_| "encryption failed".to_string())?;
    h.data = b64(&data);
    serde_json::to_vec_pretty(&h).map_err(|e| e.to_string())
}

/// Opens a vault file with the master password.
pub fn unlock(path: &Path, password: &str) -> Result<Open, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let h = parse_header(&bytes)?;
    let salt = unb64(&h.salt)?;
    let kdf = Kdf { m: h.m, t: h.t, p: h.p };
    let key = derive(password, &salt, kdf)?;
    let (vault, _) = decrypt(&bytes, &key)?;
    Ok(Open { path: path.to_path_buf(), key, salt, kdf, vault, seen: Some(bytes), backed_up: false })
}

/// A new, empty vault (not written yet — `save` does that). An existing file is never replaced.
pub fn create(path: &Path, password: &str, kdf: Kdf) -> Result<Open, String> {
    if path.exists() { return Err(format!("{}: there is a file already", path.display())); }
    let salt = random::<16>().to_vec();
    let key = derive(password, &salt, kdf)?;
    Ok(Open { path: path.to_path_buf(), key, salt, kdf, vault: Vault::default(), seen: None, backed_up: true })
}

/// Joins what is on disk (another computer) into ours: per entry the later change wins; deletions win over older
/// changes. Tombstones older than a year are dropped.
pub fn merge(ours: &mut Vault, theirs: Vault) {
    let mut deleted = std::mem::take(&mut ours.deleted);
    for t in theirs.deleted {
        match deleted.iter_mut().find(|d| d.id == t.id) {
            Some(d) => d.at = d.at.max(t.at),
            None => deleted.push(t),
        }
    }
    let mut theirs_entries = theirs.entries;
    for e in theirs_entries.drain(..) {
        match ours.entries.iter_mut().find(|x| x.id == e.id) {
            Some(x) => if e.updated > x.updated { *x = e; },
            None => ours.entries.push(e),
        }
    }
    ours.entries.retain(|e| !deleted.iter().any(|d| d.id == e.id && d.at >= e.updated));
    let year_ago = now() - 365 * 24 * 3600 * 1000;
    deleted.retain(|d| d.at > year_ago);
    ours.deleted = deleted;
    for (k, v) in theirs.extra { ours.extra.entry(k).or_insert(v); }
}

impl Drop for Open {
    fn drop(&mut self) {
        for e in &mut self.vault.entries { e.wipe(); }
    }
}

impl Open {
    /// Writes the vault (merging a newer file from another computer first). Written next to it, then moved over:
    /// a crash never leaves half a vault. The first save of a session keeps the old file as `<name>.bak`.
    /// Returns how many entries came from the other computer.
    pub fn save(&mut self) -> Result<usize, String> {
        let mut merged = 0;
        if let Ok(disk) = std::fs::read(&self.path) {
            if self.seen.as_deref() != Some(&disk[..]) {
                let (theirs, h) = decrypt(&disk, &self.key).map_err(|e| if e == WRONG { "changed-elsewhere".to_string() } else { e })?;
                if unb64(&h.salt)? != self.salt { return Err("changed-elsewhere".into()); }
                let before = self.vault.entries.len();
                merge(&mut self.vault, theirs);
                merged = self.vault.entries.len().saturating_sub(before);
            }
            if !self.backed_up {
                let _ = std::fs::write(self.path.with_extension(format!("{EXT}.bak")), &disk);
                self.backed_up = true;
            }
        }
        let bytes = encrypt(&self.vault, &self.key, &self.salt, self.kdf)?;
        if let Some(dir) = self.path.parent() { std::fs::create_dir_all(dir).map_err(|e| e.to_string())?; }
        let tmp = self.path.with_extension(format!("{EXT}.part"));
        std::fs::write(&tmp, &bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        self.seen = Some(bytes);
        Ok(merged)
    }

    /// Reads changes another computer made, without saving.
    pub fn reload(&mut self) -> Result<bool, String> {
        let Ok(disk) = std::fs::read(&self.path) else { return Ok(false) };
        if self.seen.as_deref() == Some(&disk[..]) { return Ok(false); }
        let (theirs, h) = decrypt(&disk, &self.key).map_err(|e| if e == WRONG { "changed-elsewhere".to_string() } else { e })?;
        if unb64(&h.salt)? != self.salt { return Err("changed-elsewhere".into()); }
        let before = serde_json::to_string(&self.vault).unwrap_or_default();
        merge(&mut self.vault, theirs);
        self.seen = Some(disk);
        Ok(serde_json::to_string(&self.vault).unwrap_or_default() != before)
    }

    /// A new master password: new salt and key; the file is written right away.
    pub fn change_password(&mut self, password: &str) -> Result<(), String> {
        let salt = random::<16>().to_vec();
        let key = derive(password, &salt, KDF)?;
        // What is on disk must be in first (it can't be read with the new key afterwards).
        let _ = self.reload()?;
        self.salt = salt;
        self.key = key;
        self.kdf = KDF;
        let bytes = encrypt(&self.vault, &self.key, &self.salt, self.kdf)?;
        let tmp = self.path.with_extension(format!("{EXT}.part"));
        std::fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string())?;
        self.seen = Some(bytes);
        Ok(())
    }

    pub fn find(&self, id: &str) -> Option<&Entry> { self.vault.entries.iter().find(|e| e.id == id) }

    /// Adds or replaces an entry. A changed password goes into the history (the last 10).
    pub fn put(&mut self, mut e: Entry) -> String {
        let t = now();
        if e.id.is_empty() { e.id = new_id(); }
        e.updated = t;
        if e.kind != "note" { e.kind = "login".into(); }
        match self.vault.entries.iter_mut().find(|x| x.id == e.id) {
            Some(x) => {
                e.created = x.created;
                e.history = std::mem::take(&mut x.history);
                e.files = std::mem::take(&mut x.files);
                if !x.pass.is_empty() && x.pass != e.pass {
                    e.history.insert(0, OldPass { pass: x.pass.clone(), until: t });
                    e.history.truncate(10);
                }
                *x = e.clone();
            }
            None => { e.created = t; self.vault.entries.push(e.clone()); }
        }
        e.id.clone()
    }

    /// Adds a file to an entry. Errors: "gone", "file-too-big" (over 10 MiB), "files-too-big" (all files over 50 MiB).
    pub fn attach(&mut self, id: &str, name: &str, bytes: &[u8]) -> Result<String, String> {
        let size = bytes.len() as u64;
        if size > MAX_FILE { return Err("file-too-big".into()); }
        let total: u64 = self.vault.entries.iter().flat_map(|e| &e.files).map(|f| f.size).sum();
        if total + size > MAX_FILES { return Err("files-too-big".into()); }
        let e = self.vault.entries.iter_mut().find(|e| e.id == id).ok_or("gone")?;
        let name = Path::new(name).file_name().map(|n| n.to_string_lossy().into_owned()).filter(|n| !n.trim().is_empty()).unwrap_or_else(|| "file".into());
        let fid = new_id();
        e.files.push(Attachment { id: fid.clone(), name, size, added: now(), data: b64(bytes), extra: Map::new() });
        e.updated = now();
        Ok(fid)
    }

    /// Removes a file from an entry.
    pub fn detach(&mut self, id: &str, file: &str) -> bool {
        let Some(e) = self.vault.entries.iter_mut().find(|e| e.id == id) else { return false };
        let Some(k) = e.files.iter().position(|f| f.id == file) else { return false };
        let mut f = e.files.remove(k);
        f.data.zeroize();
        e.updated = now();
        true
    }

    /// A file's name and content.
    pub fn file(&self, id: &str, file: &str) -> Result<(String, Zeroizing<Vec<u8>>), String> {
        let f = self.find(id).ok_or("gone")?.files.iter().find(|f| f.id == file).ok_or("gone")?;
        Ok((f.name.clone(), Zeroizing::new(unb64(&f.data)?)))
    }

    pub fn remove(&mut self, id: &str) -> bool {
        let n = self.vault.entries.len();
        self.vault.entries.retain(|e| e.id != id);
        if self.vault.entries.len() == n { return false; }
        self.vault.deleted.retain(|d| d.id != id);
        self.vault.deleted.push(Tombstone { id: id.into(), at: now() });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Small costs: the tests don't need to be slow.
    const FAST: Kdf = Kdf { m: 8 * 1024, t: 1, p: 1 };

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pass-studio-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    fn entry(title: &str, pass: &str) -> Entry { Entry { title: title.into(), pass: pass.into(), ..Default::default() } }

    #[test]
    fn create_save_unlock_and_wrong_password() {
        let d = dir("roundtrip");
        let p = d.join("Tresor.pstudio");
        let mut v = create(&p, "richtig horse battery", FAST).unwrap();
        let id = v.put(entry("Mail", "geheim123"));
        v.save().unwrap();
        let bytes = std::fs::read_to_string(&p).unwrap();
        assert!(!bytes.contains("geheim123") && !bytes.contains("Mail"), "nothing readable in the file");
        assert!(is_vault(&p));
        let o = unlock(&p, "richtig horse battery").unwrap();
        assert_eq!(o.find(&id).unwrap().pass, "geheim123");
        assert_eq!(unlock(&p, "falsch").err().unwrap(), WRONG);
        assert!(create(&p, "x", FAST).is_err(), "never replaces a file");
        // Every save has a new nonce: the same content gives a different file.
        let mut o = o;
        o.save().unwrap();
        assert_ne!(std::fs::read_to_string(&p).unwrap(), bytes);
        assert!(p.with_extension("pstudio.bak").is_file(), "first save keeps a backup");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn tampering_is_noticed() {
        let d = dir("tamper");
        let p = d.join("v.pstudio");
        let mut v = create(&p, "pw", FAST).unwrap();
        v.put(entry("A", "1"));
        v.save().unwrap();
        let mut h: Header = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        h.t = 2;   // a changed header
        std::fs::write(&p, serde_json::to_vec(&h).unwrap()).unwrap();
        assert!(unlock(&p, "pw").is_err());
        let txt = std::fs::read_to_string(d.join("v.pstudio")).unwrap().replace("\"t\": 2", "\"t\": 1");
        let mut h: Header = serde_json::from_str(&txt).unwrap();
        let mut data = unb64(&h.data).unwrap();
        data[3] ^= 1;   // a changed block
        h.data = b64(&data);
        std::fs::write(&p, serde_json::to_vec(&h).unwrap()).unwrap();
        assert_eq!(unlock(&p, "pw").err().unwrap(), WRONG);
        std::fs::write(&p, b"{\"hello\": 1}").unwrap();
        assert_eq!(unlock(&p, "pw").err().unwrap(), NOT_VAULT);
        assert!(!is_vault(&p));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn history_and_delete() {
        let d = dir("hist");
        let mut v = create(&d.join("v.pstudio"), "pw", FAST).unwrap();
        let id = v.put(entry("A", "eins"));
        let mut e = v.find(&id).unwrap().clone();
        e.pass = "zwei".into();
        v.put(e.clone());
        v.put(e);
        let e = v.find(&id).unwrap();
        assert_eq!(e.pass, "zwei");
        assert_eq!(e.history.len(), 1, "only real changes go into the history");
        assert_eq!(e.history[0].pass, "eins");
        assert!(v.remove(&id));
        assert!(!v.remove(&id));
        assert_eq!(v.vault.deleted.len(), 1);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn two_computers_merge() {
        let d = dir("merge");
        let p = d.join("v.pstudio");
        let mut a = create(&p, "pw", FAST).unwrap();
        let keep = a.put(entry("Bleibt", "1"));
        let gone = a.put(entry("Weg", "2"));
        a.save().unwrap();
        // Computer B opens the same file, deletes one entry and adds one.
        let mut b = unlock(&p, "pw").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        b.remove(&gone);
        let new_b = b.put(entry("Von B", "3"));
        b.save().unwrap();
        // Computer A (still open with the old state) changes an entry and saves: B's work stays.
        std::thread::sleep(std::time::Duration::from_millis(5));
        let mut e = a.find(&keep).unwrap().clone();
        e.pass = "neu".into();
        a.put(e);
        let merged = a.save().unwrap();
        assert_eq!(merged, 0, "one added, one deleted");
        let c = unlock(&p, "pw").unwrap();
        let titles: Vec<&str> = c.vault.entries.iter().map(|e| e.title.as_str()).collect();
        assert!(titles.contains(&"Bleibt") && titles.contains(&"Von B") && !titles.contains(&"Weg"), "{titles:?}");
        assert_eq!(c.find(&keep).unwrap().pass, "neu");
        assert!(c.find(&new_b).is_some());
        // A new master password on B: A can no longer write over it.
        let mut b = unlock(&p, "pw").unwrap();
        b.change_password("neues pw").unwrap();
        a.put(entry("X", "x"));
        assert_eq!(a.save().err().unwrap(), "changed-elsewhere");
        assert!(unlock(&p, "neues pw").is_ok());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn attachments() {
        let d = dir("files");
        let p = d.join("v.pstudio");
        let mut v = create(&p, "pw", FAST).unwrap();
        let id = v.put(entry("Bank", "1"));
        let content = b"Wiederherstellungsschluessel 1234-5678".to_vec();
        let fid = v.attach(&id, "/Users/x/Schlüssel.txt", &content).unwrap();
        assert_eq!(v.attach("nope", "a", b"x").err().unwrap(), "gone");
        assert_eq!(v.attach(&id, "big", &vec![0; MAX_FILE as usize + 1]).err().unwrap(), "file-too-big");
        v.save().unwrap();
        assert!(!std::fs::read_to_string(&p).unwrap().contains("Schl"), "names are encrypted too");
        let mut o = unlock(&p, "pw").unwrap();
        let (name, bytes) = o.file(&id, &fid).unwrap();
        assert_eq!((name.as_str(), &bytes[..]), ("Schlüssel.txt", &content[..]));
        // The window gets no content, and what it sends back doesn't change the files.
        let e = o.find(&id).unwrap().without_data();
        assert_eq!(e.files.len(), 1);
        assert!(e.files[0].data.is_empty() && e.files[0].size == content.len() as u64);
        let mut back = e.clone();
        back.files.clear();
        back.title = "Bank 2".into();
        o.put(back);
        assert_eq!(o.file(&id, &fid).unwrap().1.len(), content.len());
        assert!(o.detach(&id, &fid));
        assert!(!o.detach(&id, &fid));
        assert!(o.find(&id).unwrap().files.is_empty());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn backup_codes() {
        let text = "Your backup codes:\n1. 1234 5678    2. 8765 4321\n- abcd-efgh\nabcd-efgh\n\n  x1y2z3, q9w8e7 ";
        let old = [BackupCode { code: "8765 4321".into(), used: 5 }];
        let b = parse_backup(text, &old);
        let codes: Vec<&str> = b.iter().map(|b| b.code.as_str()).collect();
        assert_eq!(codes, ["1234 5678", "8765 4321", "abcd-efgh", "x1y2z3", "q9w8e7"]);
        assert_eq!(b[1].used, 5, "a used code stays used");
        let d = dir("backup");
        let p = d.join("v.pstudio");
        let mut v = create(&p, "pw", FAST).unwrap();
        let id = v.put(Entry { title: "A".into(), backup: parse_backup("aaa\nbbb", &[]), ..Default::default() });
        v.save().unwrap();
        let o = unlock(&p, "pw").unwrap();
        assert_eq!(o.find(&id).unwrap().backup.len(), 2);
        assert_eq!(o.find(&id).unwrap().backup_left(), 2);
        assert!(!std::fs::read_to_string(&p).unwrap().contains("bbb"));
        // Entries without codes don't get an empty list in the file (older versions read it the same).
        assert!(!serde_json::to_string(&entry("x", "y")).unwrap().contains("backup"));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn unknown_fields_survive() {
        let v: Vault = serde_json::from_str(r#"{"entries":[{"id":"a","title":"T","color":"red"}],"deleted":[],"tags":["x"]}"#).unwrap();
        let s = serde_json::to_string(&v).unwrap();
        assert!(s.contains("\"color\":\"red\"") && s.contains("\"tags\":[\"x\"]"), "{s}");
        assert_eq!(v.entries[0].kind, "login");
    }

    #[test]
    fn passkey_note() {
        let e: Entry = serde_json::from_str(r#"{"id":"a","title":"T","passkey":"YubiKey 5C"}"#).unwrap();
        assert_eq!(e.passkey, "YubiKey 5C");
        assert!(serde_json::to_string(&e).unwrap().contains("\"passkey\":\"YubiKey 5C\""));
        // Without one the file stays as older versions wrote it.
        assert!(!serde_json::to_string(&entry("x", "y")).unwrap().contains("passkey"));
    }

    #[test]
    fn real_costs_derive() {
        // The real settings work (and the key depends on salt and password).
        let a = derive("pw", &[1; 16], KDF).unwrap();
        let b = derive("pw", &[2; 16], FAST).unwrap();
        assert_ne!(*a, *b);
    }
}
