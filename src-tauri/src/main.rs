// Hide the console window in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Pass Studio: passwords, secure notes and authenticator codes in one encrypted vault file (vault.rs). The window never
//! gets the whole vault: the list has no secrets, a password or a note comes only when it is shown, edited or copied,
//! and the authenticator codes are computed here (the secrets stay in Rust). Copied secrets leave the clipboard again
//! after a while.

mod appicon;
mod autotype;
mod gen;
mod import;
mod mcp;
mod mcp_tools;
mod otp;
mod qr;
mod shared;
mod vault;

use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Mutex};
use tauri::{AppHandle, Emitter, Manager, State, WebviewWindow};
use tauri_plugin_clipboard_manager::ClipboardExt;
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
use tauri_plugin_opener::OpenerExt;
use vault::{Entry, Open};
use zeroize::Zeroizing;

/// Paths requested before the UI was ready (command-line args, macOS "Open with").
struct Pending {
    ready: bool,
    paths: Vec<PathBuf>,
}

/// The open vault (None = locked).
#[derive(Default)]
struct Vault(Mutex<Option<Open>>);

const LOCKED: &str = "locked";

/// The app's texts in English and German (i18n/*.json, built into the program).
#[tauri::command]
fn texts() -> serde_json::Value {
    let parse = |s: &str| serde_json::from_str::<serde_json::Value>(s).unwrap_or_default();
    serde_json::json!({"en": parse(include_str!("../i18n/en.json")), "de": parse(include_str!("../i18n/de.json"))})
}

/* ---------- The list: everything but the secrets ---------- */

#[derive(Serialize, Clone, Debug, PartialEq)]
struct Item {
    id: String,
    kind: String,
    title: String,
    user: String,
    url: String,
    host: String,
    folder: String,
    fav: bool,
    /// Has a password / an authenticator secret / notes.
    pass: bool,
    otp: bool,
    notes: bool,
    issuer: String,
    /// Backup codes: still unused / all.
    backup: usize,
    backup_total: usize,
    /// Attached files.
    files: usize,
    /// The login also has a passkey (somewhere else; see Entry::passkey).
    passkey: bool,
    /// Password strength 0–4 (only when there is one).
    score: u8,
    /// Other entries with the same password.
    reused: usize,
    /// Days since the password last changed.
    age: i64,
    created: i64,
    updated: i64,
}

fn items(o: &Open) -> Vec<Item> {
    let now = vault::now();
    let es = &o.vault.entries;
    es.iter().map(|e| Item {
        id: e.id.clone(), kind: e.kind.clone(), title: e.title.clone(), user: e.user.clone(), url: e.url.clone(),
        host: import::host(&e.url).unwrap_or_default(), folder: e.folder.clone(), fav: e.fav,
        pass: !e.pass.is_empty(), otp: e.otp.is_some(), notes: !e.notes.trim().is_empty(),
        issuer: e.otp.as_ref().map(|o| o.issuer.clone()).unwrap_or_default(),
        backup: e.backup_left(), backup_total: e.backup.len(),
        files: e.files.len(),
        passkey: !e.passkey.trim().is_empty(),
        score: if e.pass.is_empty() { 0 } else { gen::strength(&e.pass).score },
        reused: if e.pass.is_empty() { 0 } else { es.iter().filter(|x| x.id != e.id && x.pass == e.pass).count() },
        age: (now - e.history.first().map(|h| h.until).unwrap_or(e.created)).max(0) / 86_400_000,
        created: e.created, updated: e.updated,
    }).collect()
}

#[derive(Serialize)]
struct Opened {
    path: String,
    items: Vec<Item>,
}

fn with<T>(state: &State<Vault>, f: impl FnOnce(&mut Open) -> Result<T, String>) -> Result<T, String> {
    let mut g = state.0.lock().map_err(|_| "busy".to_string())?;
    let o = g.as_mut().ok_or(LOCKED)?;
    f(o)
}

/* ---------- Opening, creating, locking ---------- */

/// Where a new vault goes first: the sync folder (iCloud Drive / OneDrive …) when one is set, else the work folder,
/// else Documents.
#[tauri::command]
fn default_dir(app: AppHandle) -> String {
    shared::sync_dir(&app).or_else(|| shared::work_dir(&app)).or_else(|| app.path().document_dir().ok())
        .map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()
}

#[tauri::command]
async fn pick_vault(app: AppHandle, label: String) -> Option<String> {
    let f = shared::file_dialog(&app).add_filter(&label, &[vault::EXT]).blocking_pick_file()?;
    f.into_path().ok().map(|p| p.to_string_lossy().into_owned())
}

#[tauri::command]
async fn pick_new_vault(app: AppHandle, name: String, label: String) -> Option<String> {
    let mut d = app.dialog().file().set_file_name(format!("{name}.{}", vault::EXT)).add_filter(&label, &[vault::EXT]);
    let dir = default_dir(app.clone());
    if !dir.is_empty() { d = d.set_directory(dir); }
    let mut p = d.blocking_save_file()?.into_path().ok()?;
    if p.extension().and_then(|e| e.to_str()) != Some(vault::EXT) { p.set_extension(vault::EXT); }
    Some(p.to_string_lossy().into_owned())
}

/// "vault", "missing" or "other" (a file that isn't a vault).
#[tauri::command]
fn vault_check(path: String) -> &'static str {
    let p = PathBuf::from(path);
    if !p.is_file() { "missing" } else if vault::is_vault(&p) { "vault" } else { "other" }
}

#[tauri::command]
async fn vault_create(state: State<'_, Vault>, path: String, password: String) -> Result<Opened, String> {
    let password = Zeroizing::new(password);
    if password.chars().count() < 8 { return Err("too-short".into()); }
    let p = PathBuf::from(&path);
    if p.exists() { return Err("exists".into()); }
    let mut o = vault::create(&p, &password, vault::KDF)?;
    o.save()?;
    let list = items(&o);
    *state.0.lock().map_err(|_| "busy")? = Some(o);
    Ok(Opened { path, items: list })
}

#[tauri::command]
async fn vault_unlock(state: State<'_, Vault>, path: String, password: String) -> Result<Opened, String> {
    let password = Zeroizing::new(password);
    let o = vault::unlock(&PathBuf::from(&path), &password)?;
    let list = items(&o);
    *state.0.lock().map_err(|_| "busy")? = Some(o);
    Ok(Opened { path, items: list })
}

/// Locks: the key and the entries are wiped from memory (vault::Open's Drop).
#[tauri::command]
fn vault_lock(state: State<Vault>) {
    if let Ok(mut g) = state.0.lock() { g.take(); }
}

#[tauri::command]
fn vault_items(state: State<Vault>) -> Result<Vec<Item>, String> { with(&state, |o| Ok(items(o))) }

/// Takes in what another computer changed in the file (when the window gets the focus). None: nothing new.
#[tauri::command]
fn vault_reload(state: State<Vault>) -> Result<Option<Vec<Item>>, String> {
    with(&state, |o| Ok(if o.reload()? { Some(items(o)) } else { None }))
}

#[tauri::command]
async fn change_password(state: State<'_, Vault>, old: String, new: String) -> Result<(), String> {
    let (old, new) = (Zeroizing::new(old), Zeroizing::new(new));
    if new.chars().count() < 8 { return Err("too-short".into()); }
    with(&state, |o| {
        if *vault::derive(&old, &o.salt, o.kdf)? != *o.key { return Err(vault::WRONG.into()); }
        o.change_password(&new)
    })
}

/* ---------- Entries ---------- */

/// One entry with its secrets (to show or edit it).
#[tauri::command]
fn entry_get(state: State<Vault>, id: String) -> Result<Entry, String> {
    with(&state, |o| o.find(&id).map(Entry::without_data).ok_or_else(|| "gone".to_string()))
}

#[derive(Serialize)]
struct Saved {
    id: String,
    items: Vec<Item>,
    /// Entries that came from another computer while saving.
    merged: usize,
}

#[tauri::command]
fn entry_save(state: State<Vault>, entry: Entry) -> Result<Saved, String> {
    with(&state, |o| {
        let mut e = entry;
        // Files are changed by file_attach / file_delete only (the window never has their content).
        e.files.clear();
        if let Some(x) = e.otp.as_mut() { x.secret = otp::clean_secret(&x.secret).ok_or("otp-bad")?; }
        if e.title.trim().is_empty() { e.title = import::host(&e.url).unwrap_or_else(|| e.user.clone()); }
        let id = o.put(e);
        let merged = o.save()?;
        Ok(Saved { id, items: items(o), merged })
    })
}

#[tauri::command]
fn entry_delete(state: State<Vault>, id: String) -> Result<Vec<Item>, String> {
    with(&state, |o| { o.remove(&id); o.save()?; Ok(items(o)) })
}

/// Marks or unmarks a favourite without touching the rest.
#[tauri::command]
fn entry_fav(state: State<Vault>, id: String, fav: bool) -> Result<Vec<Item>, String> {
    with(&state, |o| {
        let mut e = o.find(&id).cloned().ok_or("gone")?;
        e.fav = fav;
        o.put(e);
        o.save()?;
        Ok(items(o))
    })
}

/* ---------- Attached files ---------- */

/// Puts files into an entry: the given paths (dropped on the window) or, without paths, the ones picked in a dialog.
/// None: the dialog was cancelled.
#[tauri::command]
async fn file_attach(app: AppHandle, state: State<'_, Vault>, id: String, paths: Option<Vec<String>>) -> Result<Option<Vec<Item>>, String> {
    let paths: Vec<PathBuf> = match paths {
        Some(p) => p.into_iter().map(PathBuf::from).collect(),
        None => match shared::file_dialog(&app).blocking_pick_files() {
            Some(list) => list.into_iter().filter_map(|f| f.into_path().ok()).collect(),
            None => return Ok(None),
        },
    };
    let mut files = Vec::new();
    for p in paths.iter().filter(|p| p.is_file()) {
        let len = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        if len > vault::MAX_FILE { return Err("file-too-big".into()); }
        let bytes = Zeroizing::new(std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?);
        files.push((p.to_string_lossy().into_owned(), bytes));
    }
    if files.is_empty() { return Ok(None); }
    with(&state, |o| {
        for (name, bytes) in &files { o.attach(&id, name, bytes)?; }
        o.save()?;
        Ok(Some(items(o)))
    })
}

/// Writes an attached file out where the user chooses (it is readable there). The path, or None when cancelled.
#[tauri::command]
async fn file_save(app: AppHandle, state: State<'_, Vault>, id: String, file: String) -> Result<Option<String>, String> {
    let (name, bytes) = with(&state, |o| o.file(&id, &file))?;
    let Some(f) = shared::file_dialog(&app).set_file_name(&name).blocking_save_file() else { return Ok(None) };
    let p = f.into_path().map_err(|e| e.to_string())?;
    std::fs::write(&p, &bytes[..]).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(Some(p.to_string_lossy().into_owned()))
}

#[tauri::command]
fn file_delete(state: State<Vault>, id: String, file: String) -> Result<Vec<Item>, String> {
    with(&state, |o| {
        if !o.detach(&id, &file) { return Err("gone".into()); }
        o.save()?;
        Ok(items(o))
    })
}

/// The backup codes in what the user pasted into the form (codes that were there before keep their "used" mark).
#[tauri::command]
fn backup_parse(text: String, old: Vec<vault::BackupCode>) -> Vec<vault::BackupCode> {
    let text = Zeroizing::new(text);
    vault::parse_backup(&text, &old)
}

/// Marks a backup code as used (or unused again).
#[tauri::command]
fn backup_use(state: State<Vault>, id: String, index: usize, used: bool) -> Result<Saved, String> {
    with(&state, |o| {
        let mut e = o.find(&id).cloned().ok_or("gone")?;
        let b = e.backup.get_mut(index).ok_or("gone")?;
        b.used = if used { vault::now() } else { 0 };
        let id = o.put(e);
        let merged = o.save()?;
        Ok(Saved { id, items: items(o), merged })
    })
}

/* ---------- Authenticator codes ---------- */

#[derive(Serialize)]
struct Code {
    id: String,
    code: String,
    next: String,
    left: u64,
    period: u64,
}

/// The current codes of all entries with an authenticator secret (and the next one, for the last seconds).
#[tauri::command]
fn otp_codes(state: State<Vault>) -> Result<Vec<Code>, String> {
    let t = otp::unix_now();
    with(&state, |o| Ok(o.vault.entries.iter().filter_map(|e| {
        let x = e.otp.as_ref()?;
        let period = x.period.max(1);
        Some(Code { id: e.id.clone(), code: otp::code_at(x, t)?, next: otp::code_at(x, t + period)?, left: period - t % period, period })
    }).collect()))
}

/// What the user pasted or a QR code held: one `otpauth://` link or secret, or a Google Authenticator export (several).
#[tauri::command]
fn otp_parse(text: String) -> Result<Vec<vault::Otp>, String> {
    let s = text.trim();
    if s.to_ascii_lowercase().starts_with("otpauth-migration://") { otp::parse_migration(s) } else { otp::parse(s).map(|o| vec![o]) }
}

/// The link of an entry's secret as QR code (SVG) — to move it to an authenticator app on the phone.
#[tauri::command]
fn otp_qr(state: State<Vault>, id: String) -> Result<String, String> {
    with(&state, |o| {
        let e = o.find(&id).ok_or("gone")?;
        let mut x = e.otp.clone().ok_or("otp-bad")?;
        if x.label.is_empty() { x.label = if e.user.is_empty() { e.title.clone() } else { e.user.clone() }; }
        if x.issuer.is_empty() { x.issuer = e.title.clone(); }
        qr::svg(&otp::uri(&x))
    })
}

/// QR codes in a picture file (a screenshot of the page that shows it).
#[tauri::command]
async fn qr_from_file(app: AppHandle, label: String) -> Result<Option<Vec<String>>, String> {
    let Some(f) = shared::file_dialog(&app).add_filter(&label, &["png", "jpg", "jpeg"]).blocking_pick_file() else { return Ok(None) };
    let p = f.into_path().map_err(|e| e.to_string())?;
    qr::read_file(&p).map(Some)
}

/// QR codes in the picture on the clipboard (e.g. a screenshot copied with Cmd+Ctrl+Shift+4 / Win+Shift+S).
#[tauri::command]
async fn qr_from_clipboard(app: AppHandle) -> Result<Vec<String>, String> {
    let img = app.clipboard().read_image().map_err(|_| "no-image".to_string())?;
    Ok(qr::read_rgba(img.rgba(), img.width() as usize, img.height() as usize))
}

/* ---------- Clipboard: secrets go away again ---------- */

/// Puts text on the clipboard; after `clear` seconds it is removed again — if it is still there.
fn copy_for(app: &AppHandle, text: Zeroizing<String>, clear: u64) -> Result<(), String> {
    app.clipboard().write_text(text.as_str()).map_err(|e| e.to_string())?;
    if clear > 0 {
        let app = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(clear));
            if app.clipboard().read_text().map(Zeroizing::new).is_ok_and(|now| *now == *text) {
                let _ = app.clipboard().write_text(String::new());
                let _ = app.emit("clipboard-cleared", ());
            }
        });
    }
    Ok(())
}

/// Copies a field of an entry: "user", "pass", "url", "notes", "otp" (the current code) or "backup:<n>" (a backup code).
#[tauri::command]
fn copy_field(app: AppHandle, state: State<Vault>, id: String, field: String, clear: u64) -> Result<(), String> {
    let (text, secret) = with(&state, |o| {
        let e = o.find(&id).ok_or("gone")?;
        Ok(match field.as_str() {
            "user" => (e.user.clone(), false),
            "url" => (e.url.clone(), false),
            "pass" => (e.pass.clone(), true),
            "notes" => (e.notes.clone(), true),
            "otp" => (e.otp.as_ref().and_then(|x| otp::code_at(x, otp::unix_now())).ok_or("otp-bad")?, true),
            f if f.starts_with("backup:") => {
                let n: usize = f[7..].parse().map_err(|_| format!("unknown field {field}"))?;
                (e.backup.get(n).ok_or("gone")?.code.clone(), true)
            }
            _ => return Err(format!("unknown field {field}")),
        })
    })?;
    copy_for(&app, Zeroizing::new(text), if secret { clear } else { 0 })
}

/// Copies a text the window has (a new password from the generator) — also cleared after a while.
#[tauri::command]
fn copy_text(app: AppHandle, text: String, clear: u64) -> Result<(), String> { copy_for(&app, Zeroizing::new(text), clear) }

/* ---------- Auto-Type: typed into the window in front, not via the clipboard ---------- */

/// Types an entry into the window that was in front before Pass Studio: `what` is "all" (its sequence, by default
/// username Tab password Enter), "user", "pass" or "otp". Pass Studio steps back (macOS: hides, else minimizes) so the
/// focus returns there, waits `delay` ms and types. If typing fails, the window comes back with the error.
#[tauri::command]
async fn auto_type(app: AppHandle, window: WebviewWindow, state: State<'_, Vault>, id: String, what: String, delay: u64) -> Result<(), String> {
    let steps = with(&state, |o| autotype::steps_for(o.find(&id).ok_or("gone")?, &what))?;
    tauri::async_runtime::spawn_blocking(move || {
        // Ask for the permission first, while the window is still there to show the answer.
        let mut kb = autotype::keyboard()?;
        #[cfg(target_os = "macos")]
        app.hide().map_err(|e| e.to_string())?;
        #[cfg(not(target_os = "macos"))]
        { let _ = &app; window.minimize().map_err(|e| e.to_string())?; }
        std::thread::sleep(std::time::Duration::from_millis(delay.clamp(200, 10_000)));
        let r = autotype::type_steps(&mut kb, &steps);
        drop(steps);
        if r.is_err() {
            #[cfg(target_os = "macos")]
            let _ = app.show();
            let _ = window.unminimize();
            let _ = window.set_focus();
        }
        r
    }).await.map_err(|e| e.to_string())?
}

/// Checks an Auto-Type sequence from the form: None = fine, else the placeholder that is not known.
#[tauri::command]
fn autotype_check(seq: String) -> Option<String> { autotype::check(&seq) }

/* ---------- Generator ---------- */

#[tauri::command]
fn gen_password(opts: gen::Opts) -> String { gen::password(&opts) }

#[tauri::command]
fn gen_pin(length: usize) -> String { gen::pin(length) }

#[tauri::command]
fn strength(password: String) -> gen::Strength { gen::strength(&Zeroizing::new(password)) }

/* ---------- Moving in and out ---------- */

#[derive(Serialize)]
struct Imported {
    added: usize,
    skipped: usize,
    items: Vec<Item>,
}

/// Imports a CSV export of another password manager or browser; entries that are there already are skipped.
#[tauri::command]
async fn import_csv(app: AppHandle, state: State<'_, Vault>, label: String) -> Result<Option<Imported>, String> {
    let Some(f) = shared::file_dialog(&app).add_filter(&label, &["csv", "txt"]).blocking_pick_file() else { return Ok(None) };
    let p = f.into_path().map_err(|e| e.to_string())?;
    let bytes = Zeroizing::new(std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?);
    let text = Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned());
    let list = import::entries_from_csv(&text)?;
    with(&state, |o| {
        let (mut added, mut skipped) = (0, 0);
        for e in list {
            if o.vault.entries.iter().any(|x| import::same(x, &e)) { skipped += 1; continue; }
            o.put(e);
            added += 1;
        }
        if added > 0 { o.save()?; }
        Ok(Some(Imported { added, skipped, items: items(o) }))
    })
}

/// Authenticator accounts (from a link / QR code) as new entries.
#[tauri::command]
fn import_otps(state: State<Vault>, list: Vec<vault::Otp>) -> Result<Imported, String> {
    with(&state, |o| {
        let (mut added, mut skipped) = (0, 0);
        for mut x in list {
            x.secret = otp::clean_secret(&x.secret).ok_or("otp-bad")?;
            if o.vault.entries.iter().any(|e| e.otp.as_ref().is_some_and(|y| y.secret == x.secret)) { skipped += 1; continue; }
            let title = if x.issuer.is_empty() { x.label.clone() } else { x.issuer.clone() };
            let user = if x.issuer.is_empty() { String::new() } else { x.label.clone() };
            o.put(Entry { kind: "login".into(), title, user, otp: Some(x), ..Default::default() });
            added += 1;
        }
        if added > 0 { o.save()?; }
        Ok(Imported { added, skipped, items: items(o) })
    })
}

/// All entries as a CSV file (readable — the window warns before).
#[tauri::command]
async fn export_csv(app: AppHandle, state: State<'_, Vault>, name: String, label: String) -> Result<Option<String>, String> {
    let Some(f) = shared::file_dialog(&app).set_file_name(format!("{name}.csv")).add_filter(&label, &["csv"]).blocking_save_file() else { return Ok(None) };
    let p = f.into_path().map_err(|e| e.to_string())?;
    let csv = Zeroizing::new(with(&state, |o| Ok(import::to_csv(&o.vault.entries)))?);
    std::fs::write(&p, csv.as_bytes()).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(Some(p.to_string_lossy().into_owned()))
}

/* ---------- Window helpers (as in the other Studio apps) ---------- */

#[tauri::command]
fn reveal(app: AppHandle, path: String) -> Result<(), String> {
    app.opener().reveal_item_in_dir(path).map_err(|e| e.to_string())
}

#[tauri::command]
async fn confirm(app: AppHandle, title: String, message: String, ok_label: String, cancel_label: String) -> bool {
    app.dialog().message(message).title(title).kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::OkCancelCustom(ok_label, cancel_label)).blocking_show()
}

/// Opens a website of an entry (only web addresses; "example.com" gets https://).
#[tauri::command]
fn open_url(app: AppHandle, url: String) -> Result<(), String> {
    let u = url.trim();
    let u = if u.contains("://") { u.to_string() } else { format!("https://{u}") };
    if !["https://", "http://"].iter().any(|p| u.starts_with(p)) { return Err(format!("Refusing to open {u}")); }
    app.opener().open_url(u, None::<&str>).map_err(|e| e.to_string())
}

fn vault_paths(paths: Vec<PathBuf>) -> Vec<String> {
    paths.into_iter().filter(|p| p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case(vault::EXT)))
        .map(|p| p.to_string_lossy().into_owned()).collect()
}

/// Vault files given at start ("Open with", double click).
#[tauri::command]
fn initial_files(state: State<Mutex<Pending>>) -> Vec<String> {
    let mut pending = state.lock().unwrap();
    pending.ready = true;
    vault_paths(std::mem::take(&mut pending.paths))
}

#[tauri::command]
fn set_fullscreen(window: WebviewWindow, on: bool) -> Result<(), String> {
    window.set_fullscreen(on).map_err(|e| e.to_string())
}

/// One entry of a native context menu; an entry without `id` is a separator.
#[derive(Deserialize)]
struct MenuEntry {
    id: Option<String>,
    label: Option<String>,
    enabled: Option<bool>,
    checked: Option<bool>,
    accel: Option<String>,
}

/// Shows a native (OS) context menu at the mouse position; the chosen id reaches the UI as a "context-menu" event.
#[tauri::command]
fn context_menu(app: AppHandle, window: tauri::Window, items: Vec<MenuEntry>) -> Result<(), String> {
    use tauri::menu::{CheckMenuItemBuilder, MenuBuilder, MenuItemBuilder};
    let mut menu = MenuBuilder::new(&app);
    for entry in items {
        let Some(id) = entry.id else { menu = menu.separator(); continue };
        let label = entry.label.unwrap_or_default();
        let enabled = entry.enabled.unwrap_or(true);
        if let Some(checked) = entry.checked {
            let item = CheckMenuItemBuilder::with_id(id, label).enabled(enabled).checked(checked).build(&app).map_err(|e| e.to_string())?;
            menu = menu.item(&item);
            continue;
        }
        let plain = || MenuItemBuilder::with_id(id.clone(), label.clone()).enabled(enabled);
        let item = match entry.accel.as_deref() {
            Some(a) => plain().accelerator(a).build(&app).or_else(|_| plain().build(&app)),
            None => plain().build(&app),
        }
        .map_err(|e| e.to_string())?;
        menu = menu.item(&item);
    }
    let menu = menu.build().map_err(|e| e.to_string())?;
    window.popup_menu(&menu).map_err(|e| e.to_string())
}

#[tauri::command]
fn clipboard_read(app: AppHandle) -> String {
    app.clipboard().read_text().unwrap_or_default()
}

#[tauri::command]
fn clipboard_write(app: AppHandle, text: String) -> Result<(), String> {
    app.clipboard().write_text(text).map_err(|e| e.to_string())
}

fn main() {
    if mcp::wanted() { return mcp_tools::run(); }
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).filter(|p| p.exists()).collect();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .on_menu_event(|app, event| {
            let _ = app.emit("context-menu", event.id().as_ref());
        })
        .manage(Mutex::new(Pending { ready: false, paths: args }))
        .manage(Vault::default())
        .invoke_handler(tauri::generate_handler![
            appicon::set_dock_icon,
            shared::shared_get,
            shared::shared_set,
            texts,
            default_dir,
            pick_vault,
            pick_new_vault,
            vault_check,
            vault_create,
            vault_unlock,
            vault_lock,
            vault_items,
            vault_reload,
            change_password,
            entry_get,
            entry_save,
            entry_delete,
            entry_fav,
            backup_parse,
            backup_use,
            file_attach,
            file_save,
            file_delete,
            otp_codes,
            otp_parse,
            otp_qr,
            qr_from_file,
            qr_from_clipboard,
            copy_field,
            copy_text,
            auto_type,
            autotype_check,
            gen_password,
            gen_pin,
            strength,
            import_csv,
            import_otps,
            export_csv,
            reveal,
            confirm,
            open_url,
            initial_files,
            set_fullscreen,
            context_menu,
            clipboard_read,
            clipboard_write
        ])
        .build(tauri::generate_context!())
        .expect("error while building Pass Studio");

    app.run(|_app, _event| {
        // macOS delivers "Open with" / double-clicked files as an event instead of argv.
        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Opened { urls } = _event {
            let paths: Vec<PathBuf> = urls.into_iter().filter_map(|u| u.to_file_path().ok()).collect();
            let state = _app.state::<Mutex<Pending>>();
            let mut pending = state.lock().unwrap();
            if pending.ready {
                let _ = _app.emit("open-files", vault_paths(paths));
            } else {
                pending.paths.extend(paths);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_parse_and_match() {
        let t = texts();
        let (en, de) = (t["en"].as_object().unwrap(), t["de"].as_object().unwrap());
        assert!(en.len() > 60);
        assert!(en.keys().all(|k| de.contains_key(k)), "every English text has a German one: {:?}", en.keys().find(|k| !de.contains_key(*k)));
        assert!(de.keys().all(|k| en.contains_key(k)), "every German text has an English one: {:?}", de.keys().find(|k| !en.contains_key(*k)));
    }

    #[test]
    fn list_has_no_secrets_but_warnings() {
        let d = std::env::temp_dir().join(format!("pass-main-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut o = vault::create(&d.join("v.pstudio"), "pw", vault::Kdf { m: 8 * 1024, t: 1, p: 1 }).unwrap();
        let otp = otp::parse("otpauth://totp/Mail:me?secret=JBSWY3DPEHPK3PXP").unwrap();
        o.put(Entry { title: "A".into(), url: "https://www.mail.de/login".into(), pass: "Geheim-Passwort-42".into(), notes: "PIN 1234".into(), otp: Some(otp),
            backup: vault::parse_backup("rescue-777\nrescue-888", &[]), ..Default::default() });
        o.put(Entry { title: "B".into(), pass: "Geheim-Passwort-42".into(), ..Default::default() });
        o.put(Entry { title: "C".into(), pass: "123456".into(), ..Default::default() });
        let list = items(&o);
        let json = serde_json::to_string(&list).unwrap();
        assert!(!json.contains("Geheim") && !json.contains("JBSWY") && !json.contains("1234") && !json.contains("rescue"), "{json}");
        assert_eq!((list[0].backup, list[0].backup_total, list[1].backup_total), (2, 2, 0));
        assert_eq!(list[0].host, "mail.de");
        assert!(list[0].otp && list[0].notes && list[0].pass);
        assert_eq!(list[0].issuer, "Mail");
        assert_eq!((list[0].reused, list[1].reused, list[2].reused), (1, 1, 0));
        assert_eq!(list[2].score, 0);
        assert_eq!(list[0].age, 0);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn only_vault_files_are_taken() {
        let v = vault_paths(vec![PathBuf::from("/a/Tresor.pstudio"), PathBuf::from("/a/b.txt"), PathBuf::from("/a/X.PSTUDIO")]);
        assert_eq!(v, ["/a/Tresor.pstudio", "/a/X.PSTUDIO"]);
    }

    #[test]
    fn pasted_codes() {
        assert_eq!(otp_parse("JBSW Y3DP EHPK 3PXP".into()).unwrap()[0].secret, "JBSWY3DPEHPK3PXP");
        assert!(otp_parse("kein code!".into()).is_err());
        assert!(otp_parse("otpauth-migration://offline?data=".into()).is_err());
    }
}
