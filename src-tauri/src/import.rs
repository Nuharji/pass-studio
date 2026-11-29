//! Moving in and out: CSV files from other password managers and browsers (Bitwarden, Chrome / Edge / Brave, Firefox,
//! Safari / Apple Passwords, 1Password, KeePass …) — the columns are found by their names — and a CSV export.

use crate::{otp, vault::Entry};

/// RFC 4180: fields in quotes may contain commas, line breaks and doubled quotes. Also takes ';' and tabs as separators
/// (German Excel) when the first line has more of them than commas.
pub fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let text = text.trim_start_matches('\u{feff}');
    let first = text.lines().next().unwrap_or("");
    let count = |c: char| first.chars().filter(|x| *x == c).count();
    let sep = [(',', count(',')), (';', count(';')), ('\t', count('\t'))].into_iter().max_by_key(|x| x.1).map(|x| x.0).unwrap_or(',');
    let mut rows = Vec::new();
    let (mut row, mut field, mut quoted, mut chars) = (Vec::new(), String::new(), false, text.chars().peekable());
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') { field.push('"'); chars.next(); } else { quoted = false; }
            } else { field.push(c); }
        } else if c == '"' && field.is_empty() {
            quoted = true;
        } else if c == sep {
            row.push(std::mem::take(&mut field));
        } else if c == '\n' || c == '\r' {
            if c == '\r' && chars.peek() == Some(&'\n') { chars.next(); }
            row.push(std::mem::take(&mut field));
            if row.iter().any(|f| !f.is_empty()) { rows.push(std::mem::take(&mut row)); } else { row.clear(); }
        } else { field.push(c); }
    }
    row.push(field);
    if row.iter().any(|f| !f.is_empty()) { rows.push(row); }
    rows
}

fn quote(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) || s.starts_with(' ') || s.ends_with(' ') { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() }
}

/// Which column holds what: the names the known exports use (lower case, without spaces / dashes / underscores).
const COLUMNS: &[(&str, &[&str])] = &[
    ("title", &["name", "title", "titel", "account", "accountname", "websitename", "eintrag"]),
    ("url", &["url", "loginuri", "website", "webseite", "loginurl", "uri", "urls", "adresse", "web"]),
    ("user", &["username", "loginusername", "user", "login", "benutzername", "benutzer", "email", "emailaddress", "e-mail", "nutzername"]),
    ("pass", &["password", "loginpassword", "passwort", "kennwort", "pass", "pwd"]),
    ("notes", &["notes", "note", "notizen", "notiz", "comments", "comment", "extra", "bemerkung", "bemerkungen"]),
    ("otp", &["totp", "logintotp", "otpauth", "otp", "onetimepassword", "2fa", "authenticator", "otpsecret"]),
    ("folder", &["folder", "ordner", "group", "gruppe", "grouping", "vault", "tags"]),
    ("type", &["type", "typ"]),
    ("fav", &["favorite", "favourite", "favorit"]),
];

fn key(h: &str) -> String { h.trim().to_lowercase().chars().filter(|c| !matches!(c, ' ' | '_' | '-')).collect() }

/// The entries of a CSV export. Errors: "csv-empty" (nothing in it), "csv-columns" (no column we know).
pub fn entries_from_csv(text: &str) -> Result<Vec<Entry>, String> {
    let rows = parse_csv(text);
    let Some((head, body)) = rows.split_first() else { return Err("csv-empty".into()) };
    let col = |what: &str| -> Option<usize> {
        let names = COLUMNS.iter().find(|c| c.0 == what)?.1;
        // The exact names first ("username" before "login" in a file that has both).
        names.iter().find_map(|n| head.iter().position(|h| key(h) == key(n)))
    };
    let (ti, ur, us, pa, no, ot, fo, ty, fa) = (col("title"), col("url"), col("user"), col("pass"), col("notes"), col("otp"), col("folder"), col("type"), col("fav"));
    if pa.is_none() && us.is_none() && no.is_none() { return Err("csv-columns".into()); }
    let get = |r: &Vec<String>, i: Option<usize>| i.and_then(|i| r.get(i)).map(|s| s.trim().to_string()).unwrap_or_default();
    let mut out = Vec::new();
    for r in body {
        let mut e = Entry { kind: "login".into(), title: get(r, ti), url: get(r, ur), user: get(r, us), notes: get(r, no), folder: get(r, fo), ..Default::default() };
        // The password is not trimmed: spaces at the ends can be part of it.
        e.pass = pa.and_then(|k| r.get(k)).cloned().unwrap_or_default();
        let kind = get(r, ty).to_lowercase();
        if kind == "note" || kind == "securenote" || kind == "secure note" || kind == "notiz" { e.kind = "note".into(); }
        e.fav = matches!(get(r, fa).to_lowercase().as_str(), "1" | "true" | "yes" | "ja" | "x");
        let o = get(r, ot);
        if !o.is_empty() {
            match otp::parse(&o) {
                Ok(x) => e.otp = Some(x),
                Err(_) => { if !e.notes.is_empty() { e.notes.push('\n'); } e.notes.push_str(&format!("TOTP: {o}")); }
            }
        }
        if e.title.is_empty() { e.title = host(&e.url).unwrap_or_else(|| e.user.clone()); }
        if e.title.is_empty() && e.pass.is_empty() && e.notes.is_empty() && e.otp.is_none() { continue; }
        out.push(e);
    }
    if out.is_empty() { return Err("csv-empty".into()); }
    Ok(out)
}

/// "https://www.example.com/login" → "example.com".
pub fn host(url: &str) -> Option<String> {
    let s = url.trim();
    let s = s.split_once("://").map(|x| x.1).unwrap_or(s);
    let h = s.split(['/', '?', '#']).next()?.rsplit('@').next()?.split(':').next()?;
    let h = h.strip_prefix("www.").unwrap_or(h).to_lowercase();
    (!h.is_empty() && h.contains('.')).then_some(h)
}

/// Is this entry (title, user, password, url) already there?
pub fn same(a: &Entry, b: &Entry) -> bool { a.title == b.title && a.user == b.user && a.pass == b.pass && a.url == b.url && a.kind == b.kind }

/// All entries as CSV (readable by Bitwarden, Chrome and most others). Plain text — the window warns before.
/// CSV has no column for backup codes or where the passkey is: they go at the end of the notes, so they are not lost
/// (only the unused backup codes).
pub fn to_csv(entries: &[Entry]) -> String {
    let mut s = String::from("type,folder,name,url,username,password,notes,totp,favorite\n");
    for e in entries {
        let otp = e.otp.as_ref().map(otp::uri).unwrap_or_default();
        let mut notes = e.notes.clone();
        let left: Vec<&str> = e.backup.iter().filter(|b| b.used == 0).map(|b| b.code.as_str()).collect();
        if !left.is_empty() {
            if !notes.is_empty() { notes.push_str("\n\n"); }
            notes.push_str("Backup codes:\n");
            notes.push_str(&left.join("\n"));
        }
        if !e.passkey.trim().is_empty() {
            if !notes.is_empty() { notes.push_str("\n\n"); }
            notes.push_str("Passkey: ");
            notes.push_str(e.passkey.trim());
        }
        let row = [e.kind.as_str(), &e.folder, &e.title, &e.url, &e.user, &e.pass, &notes, &otp, if e.fav { "1" } else { "" }];
        s += &row.iter().map(|f| quote(f)).collect::<Vec<_>>().join(",");
        s.push('\n');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_parsing() {
        let r = parse_csv("a,b,c\r\n\"x, y\",\"he said \"\"hi\"\"\",\"two\nlines\"\n\n1,2,3");
        assert_eq!(r, vec![vec!["a", "b", "c"], vec!["x, y", "he said \"hi\"", "two\nlines"], vec!["1", "2", "3"]]);
        assert_eq!(parse_csv("\u{feff}Name;Passwort\nA;b")[1], vec!["A", "b"], "semicolons and BOM");
    }

    #[test]
    fn bitwarden_chrome_apple() {
        let bw = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
                  Mail,1,login,GMX,,,0,https://www.gmx.net,ich@gmx.de, geheim ,otpauth://totp/GMX:ich?secret=JBSWY3DPEHPK3PXP&issuer=GMX\n\
                  ,,note,Tresorcode,1234,,0,,,,\n";
        let e = entries_from_csv(bw).unwrap();
        assert_eq!(e.len(), 2);
        assert_eq!((e[0].title.as_str(), e[0].user.as_str(), e[0].pass.as_str(), e[0].folder.as_str(), e[0].fav), ("GMX", "ich@gmx.de", " geheim ", "Mail", true));
        assert_eq!(e[0].otp.as_ref().unwrap().issuer, "GMX");
        assert_eq!((e[1].kind.as_str(), e[1].notes.as_str()), ("note", "1234"));
        let chrome = "name,url,username,password,note\n,https://accounts.google.com/signin,me@gmail.com,pw1,\n";
        let e = entries_from_csv(chrome).unwrap();
        assert_eq!(e[0].title, "accounts.google.com", "title from the address");
        let apple = "Title,URL,Username,Password,Notes,OTPAuth\nApple,https://apple.com,me,pw,,kaputt\n";
        let e = entries_from_csv(apple).unwrap();
        assert!(e[0].otp.is_none() && e[0].notes.contains("TOTP: kaputt"), "a bad code stays in the notes");
        assert_eq!(entries_from_csv("a,b\n1,2").err().unwrap(), "csv-columns");
        assert_eq!(entries_from_csv("").err().unwrap(), "csv-empty");
    }

    #[test]
    fn export_reads_back() {
        let mut a = Entry { kind: "login".into(), title: "Bank, privat".into(), user: "me".into(), pass: "a\"b,c".into(), notes: "x\ny".into(), fav: true, ..Default::default() };
        a.otp = Some(otp::parse("JBSWY3DPEHPK3PXP").unwrap());
        let csv = to_csv(&[a.clone()]);
        let back = entries_from_csv(&csv).unwrap();
        assert!(same(&back[0], &a), "{:?}", back[0]);
        assert_eq!(back[0].notes, "x\ny");
        let mut b = Entry { title: "B".into(), ..Default::default() };
        b.backup = crate::vault::parse_backup("eins\nzwei", &[]);
        b.backup[0].used = 1;
        assert!(to_csv(&[b.clone()]).contains("\"Backup codes:\nzwei\""), "only the unused ones");
        b.passkey = "YubiKey 5C".into();
        assert!(to_csv(&[b]).contains("\"Backup codes:\nzwei\n\nPasskey: YubiKey 5C\""), "where the passkey is");
        assert_eq!(back[0].otp.as_ref().unwrap().secret, "JBSWY3DPEHPK3PXP");
        assert!(back[0].fav);
    }

    #[test]
    fn hosts() {
        assert_eq!(host("https://www.Example.com:8080/x?y").unwrap(), "example.com");
        assert_eq!(host("user@mail.de").unwrap(), "mail.de");
        assert!(host("kein link").is_none());
    }
}
