//! Auto-Type: types an entry's username and password into the window that was in front before Pass Studio — the login
//! form in the browser or any other app — instead of going through the clipboard. What is typed is a sequence like
//! KeePass's: `{USERNAME}{TAB}{PASSWORD}{ENTER}` (the default); an entry can have its own.
//!
//! Placeholders (upper or lower case): `{USERNAME}` `{PASSWORD}` `{TOTP}` (the current authenticator code) `{TITLE}`
//! `{URL}`; keys `{TAB}` `{ENTER}` `{SPACE}` `{BACKSPACE}` / `{BS}` `{DELETE}` / `{DEL}` `{ESC}` `{UP}` `{DOWN}` `{LEFT}`
//! `{RIGHT}` `{HOME}` `{END}`, a key with a count repeats (`{TAB 2}`); `{DELAY 500}` waits (ms); `{{}` and `{}}` type a
//! brace. Everything else is typed as it is.

use crate::{otp, vault::Entry};
use enigo::{Direction, Enigo, Key, Keyboard, NewConError, Settings};
use std::{thread::sleep, time::Duration};
use zeroize::Zeroizing;

/// Username, Tab, password, Enter — what fits most login forms.
pub const DEFAULT: &str = "{USERNAME}{TAB}{PASSWORD}{ENTER}";
/// The longest wait a sequence may ask for.
const MAX_DELAY: u64 = 10_000;

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum K { Tab, Enter, Space, Backspace, Delete, Escape, Up, Down, Left, Right, Home, End }

#[derive(Debug, PartialEq)]
pub enum Step {
    Text(Zeroizing<String>),
    Key(K),
    Delay(u64),
}

/// What an Auto-Type for `what` types: "all" (the entry's sequence or the default), "user", "pass" or "otp".
pub fn steps_for(e: &Entry, what: &str) -> Result<Vec<Step>, String> {
    let seq = match what {
        "all" if e.autotype.trim().is_empty() => DEFAULT,
        "all" => e.autotype.trim(),
        "user" => "{USERNAME}",
        "pass" => "{PASSWORD}",
        "otp" => "{TOTP}",
        _ => return Err(format!("unknown auto-type {what}")),
    };
    parse(seq, e)
}

/// Checks a sequence the user wrote (in the form) without an entry's secrets: None = fine, else the bad placeholder.
pub fn check(seq: &str) -> Option<String> {
    let probe = Entry { otp: otp::parse("JBSWY3DPEHPK3PXP").ok(), ..Default::default() };
    match parse(seq, &probe) { Ok(_) => None, Err(e) => Some(e.strip_prefix("autotype-bad:").unwrap_or(&e).to_string()) }
}

/// The sequence as steps, with the entry's fields filled in.
pub fn parse(seq: &str, e: &Entry) -> Result<Vec<Step>, String> {
    let mut steps = Vec::new();
    let mut text = Zeroizing::new(String::new());
    fn flush(text: &mut Zeroizing<String>, steps: &mut Vec<Step>) {
        if !text.is_empty() { steps.push(Step::Text(std::mem::replace(text, Zeroizing::new(String::new())))); }
    }
    let mut rest = seq;
    while let Some(c) = rest.chars().next() {
        if c != '{' { text.push(c); rest = &rest[c.len_utf8()..]; continue; }
        // "{}}" is a literal "}" — the one place where the placeholder holds the closing brace.
        let (inner, after) = if let Some(r) = rest.strip_prefix("{}}") { ("}", r) } else {
            let end = rest.find('}').ok_or_else(|| format!("autotype-bad:{rest}"))?;
            (&rest[1..end], &rest[end + 1..])
        };
        let bad = || format!("autotype-bad:{{{inner}}}");
        rest = after;
        if inner == "{" || inner == "}" { text.push_str(inner); continue; }
        let (name, arg) = match inner.trim().split_once([' ', '=']) {
            Some((n, a)) => (n, Some(a.trim().parse::<u64>().map_err(|_| bad())?)),
            None => (inner.trim(), None),
        };
        let field = |s: &String| Some(Zeroizing::new(s.clone()));
        let value = match name.to_ascii_uppercase().as_str() {
            "USERNAME" | "USER" => field(&e.user),
            "PASSWORD" | "PASS" => field(&e.pass),
            "TITLE" => field(&e.title),
            "URL" => field(&e.url),
            "TOTP" | "OTP" => Some(Zeroizing::new(e.otp.as_ref().and_then(|x| otp::code_at(x, otp::unix_now())).ok_or("otp-bad")?)),
            _ => None,
        };
        if let Some(v) = value {
            if arg.is_some() { return Err(bad()); }
            text.push_str(&v);
            continue;
        }
        flush(&mut text, &mut steps);
        let up = name.to_ascii_uppercase();
        if up == "DELAY" {
            steps.push(Step::Delay(arg.ok_or_else(bad)?.min(MAX_DELAY)));
            continue;
        }
        let key = match up.as_str() {
            "TAB" => K::Tab, "ENTER" => K::Enter, "SPACE" => K::Space, "BACKSPACE" | "BS" => K::Backspace,
            "DELETE" | "DEL" => K::Delete, "ESC" | "ESCAPE" => K::Escape, "UP" => K::Up, "DOWN" => K::Down,
            "LEFT" => K::Left, "RIGHT" => K::Right, "HOME" => K::Home, "END" => K::End,
            _ => return Err(bad()),
        };
        let n = arg.unwrap_or(1);
        if n > 100 { return Err(bad()); }
        for _ in 0..n { steps.push(Step::Key(key)); }
    }
    flush(&mut text, &mut steps);
    Ok(steps)
}

fn key(k: K) -> Key {
    match k {
        K::Tab => Key::Tab, K::Enter => Key::Return, K::Space => Key::Space, K::Backspace => Key::Backspace,
        K::Delete => Key::Delete, K::Escape => Key::Escape, K::Up => Key::UpArrow, K::Down => Key::DownArrow,
        K::Left => Key::LeftArrow, K::Right => Key::RightArrow, K::Home => Key::Home, K::End => Key::End,
    }
}

/// The keyboard to type with. On macOS the app needs the Accessibility permission (System Settings → Privacy &
/// Security → Accessibility); without it the system asks once and this fails with "autotype-permission".
pub fn keyboard() -> Result<Enigo, String> {
    Enigo::new(&Settings::default()).map_err(|e| match e {
        NewConError::NoPermission => "autotype-permission".to_string(),
        e => format!("Auto-Type: {e}"),
    })
}

/// Types the steps into whatever window has the keyboard focus now.
pub fn type_steps(kb: &mut Enigo, steps: &[Step]) -> Result<(), String> {
    let err = |e: enigo::InputError| format!("Auto-Type: {e}");
    // The shortcut (Ctrl+Shift+V) may still be held: let go of the modifiers so the text isn't typed with them. (macOS
    // types without the held modifiers anyway.)
    #[cfg(not(target_os = "macos"))]
    for m in [Key::Shift, Key::Control, Key::Alt, Key::Meta] { let _ = kb.key(m, Direction::Release); }
    for s in steps {
        match s {
            Step::Text(t) => kb.text(t).map_err(err)?,
            Step::Key(k) => kb.key(key(*k), Direction::Click).map_err(err)?,
            Step::Delay(ms) => sleep(Duration::from_millis(*ms)),
        }
        // A little room between fields: some pages move the focus with a script.
        sleep(Duration::from_millis(40));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> Entry {
        Entry { title: "Mail".into(), user: "me@mail.de".into(), pass: "p{a}ss wörd".into(), url: "https://mail.de".into(), ..Default::default() }
    }
    fn text(s: &str) -> Step { Step::Text(Zeroizing::new(s.into())) }

    #[test]
    fn default_sequence() {
        let s = steps_for(&entry(), "all").unwrap();
        assert_eq!(s, [text("me@mail.de"), Step::Key(K::Tab), text("p{a}ss wörd"), Step::Key(K::Enter)]);
        assert_eq!(steps_for(&entry(), "pass").unwrap(), [text("p{a}ss wörd")]);
        assert!(steps_for(&entry(), "nope").is_err());
    }

    #[test]
    fn own_sequence() {
        let e = Entry { autotype: "{USERNAME}{ENTER}{DELAY 800}{password}{tab 2}{SPACE}x{{}y{}}{TITLE}".into(), ..entry() };
        let s = steps_for(&e, "all").unwrap();
        assert_eq!(s, [text("me@mail.de"), Step::Key(K::Enter), Step::Delay(800), text("p{a}ss wörd"), Step::Key(K::Tab), Step::Key(K::Tab),
            Step::Key(K::Space), text("x{y}Mail")]);
        assert_eq!(parse("{DELAY=99999}", &e).unwrap(), [Step::Delay(MAX_DELAY)]);
    }

    #[test]
    fn bad_sequences() {
        assert_eq!(parse("{FOO}", &entry()).unwrap_err(), "autotype-bad:{FOO}");
        assert!(parse("{TAB", &entry()).is_err());
        assert!(parse("{DELAY}", &entry()).is_err());
        assert!(parse("{TAB x}", &entry()).is_err());
        assert!(parse("{TAB 1000}", &entry()).is_err());
        assert!(parse("{USERNAME 2}", &entry()).is_err());
        assert_eq!(parse("{TOTP}", &entry()).unwrap_err(), "otp-bad", "no authenticator secret");
        assert_eq!(check("{USERNAME}{TAB}{PASSWORD}{TAB}{TOTP}{ENTER}"), None);
        assert_eq!(check("{USERNAME}{TABB}").as_deref(), Some("{TABB}"));
    }

    #[test]
    fn code_is_typed() {
        let e = Entry { otp: otp::parse("JBSWY3DPEHPK3PXP").ok(), ..entry() };
        let s = parse("{TOTP}", &e).unwrap();
        let Step::Text(code) = &s[0] else { panic!() };
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }
}
