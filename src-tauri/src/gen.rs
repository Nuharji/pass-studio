//! New passwords (random from the system's random numbers) and how strong a password is.

use serde::{Deserialize, Serialize};

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!#$%&*+-=?@^_~.,:;()[]{}";
/// Letters that look alike in many fonts (left out on request).
const AMBIGUOUS: &str = "Il1O0o|";

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(default)]
pub struct Opts {
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
    /// Leave out letters that look alike (I, l, 1, O, 0, o).
    pub easy: bool,
}

impl Default for Opts {
    fn default() -> Self { Opts { length: 20, lower: true, upper: true, digits: true, symbols: true, easy: false } }
}

/// A random number below `n` without bias (rejection sampling).
fn below(n: usize) -> usize {
    let n = n as u32;
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let v = u32::from_le_bytes(crate::vault::random::<4>());
        if v < zone { return (v % n) as usize; }
    }
}

/// A password with at least one character of every chosen kind. Length 4–128; nothing chosen = letters and digits.
pub fn password(o: &Opts) -> String {
    let len = o.length.clamp(4, 128);
    let keep = |s: &str| -> Vec<char> { s.chars().filter(|c| !o.easy || !AMBIGUOUS.contains(*c)).collect() };
    let mut sets: Vec<Vec<char>> = Vec::new();
    if o.lower { sets.push(keep(LOWER)); }
    if o.upper { sets.push(keep(UPPER)); }
    if o.digits { sets.push(keep(DIGITS)); }
    if o.symbols { sets.push(keep(SYMBOLS)); }
    if sets.is_empty() { sets = vec![keep(LOWER), keep(UPPER), keep(DIGITS)]; }
    let all: Vec<char> = sets.concat();
    loop {
        let pw: Vec<char> = (0..len).map(|_| all[below(all.len())]).collect();
        // Every chosen kind appears (with short lengths and many kinds this can take a few tries).
        if len < sets.len() || sets.iter().all(|s| pw.iter().any(|c| s.contains(c))) { return pw.into_iter().collect(); }
    }
}

/// A PIN of digits only.
pub fn pin(length: usize) -> String {
    (0..length.clamp(4, 32)).map(|_| char::from(b'0' + below(10) as u8)).collect()
}

/// How strong a password is: score 0 (very weak) … 4 (very strong) and the estimated bits.
#[derive(Serialize, Clone, Copy, Debug, PartialEq)]
pub struct Strength {
    pub score: u8,
    pub bits: u32,
}

/// Passwords everybody tries first (in lower case).
const COMMON: &[&str] = &[
    "password", "passwort", "123456", "12345678", "123456789", "1234567890", "qwerty", "qwertz", "abc123", "111111", "iloveyou",
    "admin", "welcome", "letmein", "monkey", "dragon", "football", "fussball", "hallo", "hallo123", "geheim", "master", "login",
    "sommer", "summer", "winter", "schalke04", "bvb09", "ficken", "baseball", "shadow", "sunshine", "princess", "starwars", "test",
    "test123", "000000", "123123", "654321", "passw0rd", "p@ssw0rd", "changeme", "secret", "killer", "trustno1", "asdfgh", "asdf",
];

/// A rough estimate (no dictionary): the kinds of characters give the pool; repeated characters and runs like "abc" or
/// "123" count little; well-known passwords and keyboard rows are very weak.
pub fn strength(pw: &str) -> Strength {
    if pw.is_empty() { return Strength { score: 0, bits: 0 }; }
    let lower = pw.to_lowercase();
    let stripped = lower.trim_end_matches(|c: char| c.is_ascii_digit() || "!.?".contains(c));
    if COMMON.contains(&lower.as_str()) || COMMON.contains(&stripped) || (lower.len() >= 4 && "qwertzuiopasdfghjklyxcvbnm".contains(&lower)) {
        return Strength { score: 0, bits: 8 };
    }
    let (mut l, mut u, mut d, mut s, mut other) = (false, false, false, false, false);
    for c in pw.chars() {
        if c.is_ascii_lowercase() { l = true } else if c.is_ascii_uppercase() { u = true } else if c.is_ascii_digit() { d = true }
        else if c.is_ascii() { s = true } else { other = true }
    }
    let pool = l as u32 * 26 + u as u32 * 26 + d as u32 * 10 + s as u32 * 33 + other as u32 * 100;
    let per = (pool.max(2) as f64).log2();
    let chars: Vec<char> = pw.chars().collect();
    let mut eff = 0.0;
    for (i, c) in chars.iter().enumerate() {
        let worth = match i.checked_sub(1).map(|j| chars[j]) {
            Some(p) if p == *c => 0.25,
            Some(p) if (p as i64 - *c as i64).abs() == 1 => 0.4,
            _ => 1.0,
        };
        eff += worth;
    }
    // Only one kind and short words are mostly real words: count them as half.
    if [l, u, d, s, other].iter().filter(|x| **x).count() == 1 && chars.len() < 12 { eff *= 0.6; }
    let bits = (eff * per).round() as u32;
    let score = match bits { 0..=27 => 0, 28..=39 => 1, 40..=59 => 2, 60..=79 => 3, _ => 4 };
    Strength { score, bits }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_have_what_was_asked() {
        for _ in 0..50 {
            let p = password(&Opts { length: 12, ..Default::default() });
            assert_eq!(p.chars().count(), 12);
            assert!(p.chars().any(|c| c.is_ascii_lowercase()) && p.chars().any(|c| c.is_ascii_uppercase()));
            assert!(p.chars().any(|c| c.is_ascii_digit()) && p.chars().any(|c| SYMBOLS.contains(c)));
        }
        let p = password(&Opts { length: 64, symbols: false, easy: true, ..Default::default() });
        assert!(p.chars().all(|c| c.is_ascii_alphanumeric() && !AMBIGUOUS.contains(c)), "{p}");
        let p = password(&Opts { length: 2, lower: false, upper: false, digits: true, symbols: false, easy: false });
        assert_eq!(p.len(), 4, "at least 4");
        assert!(p.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(password(&Opts { length: 500, ..Default::default() }).chars().count(), 128);
        assert_ne!(password(&Opts::default()), password(&Opts::default()));
        let n = pin(6);
        assert!(n.len() == 6 && n.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn strength_estimates() {
        assert_eq!(strength("").score, 0);
        assert_eq!(strength("password").score, 0);
        assert_eq!(strength("Passwort123!").score, 0, "a common one with digits");
        assert_eq!(strength("qwertz").score, 0);
        assert_eq!(strength("aaaaaaaaaaaa").score, 0);
        assert!(strength("sonnenblume").score <= 1);
        assert!(strength("Tr4in-Kaffee").score >= 2);
        assert!(strength("k#9Lm2!vQx7@pZ4s").score >= 4);
        assert!(strength("korrekt pferd batterie heftklammer").score >= 3);
        let p = password(&Opts::default());
        assert_eq!(strength(&p).score, 4, "{p}");
    }
}
