//! Authenticator codes (TOTP, RFC 6238): the secret as Base32, `otpauth://totp/…` links (what the QR codes of the
//! websites contain) and `otpauth-migration://offline?data=…` (the export of Google Authenticator, several accounts in
//! one QR code).

use crate::vault::Otp;
use hmac::{Hmac, Mac};

/// Base32 (RFC 4648) to bytes; spaces, dashes and padding are ignored, case doesn't matter.
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u64, 0u32);
    for c in s.chars().filter(|c| !matches!(c, ' ' | '-' | '=' | '\t' | '\n' | '\r')) {
        let v = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u64 - 'A' as u64,
            c @ '2'..='7' => c as u64 - '2' as u64 + 26,
            _ => return None,
        };
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

pub fn base32_encode(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut buf, mut bits) = (0u64, 0u32);
    for &x in b {
        buf = (buf << 8) | x as u64;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 { out.push(A[((buf << (5 - bits)) & 31) as usize] as char); }
    out
}

fn hmac_of(algo: &str, key: &[u8], msg: &[u8]) -> Vec<u8> {
    macro_rules! run { ($h:ty) => {{ let mut m = <Hmac<$h>>::new_from_slice(key).expect("any key length"); m.update(msg); m.finalize().into_bytes().to_vec() }} }
    match algo {
        "SHA256" => run!(sha2::Sha256),
        "SHA512" => run!(sha2::Sha512),
        _ => run!(sha1::Sha1),
    }
}

/// The code for a moment (seconds since 1970).
pub fn code_at(otp: &Otp, unix: u64) -> Option<String> {
    let key = base32_decode(&otp.secret)?;
    let period = otp.period.max(1);
    let h = hmac_of(&otp.algo, &key, &(unix / period).to_be_bytes());
    let o = (h[h.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    let digits = otp.digits.clamp(6, 8);
    Some(format!("{:0width$}", bin % 10u32.pow(digits), width = digits as usize))
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            // Bytes, not &str slicing: a multi-byte letter after '%' must not panic.
            if let Some(v) = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) { out.push(v); i += 3; continue; }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn pct_encode(s: &str) -> String {
    s.bytes().map(|c| if c.is_ascii_alphanumeric() || b"-._~".contains(&c) { (c as char).to_string() } else { format!("%{c:02X}") }).collect()
}

/// Checks a secret and returns it cleaned up (Base32, upper case, no spaces).
pub fn clean_secret(s: &str) -> Option<String> {
    let key = base32_decode(s)?;
    // At least 80 bits (16 Base32 letters, what the shortest real secrets have): a pasted word is not a secret.
    (key.len() >= 10).then(|| base32_encode(&key))
}

/// Reads what the user pasted: an `otpauth://totp/…` link or just the secret.
pub fn parse(input: &str) -> Result<Otp, String> {
    let s = input.trim();
    if !s.to_ascii_lowercase().starts_with("otpauth://") {
        let secret = clean_secret(s).ok_or("otp-bad")?;
        return Ok(Otp { secret, digits: 6, period: 30, algo: "SHA1".into(), ..Default::default() });
    }
    let rest = &s["otpauth://".len()..];
    let (kind, rest) = rest.split_once('/').ok_or("otp-bad")?;
    if !kind.eq_ignore_ascii_case("totp") { return Err("otp-hotp".into()); }
    let (label, query) = rest.split_once('?').unwrap_or((rest, ""));
    let label = pct_decode(label);
    let mut otp = Otp { digits: 6, period: 30, algo: "SHA1".into(), ..Default::default() };
    let (mut issuer, mut account) = match label.split_once(':') {
        Some((i, a)) => (i.trim().to_string(), a.trim().to_string()),
        None => (String::new(), label.trim().to_string()),
    };
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = pct_decode(v);
        match k.to_ascii_lowercase().as_str() {
            "secret" => otp.secret = clean_secret(&v).ok_or("otp-bad")?,
            "issuer" => if !v.trim().is_empty() { issuer = v.trim().to_string() },
            "digits" => otp.digits = v.parse().ok().filter(|d| (6..=8).contains(d)).ok_or("otp-bad")?,
            "period" => otp.period = v.parse().ok().filter(|p| (1..=600).contains(p)).ok_or("otp-bad")?,
            "algorithm" => otp.algo = match v.to_ascii_uppercase().as_str() { a @ ("SHA1" | "SHA256" | "SHA512") => a.to_string(), _ => return Err("otp-bad".into()) },
            _ => {}
        }
    }
    if otp.secret.is_empty() { return Err("otp-bad".into()); }
    if account.is_empty() { account = issuer.clone(); }
    otp.issuer = issuer;
    otp.label = account;
    Ok(otp)
}

/// The link for this secret (to move it into another authenticator app).
pub fn uri(otp: &Otp) -> String {
    let label = if otp.issuer.is_empty() { pct_encode(&otp.label) } else { format!("{}:{}", pct_encode(&otp.issuer), pct_encode(&otp.label)) };
    let mut s = format!("otpauth://totp/{label}?secret={}", otp.secret);
    if !otp.issuer.is_empty() { s += &format!("&issuer={}", pct_encode(&otp.issuer)); }
    if otp.algo != "SHA1" { s += &format!("&algorithm={}", otp.algo); }
    if otp.digits != 6 { s += &format!("&digits={}", otp.digits); }
    if otp.period != 30 { s += &format!("&period={}", otp.period); }
    s
}

/* ---------- Google Authenticator export: a protobuf message (MigrationPayload) in Base64 ---------- */

fn varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let x = *b.get(*i)?;
        *i += 1;
        v |= ((x & 0x7f) as u64) << shift;
        if x & 0x80 == 0 { return Some(v); }
    }
    None
}

/// The fields of one protobuf message: (field number, varint value or bytes).
fn fields(b: &[u8]) -> Option<Vec<(u64, Result<u64, &[u8]>)>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let tag = varint(b, &mut i)?;
        match tag & 7 {
            0 => out.push((tag >> 3, Ok(varint(b, &mut i)?))),
            2 => {
                let n = varint(b, &mut i)? as usize;
                let part = b.get(i..i.checked_add(n)?)?;
                i += n;
                out.push((tag >> 3, Err(part)));
            }
            1 => i += 8,
            5 => i += 4,
            _ => return None,
        }
    }
    Some(out)
}

/// All TOTP accounts of an `otpauth-migration://` link (counter-based ones are skipped).
pub fn parse_migration(link: &str) -> Result<Vec<Otp>, String> {
    use base64::Engine;
    let data = link.split_once("data=").map(|x| x.1).ok_or("otp-bad")?;
    let data = pct_decode(data.split('&').next().unwrap_or(""));
    let raw = base64::engine::general_purpose::STANDARD.decode(data.trim().replace(' ', "+"))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(data.trim().trim_end_matches('=')))
        .map_err(|_| "otp-bad")?;
    let mut list = Vec::new();
    for (n, v) in fields(&raw).ok_or("otp-bad")? {
        let (1, Err(p)) = (n, v) else { continue };
        let mut otp = Otp { digits: 6, period: 30, algo: "SHA1".into(), ..Default::default() };
        let mut totp = true;
        for (k, v) in fields(p).ok_or("otp-bad")? {
            match (k, v) {
                (1, Err(s)) => otp.secret = base32_encode(s),
                (2, Err(s)) => otp.label = String::from_utf8_lossy(s).into_owned(),
                (3, Err(s)) => otp.issuer = String::from_utf8_lossy(s).into_owned(),
                (4, Ok(a)) => otp.algo = match a { 2 => "SHA256", 3 => "SHA512", _ => "SHA1" }.into(),
                (5, Ok(d)) => otp.digits = if d == 2 { 8 } else { 6 },
                (6, Ok(t)) => totp = t != 1,   // 1 = HOTP
                _ => {}
            }
        }
        // The name is often "Issuer:account".
        if let Some((i, a)) = otp.label.clone().split_once(':') {
            if otp.issuer.is_empty() { otp.issuer = i.trim().to_string(); }
            otp.label = a.trim().to_string();
        }
        if totp && !otp.secret.is_empty() { list.push(otp); }
    }
    if list.is_empty() { return Err("otp-bad".into()); }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rfc(algo: &str, secret: &[u8]) -> Otp {
        Otp { secret: base32_encode(secret), digits: 8, period: 30, algo: algo.into(), ..Default::default() }
    }

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238, appendix B
        let s1 = rfc("SHA1", b"12345678901234567890");
        let s256 = rfc("SHA256", b"12345678901234567890123456789012");
        let s512 = rfc("SHA512", b"1234567890123456789012345678901234567890123456789012345678901234");
        for (t, a, b, c) in [(59, "94287082", "46119246", "90693936"), (1111111109, "07081804", "68084774", "25091201"),
            (1234567890, "89005924", "91819424", "93441116"), (20000000000, "65353130", "77737706", "47863826")] {
            assert_eq!(code_at(&s1, t).unwrap(), a);
            assert_eq!(code_at(&s256, t).unwrap(), b);
            assert_eq!(code_at(&s512, t).unwrap(), c);
        }
        let mut six = s1.clone();
        six.digits = 6;
        assert_eq!(code_at(&six, 59).unwrap(), "287082");
    }

    #[test]
    fn base32_both_ways() {
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32_decode("mzxw 6ytb oi======").unwrap(), b"foobar");
        assert!(base32_decode("not base32!").is_none());
        assert_eq!(clean_secret("jbsw y3dp ehpk 3pxp").unwrap(), "JBSWY3DPEHPK3PXP");
        assert!(clean_secret("AB").is_none(), "too short");
    }

    #[test]
    fn links() {
        let o = parse("otpauth://totp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30").unwrap();
        assert_eq!((o.issuer.as_str(), o.label.as_str(), o.digits, o.period), ("ACME Co", "john.doe@email.com", 6, 30));
        assert_eq!(o.secret, "HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ");
        assert_eq!(parse(&uri(&o)).unwrap(), o, "the link goes back and forth");
        let o = parse("otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=sha256").unwrap();
        assert_eq!((o.digits, o.period, o.algo.as_str(), o.label.as_str()), (8, 60, "SHA256", "Example"));
        assert_eq!(parse("JBSW Y3DP EHPK 3PXP").unwrap().secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(parse("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1").err().unwrap(), "otp-hotp");
        assert!(parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=12").is_err());
        assert!(parse("otpauth://totp/x?issuer=a").is_err());
        assert!(parse("hallo welt").is_err());
        assert_eq!(pct_decode("a%C3%A4%"), "aä%");
        assert_eq!(pct_decode("%€x"), "%€x", "no panic on a letter after %");
    }

    #[test]
    fn google_export() {
        use base64::Engine;
        // MigrationPayload with two accounts: TOTP (SHA1, 6 digits) and a HOTP one that is skipped.
        let otp = |secret: &[u8], name: &str, issuer: &str, typ: u8| {
            let mut m = vec![0x0a, secret.len() as u8];
            m.extend_from_slice(secret);
            m.extend([0x12, name.len() as u8]);
            m.extend_from_slice(name.as_bytes());
            m.extend([0x1a, issuer.len() as u8]);
            m.extend_from_slice(issuer.as_bytes());
            m.extend([0x20, 1, 0x28, 1, 0x30, typ]);
            let mut out = vec![0x0a, m.len() as u8];
            out.extend(m);
            out
        };
        let mut payload = otp(b"Hello!\xde\xad\xbe\xef", "GitHub:me@x.de", "GitHub", 2);
        payload.extend(otp(b"other123", "hotp", "", 1));
        payload.extend([0x10, 1, 0x18, 1]);
        let data = base64::engine::general_purpose::STANDARD.encode(&payload);
        let link = format!("otpauth-migration://offline?data={}", pct_encode(&data));
        let list = parse_migration(&link).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!((list[0].issuer.as_str(), list[0].label.as_str()), ("GitHub", "me@x.de"));
        assert_eq!(base32_decode(&list[0].secret).unwrap(), b"Hello!\xde\xad\xbe\xef");
        assert!(parse_migration("otpauth-migration://offline?data=%%%").is_err());
    }
}
