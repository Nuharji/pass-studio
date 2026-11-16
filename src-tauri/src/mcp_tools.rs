//! What Pass Studio offers over MCP (mcp.rs). On purpose **nothing from inside a vault**: no passwords, no codes, no
//! entry names — an AI client never needs the master password. It can make new passwords, rate one and tell whether a
//! file is a Pass Studio vault.

use crate::{gen, mcp, vault};
use serde_json::{json, Value};

pub fn run() { mcp::serve("pass-studio", env!("CARGO_PKG_VERSION"), &tools(), &call) }

fn tools() -> Vec<Value> {
    let b = |d: &str| json!({"type": "boolean", "description": d});
    vec![
        mcp::tool("generate_password", "A new random password from the system's random numbers (nothing is stored).",
            json!({"length": {"type": "integer", "description": "4–128 characters (default 20)"},
                "symbols": b("Use symbols like !#$% (default true)"), "digits": b("Use digits (default true)"),
                "upper": b("Use capital letters (default true)"), "lower": b("Use small letters (default true)"),
                "easy": b("Leave out characters that look alike: I l 1 O 0 o (default false)"),
                "pin": b("Only digits (a PIN); length 4–32")}), &[]),
        mcp::tool("password_strength", "How strong a password is: score 0 (very weak) to 4 (very strong) and the estimated bits. A rough estimate, done locally.",
            json!({"password": {"type": "string"}}), &["password"]),
        mcp::tool("vault_info", "Whether a file is a Pass Studio vault (.pstudio), with its size, format version and key settings. Never opens it — the content stays encrypted.",
            json!({"path": {"type": "string", "description": "Full path of the file"}}), &["path"]),
    ]
}

fn call(name: &str, args: &Value) -> Result<Value, String> {
    let flag = |k: &str, d: bool| args.get(k).and_then(Value::as_bool).unwrap_or(d);
    match name {
        "generate_password" => {
            let length = args.get("length").and_then(Value::as_u64).unwrap_or(20) as usize;
            if flag("pin", false) { return Ok(Value::String(gen::pin(length))); }
            let o = gen::Opts { length, lower: flag("lower", true), upper: flag("upper", true), digits: flag("digits", true), symbols: flag("symbols", true), easy: flag("easy", false) };
            Ok(Value::String(gen::password(&o)))
        }
        "password_strength" => {
            let pw = args.get("password").and_then(Value::as_str).ok_or("password is missing")?;
            let s = gen::strength(pw);
            let label = ["very weak", "weak", "fair", "strong", "very strong"][s.score as usize];
            Ok(json!({"score": s.score, "bits": s.bits, "rating": label}))
        }
        "vault_info" => {
            let p = mcp::path(args, "path")?;
            if !p.is_file() { return Err(format!("{}: not found", p.display())); }
            let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            match vault::info(&p) {
                Some(i) => Ok(json!({"vault": true, "bytes": size, "format": i.0, "kdf": "argon2id", "memory_kib": i.1.m, "passes": i.1.t, "lanes": i.1.p, "cipher": "xchacha20poly1305"})),
                None => Ok(json!({"vault": false, "bytes": size})),
            }
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools_answer() {
        let p = call("generate_password", &json!({"length": 30, "symbols": false})).unwrap();
        let p = p.as_str().unwrap();
        assert_eq!(p.len(), 30);
        assert!(p.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_eq!(call("generate_password", &json!({"pin": true, "length": 6})).unwrap().as_str().unwrap().len(), 6);
        assert_eq!(call("password_strength", &json!({"password": "123456"})).unwrap()["score"], 0);
        let d = std::env::temp_dir().join(format!("pass-mcp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("t.pstudio");
        let mut v = vault::create(&f, "pw", vault::Kdf { m: 8 * 1024, t: 1, p: 1 }).unwrap();
        v.put(vault::Entry { title: "Geheimer Name".into(), ..Default::default() });
        v.save().unwrap();
        let info = call("vault_info", &json!({"path": f})).unwrap();
        assert_eq!(info["vault"], true);
        assert!(!info.to_string().contains("Geheimer"), "nothing from inside");
        std::fs::write(d.join("x.txt"), "hallo").unwrap();
        assert_eq!(call("vault_info", &json!({"path": d.join("x.txt")})).unwrap()["vault"], false);
        assert!(call("vault_info", &json!({"path": "relativ"})).is_err());
        let _ = std::fs::remove_dir_all(d);
    }
}
