# Pass Studio (Rust / Tauri)

> **Status: Pre-Alpha** — early version (0.x): it works, but things may still change or break. Version 1.0 will be the first stable one.

Passwords, secure notes and two-factor codes — the password manager and authenticator of the Studio family. Works
offline, no account, no server: everything is in **one encrypted file** (`.pstudio`). Put it in iCloud Drive, OneDrive or
Dropbox to use it on a second computer.
The native shell is Rust ([Tauri 2](https://tauri.app)); the UI is plain HTML/JS in `ui/`, with the same chrome and
controls as the other Studio apps.

## Features
- **Vault file** — create, open, lock; the last vault is offered at start; locks itself after a while without use
  (1–60 min, or when the window is hidden); change the master password
- **Logins and secure notes** — name, username, password (show / hide, old passwords kept), website, notes, folder,
  favourite; search, categories, folders
- **Attached files** — files in an entry (recovery keys, scans, certificates …), encrypted in the vault file like
  everything else; attach from a dialog or by dropping them on the entry, “Save as …” to get one out (up to 10 MB per
  file, 50 MB in all)
- **Passkeys** — per login a note where its passkey is kept (iPhone / iCloud Keychain, a YubiKey, another password
  manager …); such a login no longer counts as “without 2FA”. Pass Studio does not store or use passkeys itself — the
  private key never leaves that device (a desktop app can't be the system's passkey provider)
- **Authenticator (TOTP, RFC 6238)** — six or eight digits, 30 / 60 s, SHA1 / SHA256 / SHA512; from the secret, an
  `otpauth://` link, a **QR code in a screenshot** (file or clipboard) or a **Google Authenticator export**
  (`otpauth-migration://`, several accounts at once); codes with countdown, the next one in the last seconds;
  **QR code for the phone** to move an account to another app
- **Backup codes** — the one-time recovery codes a site gives for its 2FA, kept with the login (paste them as the
  site shows them); hidden until shown, copy one, mark it as used; a warning when only two are left
- **Auto-Type** — click into a login form (browser or any app), then “Auto-Type” in Pass Studio (Ctrl / Cmd+Shift+V):
  Pass Studio steps back and types username, Tab, password, Enter into that window — nothing goes over the clipboard.
  Per entry an own sequence, KeePass-like: `{USERNAME}` `{PASSWORD}` `{TOTP}` `{TITLE}` `{URL}`, keys `{TAB}`
  `{ENTER}` `{SPACE}` … (`{TAB 2}` = twice), `{DELAY 500}` waits. macOS: allow Pass Studio once under System
  Settings → Privacy & Security → Accessibility (again after an update, the app is not notarized); Linux: X11 (on
  Wayland only into X11 / XWayland windows)
- **Copying** — username, password, code, address; passwords and codes leave the clipboard again after 10–90 s
- **Password generator** — length, letters / digits / symbols, no look-alikes, PINs; strength estimate
- **Security check** — weak, reused and old passwords, logins without 2FA, with a score
- **Import / export** — CSV from Bitwarden, Chrome / Edge / Brave, Firefox, Safari / Apple Passwords, 1Password,
  KeePass and others (columns found by name, duplicates skipped); CSV export (with a warning: it is readable)
- **Two computers** — when the file changed elsewhere, the changes are merged before saving (per entry the newer one
  wins, deletions are kept); the first save of a session keeps a `.bak`
- All Studio themes and layouts, settings, customizable shortcuts, auto-hide bars, German / English; theme, layout and
  language shared with the other Studio apps

## Security
- The key comes from the master password with **Argon2id** (64 MiB, 3 passes, random 16-byte salt); the entries are
  encrypted with **XChaCha20-Poly1305** (fresh 24-byte nonce on every save). The plain file header (format, key
  settings, salt, nonce) is bound to the content: changing any byte makes opening fail. Nothing in the file shows how
  many entries there are or what they are called.
- The master password is never stored. **Forgotten = lost** — there is no reset.
- The window never gets the whole vault: the list has no secrets; a password or note comes only when shown, edited or
  copied, and the authenticator codes are computed in Rust. Attached files reach the window only as name and size; their
  content goes from the vault straight to the file the user picks. Locking drops the key and overwrites the secrets in memory.
- Pass Studio makes no network connections.

## MCP
Pass Studio is also an MCP server (started with `--mcp`, no window, MCP on stdin / stdout) — on purpose **without
anything from inside a vault**; an AI client never needs the master password.

- `generate_password` — a new random password or PIN.
- `password_strength` — score 0–4 and estimated bits (local estimate).
- `vault_info` — whether a file is a Pass Studio vault, with size, format and key settings (never opens it).

Claude Code: `claude mcp add pass-studio -- "/Applications/Pass Studio.app/Contents/MacOS/pass-studio" --mcp`.

## Layout
```
ui/                 index.html, app.js — the window; native.js, applogo.js, autohide.js, shortcuts.js, shared.js,
                    layouts.css (the same in every Studio app)
src-tauri/src/      main.rs — commands (vault, entries, codes, clipboard, import / export); vault.rs — the encrypted file and
                    merging; otp.rs — TOTP, otpauth links, Google export; qr.rs — QR codes from pictures and for the phone;
                    gen.rs — generator and strength; import.rs — CSV in / out; autotype.rs — Auto-Type sequences and typing; mcp.rs, mcp_tools.rs — MCP server;
                    shared.rs — theme / layout / language shared by the Studio apps; appicon.rs — Dock icon follows the theme
src-tauri/i18n/     en.json, de.json — all texts
```

## Build
Install Rust and Node, then `npx @tauri-apps/cli@2 icon app-icon.png` once and `npx @tauri-apps/cli@2 dev`.
`cargo test` in `src-tauri` runs the tests (vault round trip, tampering, merging two computers, RFC 6238 vectors, QR codes …).
Release builds for Windows / macOS / Linux come from GitHub Actions when you push a tag like `v0.1.0`.
