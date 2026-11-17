# Changelog

## 0.2.0 — 2026-11-17
- New: theme **Proton** — dark violet-grey with a violet accent, and the app logo in the violet fade of the Proton apps (menu bar, start page, Dock / taskbar).
- New: layout **Proton** — one calm frame: menu, tool bar, rail and side panels share the frame color without lines, the panels sit on the left, the work area is a rounded sheet inside the frame; roomy, no status bar. Works with every theme.

## 0.1.0 — 2026-11-16
**First version** — Pass Studio, the password manager and authenticator of the Studio family (Pre-Alpha).
- One encrypted vault file (`.pstudio`): Argon2id + XChaCha20-Poly1305, master password never stored; auto lock.
- Logins and secure notes with folders, favourites, search, password history.
- Authenticator codes (TOTP) from secret, link, QR code in a screenshot (file / clipboard) or Google Authenticator export;
  QR code to move an account to the phone.
- Copied passwords and codes leave the clipboard again; password / PIN generator with strength estimate.
- Security check (weak, reused, old, without 2FA); CSV import from browsers and other managers, CSV export.
- Two computers: changes in the file from elsewhere are merged before saving.
- MCP server (`--mcp`): generate_password, password_strength, vault_info — nothing from inside a vault.
- All Studio themes and layouts, German / English, customizable shortcuts.
