# Changelog

## 0.5.0 — 2026-12-30
- Knowunity design: **its own app icon with Pavi**, the new mascot of the Studio AI (a round blue glow ball with big eyes,
  a waving arm and a star on its antenna) on the lilac tile, with the app's letters as a white badge — in the Dock /
  taskbar; in the window Pavi peeks out of the big logo tile (applogo.js, the same in every app).

## 0.4.0 — 2026-12-12
- New: **the layouts are now really built differently**, not just other corners: **Modern** has one bar for menu and
  options and the tools as a dock below the work area; **CLI** puts the menu as a status line at the bottom (like tmux)
  and starts the options bar with a prompt; **Focus** has one slim bar and the tool rail waits at the left edge until you
  point at it; **Mirrored** has the options bar below the work area; **Proton** shows the menus as a list in a sidebar on
  the left, with the big action button on top. **Custom** combines all of it (menu bar top / bottom / sidebar / pill, one
  or two bars, options bar top / bottom, tool rail left / right / bottom / floating, corners „Pill“). The previews in the
  layout picker show the new structure.
- New: **Knowunity** theme and layout, in the style of the Knowunity app: dark night blue with its lilac accent (dark
  letters on lilac), pill buttons standing on a ledge, the menus as a floating pill tab bar at the bottom, the work area
  and panels as big rounded cards, heavy headings. The app logo follows the theme.

## 0.3.0 — 2026-11-30
- New: **Auto-Type** — fills in a login without the clipboard: click into the login field (browser or any app), switch
  to Pass Studio and press “Auto-Type” (Ctrl / Cmd+Shift+V, also in the right-click menu): Pass Studio steps back and
  types username, Tab, password, Enter into that window. An entry can have its own sequence (`{USERNAME}`,
  `{PASSWORD}`, `{TOTP}`, `{TAB}`, `{ENTER}`, `{DELAY 500}` …); username, password or code alone are in the Edit menu.
  macOS asks once for the Accessibility permission.
- New: **backup codes** — keep the one-time recovery codes of a site's 2FA with the login: paste them as the site
  shows them (numbering and columns are understood), show / copy each one, mark it as used; a warning when only two
  are left. The CSV export puts the unused ones at the end of the notes.
- New: **attached files** — keep files (recovery keys, scans, certificates …) in an entry, encrypted inside the vault
  (up to 10 MB each, 50 MB in all); attach with the button or by dropping files on the entry, “Save as …” writes a
  readable copy (with a warning), remove with the bin.
- New: **passkeys** — a login can note where its passkey is kept (device, security key, other password manager); the
  security check no longer counts it as “without 2FA”, the CSV export adds it to the notes. Pass Studio does not keep or
  use the passkey itself.
- Fixed: with many open tabs the right panel / dock no longer gets pushed out of the window (layouts with the panels beside the work area, e.g. Focus, Proton, Custom).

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
