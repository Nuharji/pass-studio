/* Pass Studio — passwords and authenticator codes (Studio family). Same chrome as the other apps: menus from MENUS with
   customizable shortcuts, option bar, tool rail, side panel, status bar, settings, shared theme, layout and language.
   Rust (main.rs, vault.rs) keeps the vault: the window gets the list without secrets; a password, a note or a code
   comes only when it is shown, edited or copied. Locked = Rust has dropped the key; nothing secret stays here. */
'use strict';
const $ = s => document.querySelector(s), $$ = s => [...document.querySelectorAll(s)];
const STORE = 'pass-studio.v1';
const invoke = window.__TAURI__ ? window.__TAURI__.core.invoke : null;
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const baseName = p => String(p).split(/[\\/]/).pop();
const vaultName = p => baseName(p).replace(/\.pstudio$/i, '');
const SV = p => `<svg class="i" viewBox="0 0 24 24">${p}</svg>`;

/* ================= Texts ================= */
let I18N = {en: {}, de: {}}, lang = 'en';
function t(key, vars) {
  let s = (I18N[lang] && I18N[lang][key]) ?? I18N.en[key] ?? key;
  if (vars) for (const k in vars) s = s.split('{' + k + '}').join(vars[k]);
  return s;
}
const ARROWS = {ArrowLeft: '←', ArrowRight: '→', ArrowUp: '↑', ArrowDown: '↓'};
const fmtKey = k => {
  let s = String(k).replace(/Arrow(Left|Right|Up|Down)/g, m => ARROWS[m]);
  return lang === 'de' ? s.replace(/Ctrl/g, 'Strg').replace(/Shift/g, 'Umschalt').replace(/Space/g, 'Leertaste').replace(/Delete/g, 'Entf') : s;
};
async function loadTexts() {
  if (invoke) { I18N = await invoke('texts'); return; }
  const get = l => fetch(`../src-tauri/i18n/${l}.json`).then(r => r.json()).catch(() => ({}));
  I18N = {en: await get('en'), de: await get('de')};
}
const loc = () => lang === 'de' ? 'de-DE' : 'en-GB';
const fmtDate = ms => ms ? new Date(ms).toLocaleString(loc(), {dateStyle: 'medium', timeStyle: 'short'}) : '–';
/* Errors from Rust: known codes have their own text. */
const errText = e => { const s = String(e && e.message || e); return I18N.en['err.' + s] ? t('err.' + s) : s; };

/* ================= Settings and state ================= */
const THEMES = ['dark', 'light', 'github', 'github-dark', 'cli', 'cli-amber', 'cli-cyan', 'cli-magenta', 'cli-white', 'midnight', 'dusk', 'graphite', 'contrast', 'sand', 'rose', 'proton', 'knowunity'];
const DEF = {keys: {}, autoHide: false, lang: 'auto', theme: 'dark', side: true, dock: true, lockMin: 5, lockOnHide: false, clearSec: 30, typeDelay: 500,
  gen: {length: 20, lower: true, upper: true, digits: true, symbols: true, easy: false}, genPin: false, pinLen: 6};
let settings = {...DEF}, recent = [], lastVault = '', booted = false;
const effectiveLang = () => settings.lang === 'auto' ? ((navigator.language || 'en').toLowerCase().startsWith('de') ? 'de' : 'en') : settings.lang;
function saveState() { try { localStorage.setItem(STORE, JSON.stringify({settings, recent, lastVault})); } catch (e) {} }
function addRecent(path) {
  recent = [{path, name: vaultName(path)}, ...recent.filter(r => r.path !== path)].slice(0, 6);
  lastVault = path; saveState();
}

let vaultPath = null, items = [], view = 'all', secFilter = 'weak', query = '';
let selId = null, mode = 'view', entry = null, shown = new Set(), codes = {}, formDirty = false;
const unlocked = () => vaultPath != null;
const sel = () => items.find(i => i.id === selId) || null;

/* ================= Opening, creating, locking ================= */
let lockTarget = null;   // the vault the lock screen offers
async function unlock(path, password) {
  const btn = $('#unlockBtn'); if (btn) { btn.disabled = true; btn.textContent = t('lock.opening'); }
  try {
    const r = await invoke('vault_unlock', {path, password});
    opened(r);
  } catch (e) {
    const s = String(e);
    if (btn) { btn.disabled = false; btn.textContent = t('lock.unlock'); }
    const inp = $('#pw');
    if (s === 'wrong-password' && inp) { inp.value = ''; inp.classList.remove('shake'); void inp.offsetWidth; inp.classList.add('shake'); inp.focus(); }
    $('#lockErr').textContent = errText(e);
  }
}
function opened(r) {
  vaultPath = r.path; items = r.items; addRecent(r.path);
  selId = null; entry = null; mode = 'view'; shown.clear(); query = ''; $('#q').value = '';
  view = 'all'; activity();
  document.body.classList.remove('locked');
  renderAll(); tick();
  $('#listBox').focus();
}
async function lock(reason) {
  if (!unlocked()) return;
  if (invoke) await invoke('vault_lock').catch(() => {});
  vaultPath = null; items = []; entry = null; selId = null; codes = {}; shown.clear(); formDirty = false; mode = 'view';
  if ($('#modal').classList.contains('show')) closeModal(true);
  document.body.classList.add('locked');
  lockTarget = lastVault;
  renderAll();
  if (reason) toast(t(reason));
}
async function openVault(path) {
  if (!path) { path = await invoke('pick_vault', {label: t('file.vault')}).catch(() => null); if (!path) return; }
  const kind = await invoke('vault_check', {path}).catch(() => 'missing');
  if (kind !== 'vault') return toast(t(kind === 'missing' ? 'err.missing' : 'err.not-a-vault'));
  if (unlocked()) { if (path === vaultPath) return; if (!await mayLeave()) return; await lock(); }
  lockTarget = path; renderLock(); setTimeout(() => $('#pw') && $('#pw').focus(), 30);
}
function newVault() {
  let path = '';
  const draw = () => {
    modal(t('a.newVault'), `<p class="hint">${esc(t('new.hint'))}</p>
      <label class="lbl hint">${esc(t('new.file'))}</label>
      <div class="inrow"><input class="field-in" id="nvPath" readonly value="${esc(path)}" placeholder="${esc(t('new.pickFile'))}"><button class="btn-sm" id="nvPick">${esc(t('new.choose'))}</button></div>
      <form class="form" id="nvForm" autocomplete="off">
      <label class="lbl">${esc(t('new.password'))}</label><input class="field-in" id="nvPw" type="password" autocomplete="new-password">
      <div class="strength" id="nvStrength"></div>
      <label class="lbl">${esc(t('new.repeat'))}</label><input class="field-in" id="nvPw2" type="password" autocomplete="new-password">
      <div class="warnbox">${esc(t('new.warn'))}</div>
      <label class="switch"><input type="checkbox" id="nvOk"><span></span>${esc(t('new.understood'))}</label>
      <div class="err" id="nvErr"></div></form>`);
    $('#modalFoot').hidden = false;
    $('#modalFoot').innerHTML = `<span class="flex"></span><button class="btn-sm" id="nvCancel">${esc(t('ui.cancel'))}</button><button class="btn-sm primary" id="nvGo">${esc(t('new.create'))}</button>`;
    $('#nvCancel').onclick = () => closeModal();
    $('#nvPick').onclick = async () => { const p = await invoke('pick_new_vault', {name: t('new.defaultName'), label: t('file.vault')}).catch(() => null); if (p) { path = p; $('#nvPath').value = p; } };
    $('#nvPw').oninput = () => meter($('#nvPw').value, $('#nvStrength'));
    $('#nvForm').onsubmit = e => { e.preventDefault(); go(); };
    const go = async () => {
      const pw = $('#nvPw').value, err = $('#nvErr');
      if (!path) return err.textContent = t('new.noFile');
      if ([...pw].length < 8) return err.textContent = t('err.too-short');
      if (pw !== $('#nvPw2').value) return err.textContent = t('new.mismatch');
      if (!$('#nvOk').checked) return err.textContent = t('new.confirmWarn');
      $('#nvGo').disabled = true; $('#nvGo').textContent = t('lock.opening');
      try {
        if (unlocked()) await lock();
        const r = await invoke('vault_create', {path, password: pw});
        closeModal(true); opened(r); toast(t('toast.created'));
      } catch (e) { err.textContent = errText(e); $('#nvGo').disabled = false; $('#nvGo').textContent = t('new.create'); }
    };
    $('#nvGo').onclick = go;
    setTimeout(() => $('#nvPw').focus(), 30);
  };
  invoke('default_dir').then(d => { if (d) path = d.replace(/[\\/]$/, '') + (d.includes('\\') ? '\\' : '/') + t('new.defaultName') + '.pstudio'; draw(); }).catch(draw);
}

/* ================= Auto lock ================= */
let lastActive = Date.now();
const activity = () => { lastActive = Date.now(); };
['mousedown', 'keydown', 'wheel', 'mousemove'].forEach(ev => window.addEventListener(ev, activity, {passive: true, capture: true}));
document.addEventListener('visibilitychange', () => { if (document.hidden && settings.lockOnHide) lock('toast.lockedHidden'); });

/* ================= Codes: computed in Rust, asked every second ================= */
let ticking = false;
async function tick() {
  if (!unlocked() || !invoke || ticking) return updateLockStatus();
  if (settings.lockMin > 0 && Date.now() - lastActive > settings.lockMin * 60000) return lock('toast.lockedIdle');
  updateLockStatus();
  if (!items.some(i => i.otp)) return;
  ticking = true;
  try {
    const list = await invoke('otp_codes');
    codes = {}; list.forEach(c => codes[c.id] = c);
    paintCodes();
  } catch (e) { if (String(e) === 'locked') lock(); }
  ticking = false;
}
setInterval(tick, 1000);
const fmtCode = c => c.length === 6 ? c.slice(0, 3) + ' ' + c.slice(3) : c.length === 8 ? c.slice(0, 4) + ' ' + c.slice(4) : c;
function ring(c) {
  const r = 12, len = 2 * Math.PI * r, left = c ? c.left : 0, per = c ? c.period : 30;
  return `<svg class="ring${left <= 5 ? ' low' : ''}" viewBox="0 0 30 30"><circle class="bg" cx="15" cy="15" r="${r}"/><circle class="fg" cx="15" cy="15" r="${r}" stroke-dasharray="${len}" stroke-dashoffset="${len * (1 - left / per)}"/></svg>`;
}
/* Updates the codes in place (no new elements: no flicker, the selection stays). */
function paintCodes() {
  $$('[data-code]').forEach(el => {
    const c = codes[el.dataset.code]; if (!c) return;
    const low = c.left <= 5;
    const code = el.querySelector('.code'); if (code) { code.textContent = fmtCode(c.code); code.classList.toggle('low', low); }
    const next = el.querySelector('.code-next'); if (next) next.textContent = low ? t('codes.next', {c: fmtCode(c.next)}) : t('codes.left', {n: c.left});
    const rg = el.querySelector('.ring');
    if (rg) {
      const fg = rg.querySelector('.fg'), len = 2 * Math.PI * 12;
      rg.classList.toggle('low', low);
      // A new period: jump back without the animation.
      if (c.left === c.period || c.left > (+rg.dataset.left || 0)) { fg.style.transition = 'none'; fg.getBoundingClientRect(); }
      fg.style.strokeDashoffset = len * (1 - c.left / c.period);
      if (fg.style.transition === 'none') requestAnimationFrame(() => fg.style.transition = '');
      rg.dataset.left = c.left;
    }
  });
}

/* ================= Filtering ================= */
const VIEWS = ['all', 'fav', 'logins', 'notes', 'codes', 'security'];
const isWeak = i => i.pass && i.score <= 1, isOld = i => i.pass && i.age >= 365, no2fa = i => i.kind === 'login' && i.pass && !i.otp && !i.passkey;
const SEC = {weak: isWeak, reused: i => i.reused > 0, old: isOld, no2fa};
function inView(i, v = view) {
  if (v === 'fav') return i.fav;
  if (v === 'logins') return i.kind === 'login';
  if (v === 'notes') return i.kind === 'note';
  if (v === 'codes') return i.otp;
  if (v === 'security') return SEC[secFilter](i);
  if (v.startsWith('folder:')) return i.folder === v.slice(7);
  return true;
}
const matches = (i, q) => !q || [i.title, i.user, i.host, i.url, i.folder, i.issuer].some(s => String(s).toLowerCase().includes(q));
function visible() {
  const q = query.trim().toLowerCase();
  return items.filter(i => inView(i) && matches(i, q))
    .sort((a, b) => (view === 'all' ? b.fav - a.fav : 0) || a.title.localeCompare(b.title, loc(), {sensitivity: 'base'}));
}
const folders = () => [...new Set(items.map(i => i.folder).filter(Boolean))].sort((a, b) => a.localeCompare(b, loc()));

/* ================= Rendering ================= */
const hue = s => { let h = 0; for (const c of String(s)) h = (h * 31 + c.codePointAt(0)) % 360; return h; };
const avatar = (i, big) => `<div class="av${big ? ' big' : ''}" style="background:hsl(${hue(i.host || i.title)} 45% 42%)">${esc((i.title || i.host || '?').trim().charAt(0) || '?')}</div>`;
const scoreClass = s => s <= 1 ? 'bad' : s === 2 ? 'mid' : 'ok';
function renderAll() {
  renderSide(); renderList(); renderDetail(); renderLock(); updateTitle(); updateStatus(); syncDisabled();
}
function renderSide() {
  const box = $('#side');
  if (!unlocked()) { box.innerHTML = ''; return; }
  const n = v => items.filter(i => inView(i, v)).length;
  const warn = items.some(i => isWeak(i) || i.reused);
  const nav = (v, icon, label, count) => `<button class="nav${view === v ? ' active' : ''}" data-view="${esc(v)}">${ICONS[icon]}<span>${esc(label)}</span>${count}</button>`;
  let h = nav('all', 'all', t('view.all'), `<span class="n">${items.length}</span>`)
    + nav('fav', 'star', t('view.fav'), `<span class="n">${n('fav')}</span>`)
    + nav('logins', 'key', t('view.logins'), `<span class="n">${n('logins')}</span>`)
    + nav('notes', 'note', t('view.notes'), `<span class="n">${n('notes')}</span>`)
    + nav('codes', 'clock', t('view.codes'), `<span class="n">${n('codes')}</span>`)
    + nav('security', 'shield', t('view.security'), warn ? '<span class="warn-dot"></span>' : '');
  const fs = folders();
  if (fs.length) h += `<div class="nav-sect">${esc(t('view.folders'))}</div>` + fs.map(f => nav('folder:' + f, 'folder', f, `<span class="n">${items.filter(i => i.folder === f).length}</span>`)).join('');
  box.innerHTML = h;
}
$('#side').addEventListener('click', e => { const b = e.target.closest('[data-view]'); if (b) setView(b.dataset.view); });
async function setView(v) {
  if (v === view) return;
  if (!await mayLeave()) return;
  view = v; mode = 'view'; formDirty = false;
  renderSide(); renderList();
  if (selId && !visible().some(i => i.id === selId)) select(null);
}
function renderList() {
  const head = $('#listHead'), box = $('#listBox');
  if (!unlocked()) { head.innerHTML = ''; box.innerHTML = ''; return; }
  const list = visible();
  const title = view.startsWith('folder:') ? view.slice(7) : t('view.' + view);
  head.innerHTML = `<b>${esc(title)}</b><span>${esc(t('list.count', {n: list.length}))}</span>`;
  if (view === 'security') return renderSecurity(list);
  if (view === 'codes') {
    box.innerHTML = list.length ? `<div class="codes">${list.map(i => `<div class="codecard${i.id === selId ? ' sel' : ''}" data-id="${esc(i.id)}" data-code="${esc(i.id)}" title="${esc(t('codes.clickCopy'))}">
      ${avatar(i)}<div class="txt"><div class="ttl">${esc(i.issuer || i.title)}</div><div class="sub">${esc(i.user || i.title)}</div>
      <div class="code">${codes[i.id] ? esc(fmtCode(codes[i.id].code)) : '··· ···'}</div><div class="code-next"></div></div>${ring(codes[i.id])}</div>`).join('')}</div>`
      : emptyHtml(t('codes.empty'), [['addCode', 'primary'], ['qrFromClipboard'], ['qrFromFile']]);
    paintCodes();
    return;
  }
  if (!list.length) {
    box.innerHTML = query ? `<div class="empty">${esc(t('list.noMatch'))}</div>` : items.length ? `<div class="empty">${esc(t('list.emptyView'))}</div>`
      : emptyHtml(t('list.empty'), [['newLogin', 'primary'], ['newNote'], ['importCsv']]);
    return;
  }
  box.innerHTML = list.map(i => rowHtml(i)).join('');
}
const emptyHtml = (text, acts) => `<div class="empty"><p>${esc(text)}</p><p class="empty-actions">${acts.map(([a, c]) => `<button class="btn-sm${c ? ' ' + c : ''}" data-act="${a}">${esc(t('a.' + a))}</button>`).join(' ')}</p></div>`;
function rowHtml(i, extra = '') {
  const tags = (i.fav ? `<span class="star">${ICONS.starFill}</span>` : '') + (i.otp ? `<span title="${esc(t('list.has2fa'))}">${ICONS.clock}</span>` : '') + (i.files ? `<span title="${esc(t('list.hasFiles'))}">${ICONS.clip}</span>` : '') + (i.kind === 'note' ? ICONS.note : '');
  return `<div class="row${i.id === selId ? ' sel' : ''}" data-id="${esc(i.id)}">${avatar(i)}<div class="txt"><div class="ttl">${esc(i.title)}</div>
    <div class="sub">${esc(i.kind === 'note' ? t('kind.note') : i.user || i.host || '—')}</div></div>${extra}<div class="tags">${tags}</div></div>`;
}
function renderSecurity(list) {
  const logins = items.filter(i => i.pass);
  const counts = Object.fromEntries(Object.keys(SEC).map(k => [k, items.filter(SEC[k]).length]));
  // A rough score: share of passwords without problems (2FA missing counts half).
  const bad = logins.filter(i => isWeak(i) || i.reused || isOld(i)).length;
  const score = logins.length ? Math.round(100 * (logins.length - bad - counts.no2fa * 0.15) / logins.length) : 100;
  const s = Math.max(0, Math.min(100, score)), color = s >= 80 ? 'var(--ok)' : s >= 50 ? 'var(--warn)' : 'var(--danger)';
  const card = (k, cls) => `<button class="sec-card ${counts[k] ? cls : ''}${secFilter === k ? ' on' : ''}" data-sec-filter="${k}"><b>${counts[k]}</b><span>${esc(t('sec.' + k))}</span></button>`;
  const badge = i => secFilter === 'weak' ? `<span class="badge bad">${esc(t('strength.' + i.score))}</span>`
    : secFilter === 'reused' ? `<span class="badge mid">${esc(t('sec.reusedN', {n: i.reused + 1}))}</span>`
    : secFilter === 'old' ? `<span class="badge mid">${esc(t('sec.days', {n: i.age}))}</span>` : `<span class="badge mid">${esc(t('sec.no2faShort'))}</span>`;
  $('#listBox').innerHTML = `<div class="sec"><div class="score"><span class="big">${s}</span><div class="flex"><div>${esc(t('sec.score'))}</div>
    <div class="meter"><i style="width:${s}%;background:${color}"></i></div></div></div>
    <div class="sec-cards">${card('weak', 'bad')}${card('reused', 'bad')}${card('old', 'mid')}${card('no2fa', 'mid')}</div>
    <p class="hint">${esc(t('sec.hint.' + secFilter))}</p></div>` + (list.length ? list.map(i => rowHtml(i, badge(i))).join('') : `<div class="empty">${esc(t('sec.none'))}</div>`);
}
$('#listBox').addEventListener('click', e => {
  const f = e.target.closest('[data-sec-filter]');
  if (f) { secFilter = f.dataset.secFilter; renderList(); return; }
  const r = e.target.closest('[data-id]'); if (!r) return;
  select(r.dataset.id);
  if (view === 'codes') copyField('otp', r.dataset.id);
});
$('#listBox').addEventListener('dblclick', e => { const r = e.target.closest('.row[data-id]'); if (r) run(sel() && sel().pass ? 'copyPass' : 'editEntry'); });

async function mayLeave() {
  if (mode === 'view' || !formDirty) return true;
  return ask(t('confirm.discard'), t('confirm.discardOk'));
}
async function select(id, keepMode) {
  if (id === selId && keepMode) return;
  if (id !== selId && !await mayLeave()) return;
  selId = id; shown.clear(); entry = null; formDirty = false;
  if (!keepMode) mode = 'view';
  $$('#listBox [data-id]').forEach(el => el.classList.toggle('sel', el.dataset.id === id));
  if (id && invoke) entry = await invoke('entry_get', {id}).catch(() => null);
  if (selId !== id) return;   // another click came first
  if (id && settings.dock === false) { settings.dock = true; applySettings(); }
  renderDetail(); syncDisabled(); updateStatus();
  const row = $(`#listBox [data-id="${CSS.escape(id || '')}"]`); if (row) row.scrollIntoView({block: 'nearest'});
}
function move(dir) {
  const list = visible(); if (!list.length) return;
  const k = list.findIndex(i => i.id === selId);
  select(list[Math.max(0, Math.min(list.length - 1, k < 0 ? 0 : k + dir))].id);
}

/* ---------- The entry (right) ---------- */
function renderDetail() {
  const box = $('#detail');
  if (!unlocked()) { box.innerHTML = ''; return; }
  if (mode === 'edit' || mode === 'new') return renderForm();
  const i = sel(), e = entry;
  if (!i || !e) { box.innerHTML = `<div class="empty">${esc(t(items.length ? 'detail.pick' : 'detail.nothing'))}</div>`; return; }
  const btn = (act, icon, title) => `<button class="ibtn" data-act="${act}" title="${esc(title || tip(act))}">${ICONS[icon]}</button>`;
  const f = (label, val, btns, cls = '', attrs = '') => `<div class="f ${cls}" ${attrs}><div class="grow"><div class="lab">${esc(label)}</div><div class="val">${val}</div></div>${btns}</div>`;
  let rows = '';
  if (e.kind !== 'note') {
    if (e.user) rows += f(t('field.user'), esc(e.user), btn('copyUser', 'copy'));
    if (e.pass) {
      const on = shown.has('pass');
      rows += f(t('field.pass'), on ? colorPw(e.pass) : '••••••••••••', btn('togglePass', on ? 'eyeOff' : 'eye', t(on ? 'detail.hide' : 'detail.show')) + btn('copyPass', 'copy'), '', `data-score="${i.score}"`);
    }
    if (e.otp) rows += `<div class="f" data-code="${esc(e.id)}"><div class="grow"><div class="lab">${esc(t('field.otp'))}</div><div class="code">${codes[e.id] ? esc(fmtCode(codes[e.id].code)) : '··· ···'}</div><div class="code-next"></div></div>${ring(codes[e.id])}${btn('copyCode', 'copy')}</div>`;
    if (e.url) rows += f(t('field.url'), esc(e.url), btn('openSite', 'external') + `<button class="ibtn" data-copy-field="url" title="${esc(t('a.copyUrl'))}">${ICONS.copy}</button>`);
    // Passkey: only where it is kept — the key itself stays in that device / password manager.
    if (e.passkey) rows += f(t('field.passkey'), `${esc(e.passkey)}<div class="lab">${esc(t('detail.passkeyHint'))}</div>`, '');
  }
  let warn = '';
  if (i.pass && (isWeak(i) || i.reused)) warn = `<div class="warnbox">${esc([isWeak(i) ? t('detail.weak') : '', i.reused ? t('detail.reused', {n: i.reused}) : ''].filter(Boolean).join(' '))}</div>`;
  if (i.backup_total && i.backup <= 2) warn += `<div class="warnbox">${esc(t(i.backup ? 'detail.backupLow' : 'detail.backupNone', {n: i.backup}))}</div>`;
  /* Backup codes: hidden until the eye is clicked; each can be copied and marked as used. */
  const bk = e.backup || [], bkOn = shown.has('backup');
  const backup = bk.length ? `<div class="fieldset">${f(t('field.backup'), `<span class="hint">${esc(t('detail.backupLeft', {n: i.backup, m: i.backup_total}))}${bkOn ? '' : ' — ' + esc(t('detail.backupHidden'))}</span>`,
    btn('toggleBackup', bkOn ? 'eyeOff' : 'eye', t(bkOn ? 'detail.hide' : 'detail.show')))}
    ${bkOn ? bk.map((b, k) => `<div class="f bk${b.used ? ' used' : ''}"><div class="grow"><div class="val mono">${esc(b.code)}</div>${b.used ? `<div class="lab">${esc(t('detail.backupUsed', {d: fmtDate(b.used)}))}</div>` : ''}</div>
      <button class="ibtn" data-bk-use="${k}" title="${esc(t(b.used ? 'a.backupUnuse' : 'a.backupUse'))}">${ICONS[b.used ? 'undo' : 'check']}</button>
      <button class="ibtn" data-copy-field="backup:${k}" title="${esc(t('a.copyBackup'))}"${b.used ? ' disabled' : ''}>${ICONS.copy}</button></div>`).join('') : ''}</div>` : '';
  /* Attached files: name and size here; the content stays in Rust until one is saved somewhere. */
  const fl = e.files || [];
  const files = fl.length ? `<div class="fieldset">${fl.map(x => `<div class="f"><span class="ficon">${ICONS.clip}</span><div class="grow"><div class="val">${esc(x.name)}</div><div class="lab">${esc(fmtSize(x.size))} · ${esc(fmtDate(x.added))}</div></div>
      <button class="ibtn" data-file-save="${esc(x.id)}" title="${esc(t('files.save'))}">${ICONS.download}</button><button class="ibtn" data-file-del="${esc(x.id)}" title="${esc(t('files.delete'))}">${ICONS.trash}</button></div>`).join('')}</div>` : '';
  const notes = e.notes ? `<div class="fieldset">${f(t('field.notes'), e.kind === 'note' && !shown.has('notes') ? `<span class="hint">${esc(t('detail.notesHidden'))}</span>` : `<div class="val notes">${esc(e.notes)}</div>`,
    (e.kind === 'note' ? btn('toggleNotes', shown.has('notes') ? 'eyeOff' : 'eye', t(shown.has('notes') ? 'detail.hide' : 'detail.show')) : '') + `<button class="ibtn" data-copy-field="notes" title="${esc(t('a.copyNotes'))}">${ICONS.copy}</button>`)}</div>` : '';
  box.innerHTML = `<div class="detail"><div class="d-head">${avatar(i, true)}<div class="flex"><h2>${esc(e.title)}</h2><div class="sub">${esc(e.kind === 'note' ? t('kind.note') : i.host || t('kind.login'))}${e.folder ? ' · ' + esc(e.folder) : ''}</div></div>
    <button class="ibtn" data-act="toggleFav" title="${esc(tip('toggleFav'))}">${e.fav ? ICONS.starFill : ICONS.star}</button></div>
    <div class="d-actions"><button class="btn-sm primary" data-act="editEntry">${esc(t('a.editEntry'))}</button>${e.kind !== 'note' && (e.user || e.pass) ? `<button class="btn-sm" data-act="autoType" title="${esc(tip('autoType') + ' — ' + t('autotype.hint'))}">${esc(t('a.autoType'))}</button>` : ''}${e.otp ? `<button class="btn-sm" data-act="showQr">${esc(t('a.showQr'))}</button>` : ''}
    ${e.history && e.history.length ? `<button class="btn-sm" data-act="showHistory">${esc(t('a.showHistory'))} (${e.history.length})</button>` : ''}<button class="btn-sm" data-act="attachFile" title="${esc(t('files.hint'))}">${esc(t('a.attachFile'))}</button><span class="flex"></span><button class="btn-sm" data-act="deleteEntry">${esc(t('a.deleteEntry'))}</button></div>
    ${warn}${rows ? `<div class="fieldset">${rows}</div>` : ''}${backup}${notes}${files}
    <div class="d-meta">${esc(t('detail.created', {d: fmtDate(e.created)}))}<br>${esc(t('detail.updated', {d: fmtDate(e.updated)}))}${i.pass ? `<br>${esc(t('detail.strength'))}: ${esc(t('strength.' + i.score))}` : ''}</div></div>`;
  paintCodes(); syncDisabled();
}
$('#detail').addEventListener('click', e => {
  const c = e.target.closest('[data-copy-field]'); if (c) copyField(c.dataset.copyField);
  const u = e.target.closest('[data-bk-use]'); if (u) useBackup(+u.dataset.bkUse);
  const fs = e.target.closest('[data-file-save]'); if (fs) saveFile(fs.dataset.fileSave);
  const fd = e.target.closest('[data-file-del]'); if (fd) deleteFile(fd.dataset.fileDel);
});
/* Marks a backup code as used (after logging in with it) or unused again. */
async function useBackup(k) {
  const b = entry && entry.backup && entry.backup[k]; if (!b) return;
  try {
    const r = await invoke('backup_use', {id: entry.id, index: k, used: !b.used});
    items = r.items; entry = await invoke('entry_get', {id: entry.id});
    if (r.merged) toast(t('toast.merged', {n: r.merged}));
    renderSide(); renderList(); renderDetail();
  } catch (e) { toast(errText(e)); }
}
/* Attached files: in from a dialog or dropped paths, out with "Save as" (readable there), or removed. */
const fmtSize = n => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB' : (n / 1048576).toFixed(1) + ' MB';
async function attachFiles(paths) {
  const i = sel(); if (!i || mode !== 'view') return;
  try {
    const r = await invoke('file_attach', {id: i.id, paths: paths || null});
    if (!r) return;
    items = r; entry = await invoke('entry_get', {id: i.id});
    renderList(); renderDetail(); toast(t('toast.attached'));
  } catch (e) { toast(errText(e)); }
}
async function saveFile(fid) {
  const x = entry && (entry.files || []).find(f => f.id === fid); if (!x) return;
  if (!await ask(t('confirm.fileSave', {name: x.name}), t('confirm.fileSaveOk'))) return;
  try { if (await invoke('file_save', {id: entry.id, file: fid})) toast(t('toast.fileSaved')); }
  catch (e) { toast(errText(e)); }
}
async function deleteFile(fid) {
  const x = entry && (entry.files || []).find(f => f.id === fid); if (!x) return;
  if (!await ask(t('confirm.fileDelete', {name: x.name}), t('confirm.fileDeleteOk'))) return;
  try {
    items = await invoke('file_delete', {id: entry.id, file: fid});
    entry = await invoke('entry_get', {id: entry.id});
    renderList(); renderDetail(); toast(t('toast.fileDeleted'));
  } catch (e) { toast(errText(e)); }
}
/* Passwords with digits and symbols in their own colors (easier to read out). */
const colorPw = p => `<span class="pw mono">${[...p].map(ch => /\d/.test(ch) ? `<span class="d">${esc(ch)}</span>` : /[A-Za-z]/.test(ch) ? esc(ch) : `<span class="s">${esc(ch)}</span>`).join('')}</span>`;

/* ---------- Editing ---------- */
let draft = null;   // {kind, title, user, pass, url, notes, folder, fav, otp}
function startEdit(kind) {
  if (!unlocked()) return;
  if (kind) {
    mode = 'new'; selId = null; entry = null;
    $$('#listBox [data-id]').forEach(el => el.classList.remove('sel'));
    draft = {id: '', kind, title: '', user: '', pass: '', url: '', notes: '', folder: view.startsWith('folder:') ? view.slice(7) : '', fav: view === 'fav', otp: null, backup: [], passkey: ''};
  } else {
    if (!entry) return;
    mode = 'edit'; draft = JSON.parse(JSON.stringify(entry));
    if (!draft.backup) draft.backup = [];
    if (!draft.passkey) draft.passkey = '';
  }
  formDirty = false;
  if (!settings.dock) { settings.dock = true; applySettings(); }
  renderDetail();
  setTimeout(() => { const f = $('#fTitle'); if (f) f.focus(); }, 30);
}
function renderForm() {
  const d = draft, note = d.kind === 'note';
  const inp = (id, key, label, type = 'text', extra = '') => `<label class="lbl" for="${id}">${esc(label)}</label><div class="inrow"><input class="field-in${type === 'password' ? ' mono' : ''}" id="${id}" data-k="${key}" type="${type}" value="${esc(d[key])}" autocomplete="off" spellcheck="false">${extra}</div>`;
  const ib = (id, icon, title) => `<button type="button" class="ibtn" id="${id}" title="${esc(title)}">${ICONS[icon]}</button>`;
  $('#detail').innerHTML = `<form class="detail form" id="form" autocomplete="off"><div class="d-head"><h2>${esc(t(mode === 'new' ? (note ? 'form.newNote' : 'form.newLogin') : 'form.edit'))}</h2></div>
    ${inp('fTitle', 'title', t('field.title'))}
    ${note ? '' : inp('fUser', 'user', t('field.user'), 'text') + inp('fPass', 'pass', t('field.pass'), 'password', ib('fEye', 'eye', t('detail.show')) + ib('fGen', 'dice', t('a.generator'))) + '<div class="strength" id="fStrength"></div>'
      + inp('fUrl', 'url', t('field.url'))
      + inp('fAutotype', 'autotype', t('field.autotype')) + '<div class="hint" id="fAtInfo" style="font-size:11px;margin-top:4px"></div>'
      + `<label class="lbl" for="fOtp">${esc(t('field.otp'))}</label><div class="inrow"><input class="field-in mono" id="fOtp" placeholder="${esc(t('form.otpPlaceholder'))}" value="${esc(d.otp ? d.otp.secret : '')}" autocomplete="off" spellcheck="false">
        ${ib('fQrClip', 'paste', t('a.qrFromClipboard'))}${ib('fQrFile', 'image', t('a.qrFromFile'))}</div><div id="fOtpInfo"></div>`
      + inp('fPasskey', 'passkey', t('field.passkey')) + `<p class="hint" style="margin:4px 0 0">${esc(t('form.passkeyHint'))}</p>`
      + `<label class="lbl" for="fBackup">${esc(t('field.backup'))}</label><textarea id="fBackup" class="mono" spellcheck="false" rows="3" placeholder="${esc(t('form.backupPlaceholder'))}">${esc(d.backup.map(b => b.code).join('\n'))}</textarea>
        <p class="hint" style="margin:4px 0 0">${esc(t('form.backupHint'))}</p>`}
    <label class="lbl" for="fNotes">${esc(t(note ? 'field.content' : 'field.notes'))}</label><textarea id="fNotes" data-k="notes" spellcheck="${note}" rows="${note ? 12 : 4}">${esc(d.notes)}</textarea>
    <label class="lbl" for="fFolder">${esc(t('field.folder'))}</label><input class="field-in" id="fFolder" data-k="folder" list="folderList" value="${esc(d.folder)}" placeholder="${esc(t('form.noFolder'))}">
    <datalist id="folderList">${folders().map(f => `<option value="${esc(f)}">`).join('')}</datalist>
    <label class="switch"><input type="checkbox" id="fFav"${d.fav ? ' checked' : ''}><span></span>${esc(t('field.fav'))}</label>
    <div class="err" id="fErr"></div>
    <div class="form-foot"><button type="submit" class="btn-sm primary">${esc(t('form.save'))}</button><button type="button" class="btn-sm" id="fCancel">${esc(t('ui.cancel'))}</button></div></form>`;
  const form = $('#form');
  form.addEventListener('input', e => {
    formDirty = true;
    const k = e.target.dataset.k; if (k) d[k] = e.target.value;
    if (e.target.id === 'fPass') meter(d.pass, $('#fStrength'));
    if (e.target.id === 'fOtp') otpChanged();
    if (e.target.id === 'fAutotype') autotypeChanged();
  });
  $('#fFav').onchange = e => { d.fav = e.target.checked; formDirty = true; };
  form.onsubmit = e => { e.preventDefault(); saveDraft(); };
  $('#fCancel').onclick = () => cancelEdit();
  if (!note) {
    $('#fEye').onclick = () => { const p = $('#fPass'); p.type = p.type === 'password' ? 'text' : 'password'; $('#fEye').innerHTML = ICONS[p.type === 'password' ? 'eye' : 'eyeOff']; };
    $('#fGen').onclick = () => openGenerator(pw => { d.pass = pw; $('#fPass').value = pw; $('#fPass').type = 'text'; formDirty = true; meter(pw, $('#fStrength')); });
    $('#fQrClip').onclick = () => qrInto('clipboard');
    $('#fAutotype').placeholder = AUTOTYPE_DEFAULT; $('#fAutotype').classList.add('mono'); autotypeChanged();
    $('#fQrFile').onclick = () => qrInto('file');
    meter(d.pass, $('#fStrength'));
    $('#fPasskey').placeholder = t('form.passkeyPlaceholder');
    showOtpInfo();
  }
}
/* Auto-Type sequence (autotype.rs): empty = the default; an unknown placeholder is shown right away. */
const AUTOTYPE_DEFAULT = '{USERNAME}{TAB}{PASSWORD}{ENTER}';
let atT = 0;
function autotypeChanged() {
  clearTimeout(atT);
  atT = setTimeout(async () => {
    const box = $('#fAtInfo'), v = $('#fAutotype') ? $('#fAutotype').value.trim() : '';
    if (!box) return;
    const bad = v && invoke ? await invoke('autotype_check', {seq: v}).catch(() => null) : null;
    box.textContent = bad ? t('form.autotypeBad', {x: bad}) : t('form.autotypeHint');
    box.className = bad ? 'err' : 'hint';
  }, 150);
}
let otpT = 0;
function otpChanged() {
  clearTimeout(otpT);
  otpT = setTimeout(async () => {
    const v = $('#fOtp') ? $('#fOtp').value.trim() : '';
    if (!v) { draft.otp = null; return showOtpInfo(); }
    try {
      const list = await invoke('otp_parse', {text: v});
      setDraftOtp(list[0], list.length);
    } catch (e) { draft.otp = {bad: true}; showOtpInfo(errText(e)); }
  }, 250);
}
function setDraftOtp(o, n = 1) {
  draft.otp = o; formDirty = true;
  if (!draft.title && (o.issuer || o.label)) { draft.title = o.issuer || o.label; const f = $('#fTitle'); if (f) f.value = draft.title; }
  if (!draft.user && o.issuer && o.label) { draft.user = o.label; const f = $('#fUser'); if (f) f.value = o.label; }
  const f = $('#fOtp'); if (f && f.value.trim().toLowerCase().startsWith('otpauth')) f.value = o.secret;
  else if (f && !f.value.trim()) f.value = o.secret;
  showOtpInfo(n > 1 ? t('form.otpMany', {n}) : '');
}
function showOtpInfo(err) {
  const box = $('#fOtpInfo'); if (!box) return;
  const o = draft.otp;
  if (err && (!o || o.bad)) { box.innerHTML = `<div class="err">${esc(err)}</div>`; return; }
  if (!o || o.bad) { box.innerHTML = `<p class="hint" style="margin:4px 0 0">${esc(t('form.otpHint'))}</p>`; return; }
  box.innerHTML = `<div class="otp-preview">${ICONS.clock}<div class="flex">${esc([o.issuer, o.label].filter(Boolean).join(' · ') || t('form.otpOk'))}<div class="hint">${esc(t('form.otpParams', {d: o.digits, p: o.period, a: o.algo}))}</div></div>
    <button type="button" class="ibtn" id="fOtpX" title="${esc(t('form.otpRemove'))}">${ICONS.x}</button></div>${err ? `<p class="hint">${esc(err)}</p>` : ''}`;
  $('#fOtpX').onclick = () => { draft.otp = null; formDirty = true; $('#fOtp').value = ''; showOtpInfo(); };
}
async function qrInto(from) {
  const texts = await readQr(from); if (!texts) return;
  const found = [];
  for (const s of texts) { try { found.push(...await invoke('otp_parse', {text: s})); } catch (e) {} }
  if (!found.length) return toast(t('toast.noQr'));
  setDraftOtp(found[0], found.length);
  if (found.length > 1) toast(t('form.otpMany', {n: found.length}));
}
/* QR codes from a picture: "file" or "clipboard". Null when cancelled or nothing was found. */
async function readQr(from) {
  try {
    const r = from === 'file' ? await invoke('qr_from_file', {label: t('file.image')}) : await invoke('qr_from_clipboard');
    if (r == null) return null;
    if (!r.length) { toast(t('toast.noQr')); return null; }
    return r;
  } catch (e) { toast(String(e) === 'no-image' ? t('toast.noImage') : errText(e)); return null; }
}
async function saveDraft() {
  const d = draft, err = $('#fErr');
  if (d.otp && d.otp.bad) return err.textContent = t('err.otp-bad');
  if (!d.title.trim() && !d.url.trim() && !d.user.trim()) return err.textContent = t('form.needTitle');
  const out = {...d, title: d.title.trim(), user: d.user.trim(), url: d.url.trim(), folder: d.folder.trim(), passkey: (d.passkey || '').trim()};
  if (!out.otp) out.otp = null;
  const bkIn = $('#fBackup');
  if (bkIn) { try { out.backup = await invoke('backup_parse', {text: bkIn.value, old: d.backup || []}); } catch (e) { return err.textContent = errText(e); } }
  try {
    const r = await invoke('entry_save', {entry: out});
    items = r.items; formDirty = false; mode = 'view';
    if (r.merged) toast(t('toast.merged', {n: r.merged}));
    else toast(t('toast.saved'));
    if (!visible().some(i => i.id === r.id)) { view = 'all'; query = ''; $('#q').value = ''; }
    selId = null; renderSide(); renderList(); await select(r.id);
  } catch (e) { err.textContent = errText(e); }
}
async function cancelEdit() {
  if (!await mayLeave()) return;
  formDirty = false; mode = 'view'; renderDetail();
}

/* ---------- Strength meter (Rust's estimate) ---------- */
let meterT = 0;
function meter(pw, box) {
  if (!box) return;
  clearTimeout(meterT);
  if (!pw) { box.innerHTML = ''; return; }
  meterT = setTimeout(async () => {
    const s = invoke ? await invoke('strength', {password: pw}).catch(() => null) : null;
    if (!s) return;
    const colors = ['var(--danger)', 'var(--danger)', 'var(--warn)', 'var(--ok)', 'var(--ok)'];
    box.innerHTML = `<div class="meter"><i style="width:${(s.score + 1) * 20}%;background:${colors[s.score]}"></i></div><span>${esc(t('strength.' + s.score))} · ${esc(t('strength.bits', {n: s.bits}))}</span>`;
  }, 120);
}

/* ---------- Copying ---------- */
let clipT = 0;
function clipNote(secret) {
  clearTimeout(clipT);
  $('#stClip').textContent = secret && settings.clearSec ? t('st.clipClears', {n: settings.clearSec}) : '';
  if (secret && settings.clearSec) clipT = setTimeout(() => $('#stClip').textContent = '', settings.clearSec * 1000 + 500);
}
/* Auto-Type: Pass Studio steps back, the window in front before gets the focus again and the entry is typed there. */
async function autoType(what = 'all', id = selId) {
  if (!id || !invoke) return;
  toast(t('autotype.going'));
  try { await invoke('auto_type', {id, what, delay: settings.typeDelay}); }
  catch (e) {
    const s = String(e && e.message || e);
    toast(s.startsWith('autotype-bad:') ? t('err.autotype-bad', {x: s.slice(13)}) : errText(e));
  }
}
async function copyField(field, id = selId) {
  if (!id || !invoke) return;
  try {
    await invoke('copy_field', {id, field, clear: settings.clearSec});
    const secret = ['pass', 'otp', 'notes'].includes(field) || field.startsWith('backup:');
    toast(t('toast.copied.' + field.split(':')[0]) + (secret && settings.clearSec ? ' ' + t('toast.clears', {n: settings.clearSec}) : ''));
    clipNote(secret);
  } catch (e) { toast(errText(e)); }
}
if (window.__TAURI__) window.__TAURI__.event.listen('clipboard-cleared', () => { $('#stClip').textContent = t('st.clipCleared'); clearTimeout(clipT); clipT = setTimeout(() => $('#stClip').textContent = '', 4000); });

/* ================= Generator ================= */
let genValue = '';
async function openGenerator(use) {
  const g = settings.gen;
  const sw = (k, label) => `<label class="switch"><input type="checkbox" data-gen="${k}"${g[k] ? ' checked' : ''}><span></span>${esc(label)}</label>`;
  modal(t('a.generator'), `<div class="seg small" style="margin-bottom:12px"><button data-gmode="pw" class="${settings.genPin ? '' : 'active'}">${esc(t('gen.password'))}</button><button data-gmode="pin" class="${settings.genPin ? 'active' : ''}">${esc(t('gen.pin'))}</button></div>
    <div class="gen-out"><span class="pw" id="gOut"></span><button class="ibtn" id="gNew" title="${esc(t('gen.again'))}">${ICONS.refresh}</button><button class="ibtn" id="gCopy" title="${esc(t('gen.copy'))}">${ICONS.copy}</button></div>
    <div class="strength" id="gStrength"></div>
    <h4>${esc(t('gen.length'))} <span id="gLenV"></span></h4><input type="range" id="gLen">
    <div class="gen-opts" id="gOpts"${settings.genPin ? ' hidden' : ''}>${sw('upper', t('gen.upper'))}${sw('lower', t('gen.lower'))}${sw('digits', t('gen.digits'))}${sw('symbols', t('gen.symbols'))}${sw('easy', t('gen.easy'))}</div>`);
  $('#modalFoot').hidden = false;
  $('#modalFoot').innerHTML = `<span class="hint">${esc(t('gen.hint'))}</span><span class="flex"></span>${use ? `<button class="btn-sm primary" id="gUse">${esc(t('gen.use'))}</button>` : `<button class="btn-sm primary" id="gCopy2">${esc(t('gen.copy'))}</button>`}`;
  const len = $('#gLen');
  const setRange = () => {
    if (settings.genPin) { len.min = 4; len.max = 16; len.value = settings.pinLen; } else { len.min = 6; len.max = 64; len.value = g.length; }
    $('#gLenV').textContent = len.value;
  };
  const make = async () => {
    genValue = settings.genPin ? await invoke('gen_pin', {length: settings.pinLen}) : await invoke('gen_password', {opts: g});
    $('#gOut').innerHTML = colorPw(genValue).replace(/^<span class="pw mono">|<\/span>$/g, '');
    meter(genValue, $('#gStrength'));
  };
  len.oninput = () => { if (settings.genPin) settings.pinLen = +len.value; else g.length = +len.value; $('#gLenV').textContent = len.value; saveState(); make(); };
  $('#modalBody').onchange = e => {
    const k = e.target.dataset.gen; if (!k) return;
    g[k] = e.target.checked;
    if (!g.lower && !g.upper && !g.digits && !g.symbols) { g[k] = true; e.target.checked = true; }
    saveState(); make();
  };
  $$('[data-gmode]').forEach(b => b.onclick = () => {
    settings.genPin = b.dataset.gmode === 'pin'; saveState();
    $$('[data-gmode]').forEach(x => x.classList.toggle('active', x === b)); $('#gOpts').hidden = settings.genPin; setRange(); make();
  });
  const copy = async () => { await invoke('copy_text', {text: genValue, clear: settings.clearSec}).catch(() => {}); toast(t('toast.copied.pass') + (settings.clearSec ? ' ' + t('toast.clears', {n: settings.clearSec}) : '')); clipNote(true); };
  $('#gNew').onclick = make; $('#gCopy').onclick = copy;
  if ($('#gCopy2')) $('#gCopy2').onclick = copy;
  if ($('#gUse')) $('#gUse').onclick = () => { use(genValue); closeModal(true); };
  setRange(); make();
}

/* ================= Authenticator accounts in bulk (QR / links) ================= */
async function importOtpTexts(texts) {
  const found = [];
  for (const s of texts) { try { found.push(...await invoke('otp_parse', {text: s})); } catch (e) {} }
  if (!found.length) return toast(t('toast.noQr'));
  try {
    const r = await invoke('import_otps', {list: found});
    items = r.items; view = 'codes'; renderAll();
    toast(t('toast.otpImported', {n: r.added, m: r.skipped}));
  } catch (e) { toast(errText(e)); }
}
function addCodeDialog() {
  modal(t('a.addCode'), `<p class="hint">${esc(t('addCode.hint'))}</p><textarea class="field-in mono" id="acText" rows="4" style="width:100%;height:auto;padding:6px 8px" placeholder="otpauth://totp/…"></textarea>
    <p class="empty-actions" style="justify-content:flex-start;display:flex;gap:6px"><button class="btn-sm" data-act="qrFromClipboard">${esc(t('a.qrFromClipboard'))}</button><button class="btn-sm" data-act="qrFromFile">${esc(t('a.qrFromFile'))}</button></p>`);
  $('#modalFoot').hidden = false;
  $('#modalFoot').innerHTML = `<span class="flex"></span><button class="btn-sm" id="acCancel">${esc(t('ui.cancel'))}</button><button class="btn-sm primary" id="acGo">${esc(t('addCode.add'))}</button>`;
  $('#acCancel').onclick = () => closeModal();
  $('#acGo').onclick = () => { const v = $('#acText').value.split(/\s+/).filter(Boolean); closeModal(true); if (v.length) importOtpTexts(v); };
  setTimeout(() => $('#acText').focus(), 30);
}

/* ================= Other dialogs ================= */
async function ask(msg, ok) {
  if (!invoke) return confirm(msg);
  return invoke('confirm', {title: 'Pass Studio', message: msg, okLabel: ok, cancelLabel: t('ui.cancel')}).catch(() => false);
}
async function deleteEntry() {
  const i = sel(); if (!i) return;
  if (!await ask(t('confirm.delete', {name: i.title}), t('confirm.deleteOk'))) return;
  try { items = await invoke('entry_delete', {id: i.id}); selId = null; entry = null; mode = 'view'; renderAll(); toast(t('toast.deleted')); }
  catch (e) { toast(errText(e)); }
}
async function toggleFav() {
  const i = sel(); if (!i) return;
  try { items = await invoke('entry_fav', {id: i.id, fav: !i.fav}); entry = await invoke('entry_get', {id: i.id}); renderSide(); renderList(); renderDetail(); }
  catch (e) { toast(errText(e)); }
}
async function showQr() {
  const i = sel(); if (!i || !i.otp) return;
  try {
    const svg = await invoke('otp_qr', {id: i.id});
    modal(t('a.showQr'), `<p class="hint">${esc(t('qr.hint'))}</p><div class="qr">${svg}</div><div class="warnbox">${esc(t('qr.warn'))}</div>`);
  } catch (e) { toast(errText(e)); }
}
function showHistory() {
  const e = entry; if (!e || !e.history || !e.history.length) return;
  modal(t('a.showHistory'), `<p class="hint">${esc(t('hist.hint'))}</p><table class="hist">${e.history.map((h, k) => `<tr><td data-hist="${k}">••••••••••</td><td>${esc(t('hist.until', {d: fmtDate(h.until)}))}</td></tr>`).join('')}</table>`);
  $('#modalBody').onclick = ev => { const c = ev.target.closest('[data-hist]'); if (c) c.innerHTML = colorPw(e.history[+c.dataset.hist].pass); };
}
async function importCsv() {
  try {
    const r = await invoke('import_csv', {label: t('file.csv')});
    if (!r) return;
    items = r.items; view = 'all'; renderAll();
    toast(t('toast.imported', {n: r.added, m: r.skipped}));
  } catch (e) { toast(errText(e)); }
}
async function exportCsv() {
  if (!await ask(t('confirm.export'), t('confirm.exportOk'))) return;
  try { const p = await invoke('export_csv', {name: vaultName(vaultPath) + '-export', label: t('file.csv')}); if (p) toast(t('toast.exported')); }
  catch (e) { toast(errText(e)); }
}
function changePassword() {
  modal(t('a.changePassword'), `<form class="form" id="cpForm" autocomplete="off"><p class="hint">${esc(t('cp.hint'))}</p>
    <label class="lbl">${esc(t('cp.old'))}</label><input class="field-in" id="cpOld" type="password">
    <label class="lbl">${esc(t('new.password'))}</label><input class="field-in" id="cpNew" type="password" autocomplete="new-password"><div class="strength" id="cpStrength"></div>
    <label class="lbl">${esc(t('new.repeat'))}</label><input class="field-in" id="cpNew2" type="password" autocomplete="new-password">
    <div class="warnbox">${esc(t('cp.warn'))}</div><div class="err" id="cpErr"></div><button type="submit" hidden></button></form>`);
  $('#modalFoot').hidden = false;
  $('#modalFoot').innerHTML = `<span class="flex"></span><button class="btn-sm" id="cpCancel">${esc(t('ui.cancel'))}</button><button class="btn-sm primary" id="cpGo">${esc(t('cp.change'))}</button>`;
  $('#cpNew').oninput = () => meter($('#cpNew').value, $('#cpStrength'));
  $('#cpCancel').onclick = () => closeModal();
  const go = async () => {
    const err = $('#cpErr'), nw = $('#cpNew').value;
    if ([...nw].length < 8) return err.textContent = t('err.too-short');
    if (nw !== $('#cpNew2').value) return err.textContent = t('new.mismatch');
    $('#cpGo').disabled = true;
    try { await invoke('change_password', {old: $('#cpOld').value, new: nw}); closeModal(true); toast(t('toast.pwChanged')); }
    catch (e) { err.textContent = errText(e); $('#cpGo').disabled = false; }
  };
  $('#cpGo').onclick = go; $('#cpForm').onsubmit = e => { e.preventDefault(); go(); };
  setTimeout(() => $('#cpOld').focus(), 30);
}

/* ================= Lock screen ================= */
const FEATS = [['key', 'feat.vault'], ['clock', 'feat.codes'], ['shield', 'feat.check']];
function renderLock() {
  const box = $('#lock');
  box.hidden = unlocked();
  if (unlocked()) { box.innerHTML = ''; return; }
  const target = lockTarget || lastVault;
  const others = recent.filter(r => r.path !== target);
  const recentHtml = others.length ? `<div class="recent"><div class="sect">${esc(t('ui.recent'))}</div>${others.map(r =>
    `<button data-recent="${esc(r.path)}"><span class="ficon">${ICONS.lock}</span><span>${esc(r.name)}</span><small>${esc(r.path)}</small></button>`).join('')}</div>` : '';
  if (target) {
    box.innerHTML = `<div class="big-tile">Pw</div><h1>${esc(t('lock.title'))}</h1>
      <div class="file">${ICONS.lock}<b>${esc(vaultName(target))}</b></div>
      <form class="unlock" id="unlockForm" autocomplete="off"><input class="field-in" id="pw" type="password" placeholder="${esc(t('lock.password'))}" autocomplete="current-password">
      <div class="caps" id="lockErr"></div><button class="btn-sm primary" id="unlockBtn" type="submit">${esc(t('lock.unlock'))}</button></form>
      <div class="empty-actions"><button class="btn-sm" data-act="openVault">${esc(t('a.openVault'))}</button><button class="btn-sm" data-act="newVault">${esc(t('a.newVault'))}</button></div>${recentHtml}`;
    $('#unlockForm').onsubmit = e => { e.preventDefault(); const v = $('#pw').value; if (v) unlock(target, v); };
    $('#pw').addEventListener('keyup', e => { $('#lockErr').textContent = e.getModifierState && e.getModifierState('CapsLock') ? t('lock.caps') : ''; });
  } else {
    box.innerHTML = `<div class="big-tile">Pw</div><h1>Pass Studio</h1><p>${esc(t('ui.tagline'))}</p>
      <div class="empty-actions"><button class="btn-sm primary" data-act="newVault">${esc(t('a.newVault'))}</button><button class="btn-sm" data-act="openVault">${esc(t('a.openVault'))}</button></div>
      <div class="feats">${FEATS.map(([i, k]) => `<div><b>${ICONS[i]}${esc(t(k))}</b><small>${esc(t(k + 'Hint'))}</small></div>`).join('')}</div>${recentHtml}`;
  }
  syncDisabled();
  if (document.activeElement === document.body && $('#pw')) setTimeout(() => $('#pw') && $('#pw').focus(), 0);
}
$('#lock').addEventListener('click', e => { const b = e.target.closest('[data-recent]'); if (b) openVault(b.dataset.recent); });

/* ================= Actions ================= */
const A = {
  newVault: () => newVault(), openVault: () => openVault(), lock: () => lock(),
  newLogin: () => mayLeave().then(ok => ok && startEdit('login')), newNote: () => mayLeave().then(ok => ok && startEdit('note')),
  editEntry: () => startEdit(), deleteEntry: () => deleteEntry(), toggleFav: () => toggleFav(),
  copyUser: () => copyField('user'), copyPass: () => copyField('pass'), copyCode: () => copyField('otp'),
  autoType: () => autoType('all'), autoTypeUser: () => autoType('user'), autoTypePass: () => autoType('pass'), autoTypeCode: () => autoType('otp'),
  openSite: () => { const i = sel(); if (i && i.url) invoke('open_url', {url: i.url}).catch(e => toast(errText(e))); },
  togglePass: () => { shown.has('pass') ? shown.delete('pass') : shown.add('pass'); renderDetail(); },
  toggleNotes: () => { shown.has('notes') ? shown.delete('notes') : shown.add('notes'); renderDetail(); },
  toggleBackup: () => { shown.has('backup') ? shown.delete('backup') : shown.add('backup'); renderDetail(); },
  showQr: () => showQr(), showHistory: () => showHistory(), attachFile: () => attachFiles(),
  search: () => { const q = $('#q'); q.focus(); q.select(); },
  generator: () => openGenerator(null),
  addCode: () => addCodeDialog(),
  qrFromFile: async () => { const r = await readQr('file'); if (r) { closeModal(true); importOtpTexts(r); } },
  qrFromClipboard: async () => { const r = await readQr('clipboard'); if (r) { closeModal(true); importOtpTexts(r); } },
  importCsv: () => importCsv(), exportCsv: () => exportCsv(), changePassword: () => changePassword(),
  revealVault: () => { if (vaultPath) invoke('reveal', {path: vaultPath}).catch(() => {}); },
  viewAll: () => setView('all'), viewFav: () => setView('fav'), viewLogins: () => setView('logins'), viewNotes: () => setView('notes'),
  viewCodes: () => setView('codes'), viewSecurity: () => setView('security'),
  toggleSide: () => { settings.side = !settings.side; applySettings(); },
  togglePanels: () => { settings.dock = !settings.dock; applySettings(); },
  toggleAutoHide: () => { settings.autoHide = !settings.autoHide; applySettings(); },
  settings: () => openSettings(),
  langAuto: () => setLang('auto'), langEn: () => setLang('en'), langDe: () => setLang('de'),
  themeDark: () => setTheme('dark'), themeLight: () => setTheme('light'), themeGithub: () => setTheme('github'), themeGithubDark: () => setTheme('github-dark'), themeCli: () => setTheme('cli'), themeCliAmber: () => setTheme('cli-amber'), themeCliCyan: () => setTheme('cli-cyan'), themeCliMagenta: () => setTheme('cli-magenta'), themeCliWhite: () => setTheme('cli-white'), themeMidnight: () => setTheme('midnight'), themeDusk: () => setTheme('dusk'), themeGraphite: () => setTheme('graphite'), themeContrast: () => setTheme('contrast'), themeSand: () => setTheme('sand'), themeRose: () => setTheme('rose'), themeProton: () => setTheme('proton'), themeKnowunity: () => setTheme('knowunity'),
  shortcuts: () => {
    let h = '';
    MENUS.forEach(([m, list]) => {
      const rows = list.filter(it => Array.isArray(it) && it[1]);
      if (rows.length) h += `<h4>${esc(t('menu.' + m))}</h4><table>` + rows.map(it => `<tr><td>${esc(t('a.' + it[0]))}</td><td><kbd>${esc(fmtKey(it[1]))}</kbd></td></tr>`).join('') + '</table>';
    });
    h += `<h4>${esc(t('keys.more'))}</h4><table>${[['keys.move', '↑ / ↓'], ['keys.dbl', t('keys.dblKey')], ['keys.esc', 'Esc']].map(([k, v]) => `<tr><td>${esc(t(k))}</td><td><kbd>${esc(v)}</kbd></td></tr>`).join('')}</table>`;
    modal(t('a.shortcuts'), h);
  },
  about: async () => {
    const v = invoke ? await window.__TAURI__.app.getVersion().catch(() => '') : '';
    modal(t('a.about'), `${v ? `<p><b>${esc(t('about.version', {v}))}</b></p>` : ''}<p>${esc(t('about.p1'))}</p><p>${esc(t('about.p2'))}</p><p>${esc(t('about.p3'))}</p>`);
  }
};

// Menu items: [action, shortcut, checked(), fixed, more keys]; '-' separator, '#key' section label (as in every Studio app).
const MENUS = [
  ['file', [['newVault'], ['openVault', 'Ctrl+O'], ['lock', 'Ctrl+L'], '-', ['importCsv', 'Ctrl+I'], ['addCode'], ['qrFromClipboard'], ['qrFromFile'], '-', ['exportCsv'], '-', ['changePassword'], ['revealVault']]],
  ['edit', [['newLogin', 'Ctrl+N'], ['newNote', 'Ctrl+Shift+N'], ['editEntry', 'Ctrl+E'], ['deleteEntry', 'Delete', null, false, ['Backspace']], ['toggleFav', 'Ctrl+D'], ['attachFile'], '-',
    ['copyUser', 'Ctrl+B'], ['copyPass', 'Ctrl+Shift+C'], ['copyCode', 'Ctrl+Shift+K'], ['openSite', 'Ctrl+Shift+O'], '-',
    ['autoType', 'Ctrl+Shift+V'], ['autoTypeUser'], ['autoTypePass'], ['autoTypeCode'], '-', ['search', 'Ctrl+F'], ['generator', 'Ctrl+G']]],
  ['view', [['viewAll', 'Ctrl+1', () => view === 'all'], ['viewFav', 'Ctrl+2', () => view === 'fav'], ['viewLogins', 'Ctrl+3', () => view === 'logins'], ['viewNotes', 'Ctrl+4', () => view === 'notes'],
    ['viewCodes', 'Ctrl+5', () => view === 'codes'], ['viewSecurity', 'Ctrl+6', () => view === 'security'], '-',
    ['toggleSide', 'Ctrl+Shift+\\', () => settings.side], ['togglePanels', 'Ctrl+\\', () => settings.dock], ['toggleAutoHide', null, () => settings.autoHide]]],
  ['settings', [['settings', 'Ctrl+,'], '-', '#menu.language',
    ['langAuto', null, () => settings.lang === 'auto'], ['langEn', null, () => settings.lang === 'en'], ['langDe', null, () => settings.lang === 'de'],
    '-', '#menu.theme',
    ['themeDark', null, () => settings.theme === 'dark'], ['themeLight', null, () => settings.theme === 'light'],
    ['themeGithub', null, () => settings.theme === 'github'], ['themeGithubDark', null, () => settings.theme === 'github-dark'], ['themeCli', null, () => settings.theme === 'cli'], ['themeCliAmber', null, () => settings.theme === 'cli-amber'], ['themeCliCyan', null, () => settings.theme === 'cli-cyan'], ['themeCliMagenta', null, () => settings.theme === 'cli-magenta'], ['themeCliWhite', null, () => settings.theme === 'cli-white'], ['themeMidnight', null, () => settings.theme === 'midnight'], ['themeDusk', null, () => settings.theme === 'dusk'], ['themeGraphite', null, () => settings.theme === 'graphite'], ['themeContrast', null, () => settings.theme === 'contrast'], ['themeSand', null, () => settings.theme === 'sand'], ['themeRose', null, () => settings.theme === 'rose'], ['themeProton', null, () => settings.theme === 'proton'], ['themeKnowunity', null, () => settings.theme === 'knowunity']]],
  ['help', [['shortcuts', 'F1'], '-', ['about']]]
];
const hasSel = () => unlocked() && !!sel() && mode === 'view';
const NEEDS = {
  newVault: () => !!invoke, openVault: () => !!invoke, lock: unlocked,
  importCsv: unlocked, addCode: unlocked, qrFromClipboard: unlocked, qrFromFile: unlocked, exportCsv: () => unlocked() && items.length > 0,
  changePassword: unlocked, revealVault: unlocked,
  newLogin: unlocked, newNote: unlocked, editEntry: hasSel, deleteEntry: hasSel, toggleFav: hasSel,
  copyUser: () => hasSel() && !!sel().user, copyPass: () => hasSel() && sel().pass, copyCode: () => hasSel() && sel().otp,
  autoType: () => hasSel() && sel().kind !== 'note' && (!!sel().user || sel().pass), autoTypeUser: () => hasSel() && !!sel().user,
  autoTypePass: () => hasSel() && sel().pass, autoTypeCode: () => hasSel() && sel().otp,
  openSite: () => hasSel() && !!sel().url, togglePass: hasSel, toggleNotes: hasSel, toggleBackup: hasSel, showQr: () => hasSel() && sel().otp, showHistory: hasSel, attachFile: hasSel,
  search: unlocked, generator: () => !!invoke,
  viewAll: unlocked, viewFav: unlocked, viewLogins: unlocked, viewNotes: unlocked, viewCodes: unlocked, viewSecurity: unlocked
};
const allowed = act => !NEEDS[act] || !!NEEDS[act]();
function run(act) { if (A[act] && allowed(act)) A[act](); }
function syncDisabled() { $$('[data-act]').forEach(b => { if (A[b.dataset.act]) b.disabled = !allowed(b.dataset.act); }); $('#q').disabled = !unlocked(); }
const KEYMAP = {};
function buildKeymap() {
  for (const k in KEYMAP) delete KEYMAP[k];
  MENUS.forEach(([, list]) => list.forEach(it => { if (Array.isArray(it) && !it[3]) [it[1], ...(it[4] || [])].forEach(k => { if (k) (KEYMAP[k] = KEYMAP[k] || []).push(it[0]); }); }));
}
let menuOpen = null;
function openMenu(m, list) {
  closeMenus();
  const dd = m.querySelector('.dropdown'); dd.innerHTML = '';
  list.forEach(it => {
    if (it === '-') return dd.append(document.createElement('hr'));
    if (typeof it === 'string') return dd.append(Object.assign(document.createElement('div'), {className: 'dd-label', textContent: t(it.slice(1))}));
    const [act, key, check] = it, b = document.createElement('button');
    b.innerHTML = `<span class="chk">${check && check() ? '&#10003;' : ''}</span><span>${esc(t('a.' + act))}</span><kbd>${esc(key ? fmtKey(key) : '')}</kbd>`;
    b.disabled = !allowed(act);
    b.onmousedown = e => e.preventDefault();
    b.onclick = () => { closeMenus(); run(act); };
    dd.append(b);
  });
  m.classList.add('open'); menuOpen = m;
}
function closeMenus() { $$('.menu.open').forEach(x => x.classList.remove('open')); menuOpen = null; }
function buildMenubar() {
  const nav = $('#menus'); nav.innerHTML = ''; menuOpen = null;
  MENUS.forEach(([name, list]) => {
    const m = document.createElement('div'), b = document.createElement('button'), dd = document.createElement('div');
    m.className = 'menu'; dd.className = 'dropdown'; b.textContent = t('menu.' + name);
    b.onmousedown = e => e.preventDefault();
    b.onclick = () => menuOpen === m ? closeMenus() : openMenu(m, list);
    b.onmouseenter = () => { if (menuOpen && menuOpen !== m) openMenu(m, list); };
    m.append(b, dd); nav.append(m);
  });
}
document.addEventListener('mousedown', e => { if (menuOpen && !e.target.closest('.menu')) closeMenus(); });
const keyOf = act => { for (const [, list] of MENUS) for (const it of list) if (Array.isArray(it) && it[0] === act && it[1]) return it[1]; return ''; };
const tip = act => t('a.' + act) + (keyOf(act) ? ` (${fmtKey(keyOf(act))})` : '');

const ICONS = {
  newDoc: SV('<path d="M12 5v14M5 12h14"/>'),
  note: SV('<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6M8 13h8M8 17h5"/>'),
  open: SV('<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>'),
  folder: SV('<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>'),
  lock: SV('<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>'),
  key: SV('<circle cx="8" cy="15" r="4"/><path d="m10.8 12.2 8.2-8.2M16 7l3 3M14 9l2 2"/>'),
  all: SV('<path d="M4 6h16M4 12h16M4 18h16"/>'),
  star: SV('<path d="m12 3 2.8 5.7 6.2.9-4.5 4.4 1 6.2L12 17.3 6.5 20.2l1-6.2L3 9.6l6.2-.9z"/>'),
  starFill: '<svg class="i" viewBox="0 0 24 24" style="fill:currentColor"><path d="m12 3 2.8 5.7 6.2.9-4.5 4.4 1 6.2L12 17.3 6.5 20.2l1-6.2L3 9.6l6.2-.9z"/></svg>',
  clock: SV('<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>'),
  check: SV('<path d="M5 12.5l4.5 4.5L19 7.5"/>'),
  undo: SV('<path d="M9 14 4 9l5-5"/><path d="M4 9h11a5 5 0 0 1 0 10h-3"/>'),
  shield: SV('<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/><path d="m9 12 2 2 4-4"/>'),
  copy: SV('<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h8"/>'),
  user: SV('<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>'),
  eye: SV('<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>'),
  eyeOff: SV('<path d="M3 3l18 18M10.6 5.1A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4M6.6 6.6A17 17 0 0 0 2 12s3.5 7 10 7a9.6 9.6 0 0 0 5.4-1.6M9.9 9.9a3 3 0 0 0 4.2 4.2"/>'),
  external: SV('<path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>'),
  dice: SV('<rect x="4" y="4" width="16" height="16" rx="3"/><circle cx="9" cy="9" r="1.2" fill="currentColor"/><circle cx="15" cy="15" r="1.2" fill="currentColor"/><circle cx="15" cy="9" r="1.2" fill="currentColor"/><circle cx="9" cy="15" r="1.2" fill="currentColor"/>'),
  refresh: SV('<path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7"/>'),
  paste: SV('<rect x="6" y="4" width="12" height="17" rx="2"/><path d="M9 4V3h6v1M9 10h6M9 14h4"/>'),
  image: SV('<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="2"/><path d="m21 17-5-5-9 8"/>'),
  qr: SV('<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><path d="M14 14h3v3h-3zM20 14v.01M14 20h.01M17 20h4v-3"/>'),
  import: SV('<path d="M12 3v12M7 10l5 5 5-5M4 19h16"/>'),
  trash: SV('<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/>'),
  edit: SV('<path d="M4 20h4L19 9l-4-4L4 16z"/>'),
  panel: SV('<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M15 4v16"/>'),
  side: SV('<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/>'),
  gear: SV('<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>'),
  help: SV('<circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6V14M12 17h.01"/>'),
  clip: SV('<path d="m20 11.5-8.1 8.1a5 5 0 0 1-7.1-7.1l8.5-8.5a3.3 3.3 0 0 1 4.7 4.7l-8.5 8.5a1.7 1.7 0 0 1-2.4-2.4L15 7"/>'),
  download: SV('<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>'),
  x: SV('<path d="M6 6l12 12M18 6 6 18"/>')
};
function makeBtn(act, html, cls = '') {
  const b = document.createElement('button');
  b.className = 'ibtn' + (cls ? ' ' + cls : ''); b.innerHTML = html; b.title = tip(act); b.dataset.act = act;
  return b;
}
function buildToolbars() {
  const fill = (id, list) => { const box = $(id); box.innerHTML = ''; list.forEach(([a, i, c]) => box.append(makeBtn(a, ICONS[i], c))); };
  fill('#fileBtns', [['newLogin', 'newDoc'], ['newNote', 'note'], ['openVault', 'open'], ['lock', 'lock']]);
  fill('#viewBtns', [['generator', 'dice'], ['toggleSide', 'side', settings.side ? 'active' : ''], ['togglePanels', 'panel', settings.dock ? 'active' : ''], ['settings', 'gear'], ['shortcuts', 'help']]);
  const ctx = $('#ctxBar'); ctx.innerHTML = '';
  const g = document.createElement('div'); g.className = 'group';
  [['copyUser', 'user'], ['copyPass', 'key'], ['copyCode', 'clock'], ['openSite', 'external'], ['editEntry', 'edit'], ['deleteEntry', 'trash']].forEach(([a, i]) => g.append(makeBtn(a, ICONS[i])));
  ctx.append(g);
  const tools = $('#tools'); tools.innerHTML = '';
  [['viewAll', 'all', view === 'all'], ['viewFav', 'star', view === 'fav'], ['viewCodes', 'clock', view === 'codes'], ['viewSecurity', 'shield', view === 'security'], '-',
    ['newLogin', 'newDoc'], ['generator', 'dice'], ['addCode', 'qr'], ['importCsv', 'import'], '-', ['lock', 'lock']]
    .forEach(r => { if (r === '-') { const s = document.createElement('div'); s.className = 'sep'; tools.append(s); } else tools.append(makeBtn(r[0], ICONS[r[1]], r[2] ? 'active' : '')); });
  syncDisabled();
}
document.addEventListener('mousedown', e => { if (e.target.closest('.ibtn,.cta')) e.preventDefault(); });
document.addEventListener('click', e => { const b = e.target.closest('[data-act]'); if (b && !b.disabled) run(b.dataset.act); });
$('#q').addEventListener('input', e => { query = e.target.value; renderList(); });
$('#q').addEventListener('keydown', e => {
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); move(e.key === 'ArrowDown' ? 1 : -1); }
  else if (e.key === 'Enter') { const l = visible(); if (l.length) select(selId && l.some(i => i.id === selId) ? selId : l[0].id); }
  else if (e.key === 'Escape' && query) { e.stopPropagation(); query = ''; e.target.value = ''; renderList(); }
});

function updateTitle() {
  const title = unlocked() ? `${vaultName(vaultPath)} — Pass Studio` : 'Pass Studio';
  document.title = title; $('#apptitle').textContent = title;
}
function updateStatus() {
  const st = $('#stState');
  st.textContent = t(unlocked() ? 'st.open' : 'st.locked'); st.classList.toggle('dirty', !unlocked());
  $('#stFile').textContent = unlocked() ? vaultPath : '';
  $('#stCount').textContent = unlocked() ? t('st.count', {n: items.length, c: items.filter(i => i.otp).length}) : '';
  updateLockStatus();
  $$('#tools [data-act^="view"]').forEach(b => b.classList.toggle('active', b.dataset.act === 'view' + view.charAt(0).toUpperCase() + view.slice(1)));
}
function updateLockStatus() {
  const el = $('#stLock');
  if (!unlocked() || !settings.lockMin) { el.textContent = ''; return; }
  const left = Math.max(0, Math.round((settings.lockMin * 60000 - (Date.now() - lastActive)) / 1000));
  el.textContent = t('st.locksIn', {t: `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`});
}

/* ================= Modal, toast, settings ================= */
let settingsOpen = false, prefsSection = 'general', toastT = 0;
function toast(msg) { const n = $('#toast'); n.textContent = msg; n.classList.add('show'); clearTimeout(toastT); toastT = setTimeout(() => n.classList.remove('show'), 3200); }
function modal(title, html) {
  $('.modal').classList.remove('wide'); $('#modalFoot').hidden = true; $('#modalFoot').innerHTML = ''; settingsOpen = false;
  $('#modalBody').onclick = null; $('#modalBody').onchange = null;
  $('#modalTitle').textContent = title; $('#modalBody').innerHTML = html; $('#modal').classList.add('show');
}
function closeModal() {
  $('#modal').classList.remove('show'); settingsOpen = false;
  $('#modalBody').innerHTML = ''; genValue = '';   // nothing secret stays in the page
}
$('#modalClose').onclick = () => closeModal();
$('#modal').onmousedown = e => { if (e.target.id === 'modal') closeModal(); };
function openSettings(section) {
  if (section) prefsSection = section;
  modal('', '');
  $('.modal').classList.add('wide'); $('#modalFoot').hidden = false;
  settingsOpen = true; renderSettings();
}
function renderSettings() {
  const opt = (v, label, c) => `<option value="${v}"${String(v) === String(c) ? ' selected' : ''}>${esc(label)}</option>`;
  const sw = (name, label) => `<label class="switch"><input type="checkbox" data-sw="${name}"${settings[name] ? ' checked' : ''}><span></span>${esc(label)}</label>`;
  const mock = th => `<div class="tc-mock" data-theme="${th}"><div class="tc-bar"><i></i><i></i><i></i><b></b></div>
    <div class="tc-body" style="grid-template-columns:14px 30px 1fr 50px"><div class="tc-rail"></div><div class="tc-dock" style="border-left:0;border-right:1px solid var(--line)"></div>
    <div class="tc-ed"><i></i><i style="width:70%"></i><i style="width:50%"></i><i style="width:80%"></i></div><div class="tc-dock"></div></div></div>`;
  const mins = [0, 1, 2, 5, 10, 15, 30, 60], secs = [0, 10, 20, 30, 60, 90];
  const body = {
    general: `<h3>${esc(t('set.language'))}</h3><p class="hint">${esc(t('set.languageHint'))}</p>
      <select class="wide-sel" data-sel="lang">${opt('auto', t('a.langAuto'), settings.lang)}${opt('en', 'English', settings.lang)}${opt('de', 'Deutsch', settings.lang)}</select>
      <h3>${esc(t('set.layout'))}</h3>${sw('side', t('set.side'))}${sw('dock', t('set.panels'))}${sw('autoHide', t('set.autoHide'))}`,
    appearance: (window.Shared ? Shared.scopePicker() : '') + `<h3>${esc(t('set.theme'))}</h3><div class="theme-grid">` + THEMES.map(th =>
      `<button class="theme-card${settings.theme === th ? ' active' : ''}" data-theme-pick="${th}">${mock(th)}
       <div class="theme-name">${esc(t('theme.' + th))}<span>${settings.theme === th ? '&#10003;' : ''}</span></div></button>`).join('') + '</div>' + (window.Shared ? Shared.layoutHeading() : ''),
    security: `<h3>${esc(t('set.lockMin'))}</h3><p class="hint">${esc(t('set.lockMinHint'))}</p>
      <select class="wide-sel" data-num="lockMin">${mins.map(m => opt(m, m ? t('set.minutes', {n: m}) : t('set.never'), settings.lockMin)).join('')}</select>
      ${sw('lockOnHide', t('set.lockOnHide'))}
      <h3>${esc(t('set.typeDelay'))}</h3><p class="hint">${esc(t('set.typeDelayHint'))}</p>
      <select class="wide-sel" data-num="typeDelay">${[300, 500, 1000, 2000, 3000, 5000].map(ms => opt(ms, t('set.secondsPlain', {n: (ms / 1000).toLocaleString(loc())}), settings.typeDelay)).join('')}</select>
      <h3>${esc(t('set.clearSec'))}</h3><p class="hint">${esc(t('set.clearSecHint'))}</p>
      <select class="wide-sel" data-num="clearSec">${secs.map(s => opt(s, s ? t('set.seconds', {n: s}) : t('set.never'), settings.clearSec)).join('')}</select>
      <h3>${esc(t('set.forget'))}</h3><p><button class="btn-sm" data-pref="forgetRecent">${esc(t('set.forgetRecent'))}</button></p>`,
    keys: '<div id="keysBox"></div>'
  };
  const sections = ['general', 'appearance', 'security', 'keys'];
  $('#modalTitle').textContent = t('set.title');
  $('#modalBody').innerHTML = `<div class="prefs"><nav>${sections.map(k =>
    `<button data-sec="${k}" class="${k === prefsSection ? 'active' : ''}">${esc(t('set.' + k))}</button>`).join('')}</nav><section>${body[prefsSection]}</section></div>`;
  if (prefsSection === 'keys') Shortcuts.editor($('#keysBox'), {MENUS, keys: settings.keys || {}, t, fmtKey, comboOf, label: a => t('a.' + a),
    onChange: keys => { settings.keys = keys; applySettings(); }});
  $('#modalFoot').innerHTML = `<button class="btn-sm" data-pref="reset">${esc(t('set.reset'))}</button><span class="flex"></span>
    <button class="btn-sm primary" data-pref="done">${esc(t('set.done'))}</button>`;
}
$('#modal').addEventListener('click', e => {
  if (!settingsOpen) return;
  const el = e.target.closest('[data-sec],[data-theme-pick],[data-pref]'); if (!el) return;
  if (el.dataset.sec) prefsSection = el.dataset.sec;
  else if (el.dataset.themePick) settings.theme = el.dataset.themePick;
  else if (el.dataset.pref === 'done') return closeModal();
  else if (el.dataset.pref === 'reset') { const keep = {theme: settings.theme, lang: settings.lang}; settings = {...DEF, gen: {...DEF.gen}, ...keep}; toast(t('set.resetDone')); }
  else if (el.dataset.pref === 'forgetRecent') { recent = []; saveState(); toast(t('toast.forgotten')); }
  applySettings(); renderSettings();
});
$('#modal').addEventListener('change', e => {
  if (!settingsOpen) return;
  const el = e.target;
  if (el.dataset.sw) settings[el.dataset.sw] = el.checked;
  else if (el.dataset.sel) settings[el.dataset.sel] = el.value;
  else if (el.dataset.num) settings[el.dataset.num] = +el.value;
  else return;
  activity(); applySettings(); renderSettings();
});
function setLang(l) { settings.lang = l; applySettings(); }
function setTheme(th) { settings.theme = th; applySettings(); }
function applyLanguage() {
  document.documentElement.lang = lang;
  $$('[data-i18n]').forEach(n => n.textContent = t(n.dataset.i18n));
  $('#q').placeholder = t('ui.search');
  buildMenubar(); buildToolbars();
  if (booted) renderAll();
}
let appliedKeys = null;
function applySettings() {
  if (window.AutoHide) AutoHide.set(settings.autoHide);
  if (!THEMES.includes(settings.theme)) settings.theme = 'dark';
  if (window.Shared) Shared.push({theme: settings.theme, lang: settings.lang});
  document.documentElement.dataset.theme = settings.theme;
  if (JSON.stringify(settings.keys || {}) !== appliedKeys) { appliedKeys = JSON.stringify(settings.keys || {}); Shortcuts.apply(MENUS, settings.keys || {}); buildKeymap(); buildToolbars(); }
  const nl = effectiveLang();
  if (nl !== lang) { lang = nl; applyLanguage(); }
  $('#side').classList.toggle('hidden', !settings.side);
  $('#dock').classList.toggle('hidden', !settings.dock);
  $$('[data-act="togglePanels"]').forEach(b => b.classList.toggle('active', settings.dock));
  $$('[data-act="toggleSide"]').forEach(b => b.classList.toggle('active', settings.side));
  if (booted) updateStatus();
  saveState();
}

/* ================= Keyboard ================= */
function comboOf(e) {
  let k = e.key;
  if (/^Digit\d$/.test(e.code)) k = e.code.slice(5);
  else if (e.code === 'Comma') k = ',';
  else if (e.code === 'Period') k = '.';
  else if (e.code === 'Backslash' || e.code === 'IntlBackslash') k = '\\';
  else if (e.code === 'Space') k = 'Space';
  else if (e.code === 'Minus' || e.code === 'NumpadSubtract') k = '-';
  else if (e.code === 'Equal') k = '=';
  else if (e.code === 'NumpadAdd') k = '+';
  else if (k.length === 1) k = k.toUpperCase();
  return (e.ctrlKey || e.metaKey ? 'Ctrl+' : '') + (e.shiftKey ? 'Shift+' : '') + (e.altKey ? 'Alt+' : '') + k;
}
const typing = () => { const a = document.activeElement; return a && ((a.tagName === 'INPUT' && !['range', 'checkbox', 'color'].includes(a.type)) || a.tagName === 'TEXTAREA' || a.tagName === 'SELECT' || a.isContentEditable); };
window.addEventListener('keydown', e => {
  if (window.Shortcuts && Shortcuts.recording) return;
  if (e.key === 'Escape') {
    if ($('#modal').classList.contains('show')) closeModal();
    else if (menuOpen) closeMenus();
    else if (mode !== 'view') cancelEdit();
    else if (query) { query = ''; $('#q').value = ''; renderList(); }
    return;
  }
  if (e.ctrlKey && e.altKey) return;
  if ($('#modal').classList.contains('show')) return;
  const combo = comboOf(e);
  // In a field only the shortcuts with Ctrl work (and not Ctrl+C/V/X/A/Z — those edit the text).
  if (typing() && (!combo.startsWith('Ctrl+') || /^Ctrl\+(Shift\+)?[CVXAZY]$/.test(combo) && combo !== 'Ctrl+Shift+C')) return;
  if (!typing() && (e.key === 'ArrowDown' || e.key === 'ArrowUp') && unlocked() && mode === 'view' && view !== 'security') { e.preventDefault(); move(e.key === 'ArrowDown' ? 1 : -1); return; }
  if (combo === 'Ctrl+C' && String(getSelection())) return;
  const acts = KEYMAP[combo], act = acts && acts.find(allowed);
  if (acts) { e.preventDefault(); e.stopPropagation(); if (act) run(act); }
}, true);

/* ================= Files from outside, right-click, focus ================= */
if (window.__TAURI__) window.__TAURI__.event.listen('tauri://drag-drop', ev => {
  const p = ((ev.payload && ev.payload.paths) || []).filter(x => /\.pstudio$/i.test(x));
  if (p.length) openVault(p[0]);
  else if (hasSel() && ev.payload.paths.length) attachFiles(ev.payload.paths);   // files dropped on an open entry
  else toast(t('toast.dropVault'));
});
{
  const item = (act, label) => ({id: act, label: label || t('a.' + act), accel: keyOf(act) || null, enabled: allowed(act)});
  Native.setProvider(e => {
    const r = e.target.closest('#listBox [data-id]');
    if (r && unlocked()) {
      if (r.dataset.id !== selId) select(r.dataset.id);
      const i = items.find(x => x.id === r.dataset.id); if (!i) return null;
      const en = (act, ok) => ({...item(act), enabled: ok});
      return [en('copyUser', !!i.user), en('copyPass', i.pass), en('copyCode', i.otp), en('openSite', !!i.url), null, en('autoType', i.kind !== 'note' && (!!i.user || i.pass)), null, en('editEntry', true), en('toggleFav', true), null, en('deleteEntry', true)];
    }
    if (e.target.closest('#listBox') && unlocked()) return [item('newLogin'), item('newNote'), item('addCode'), null, item('importCsv')];
    return null;
  });
  Native.setHandler(id => {
    // The menu was opened on a row that is selected now; the actions use it.
    if (A[id]) { if (['copyUser', 'copyPass', 'copyCode', 'openSite', 'autoType', 'editEntry', 'toggleFav', 'deleteEntry'].includes(id) && mode !== 'view') return; A[id](); }
  });
}
/* Another computer may have changed the file (iCloud Drive, OneDrive …): take it in when the window gets the focus. */
window.addEventListener('focus', async () => {
  if (!unlocked() || !invoke) return;
  try {
    const r = await invoke('vault_reload');
    if (r) { items = r; if (selId && !items.some(i => i.id === selId)) { selId = null; entry = null; } else if (selId && mode === 'view') entry = await invoke('entry_get', {id: selId}).catch(() => null); renderSide(); renderList(); if (mode === 'view') renderDetail(); toast(t('toast.reloaded')); }
  } catch (e) { if (String(e) === 'changed-elsewhere') { toast(t('err.changed-elsewhere')); } }
});

/* Test hook (like the other apps' __md / __dt / __vd). */
window.__pw = {A, run, get items() { return items; }, set items(v) { items = v; renderAll(); }, get vaultPath() { return vaultPath; }, opened, lock, select, setView,
  get view() { return view; }, get mode() { return mode; }, get draft() { return draft; }, settings: () => settings, visible, get codes() { return codes; }, paintCodes};

/* ================= Boot ================= */
(async function boot() {
  await loadTexts();
  let saved = null;
  try { saved = JSON.parse(localStorage.getItem(STORE)); } catch (e) {}
  if (saved) {
    if (saved.settings) settings = {...DEF, ...saved.settings, gen: {...DEF.gen, ...(saved.settings.gen || {})}};
    recent = saved.recent || []; lastVault = saved.lastVault || '';
  }
  // Theme, layout and language shared by all Studio apps (shared.js); the shared values win over this app's own.
  if (window.Shared) await Shared.init({app: 'pw', apply: sh => {
    if (sh.theme) settings.theme = sh.theme;
    if (sh.lang) settings.lang = sh.lang;
    if (booted) applySettings();
  }});
  lang = effectiveLang();
  applyLanguage();
  booted = true;
  applySettings();
  // The last vault is offered again — when its file is still there.
  if (lastVault && invoke && await invoke('vault_check', {path: lastVault}).catch(() => 'missing') !== 'vault') lastVault = '';
  lockTarget = lastVault;
  renderAll();
  if (invoke) {
    window.__TAURI__.window.getCurrentWindow().onCloseRequested(async ev => {
      saveState();
      if (mode !== 'view' && formDirty && !await ask(t('confirm.quit'), t('confirm.quitOk'))) ev.preventDefault();
    });
    const first = await invoke('initial_files').catch(() => []);
    if (first && first.length) openVault(first[0]);
    window.__TAURI__.event.listen('open-files', e => { if (e.payload && e.payload.length) openVault(e.payload[0]); });
  }
})();
