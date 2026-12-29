'use strict';
const $ = s => document.querySelector(s);
const DESKTOP = navigator.userAgent.includes('CyberNAS-Desktop');
let PAGES = [], current = '', timer = null, loadSeq = 0;

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') e.className = v; else if (k === 'text') e.textContent = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat()) if (c !== null && c !== undefined && c !== false) e.append(c instanceof Node ? c : String(c));
  return e;
}
function human(n) { n = +n || 0; for (const u of ['B','KB','MB','GB','TB']) { if (n < 1024 || u === 'TB') return (u === 'B' ? n.toFixed(0) : n.toFixed(1)) + ' ' + u; n /= 1024; } }
function status(t) { $('#status').textContent = t; }

async function api(path, opts = {}) {
  const o = Object.assign({ credentials: 'same-origin', headers: {} }, opts);
  if (o.method === 'POST') o.headers['X-CyberNAS'] = '1';
  if (o.json !== undefined) { o.body = JSON.stringify(o.json); o.headers['Content-Type'] = 'application/json'; }
  const r = await fetch(path, o);
  if (r.status === 401) { showLogin(); throw new Error('Please sign in.'); }
  let d = {}; try { d = await r.json(); } catch (e) {}
  if (!r.ok) throw new Error(d.error || ('Error ' + r.status));
  return d;
}

// ---------------- login ----------------
function showLogin() { $('#app').classList.add('hidden'); $('#login').classList.remove('hidden'); $('#lp').focus(); }
$('#loginform').addEventListener('submit', async ev => {
  ev.preventDefault(); $('#lerr').textContent = '';
  try { await api('/api/login', { method: 'POST', json: { user: $('#lu').value, password: $('#lp').value } }); $('#lp').value = ''; boot(); }
  catch (e) { $('#lerr').textContent = e.message; }
});
$('#logout').addEventListener('click', async () => { try { await api('/api/logout', { method: 'POST' }); } catch (e) {} showLogin(); });
$('#donate').addEventListener('click', () => go('about'));
function currentTheme() {
  const attr = document.documentElement.getAttribute('data-theme');
  if (attr === 'light' || attr === 'dark') return attr;
  return (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) ? 'dark' : 'light';
}
function applyTheme(mode) {
  document.documentElement.setAttribute('data-theme', mode);
  try { localStorage.setItem('cybernas-theme', mode); } catch (e) {}
  const lbl = mode === 'light' ? 'Dark Mode' : 'Light Mode';
  for (const btn of document.querySelectorAll('.theme-toggle')) {
    btn.textContent = lbl;
    btn.setAttribute('aria-label', 'Switch to ' + lbl);
    btn.title = 'Switch to ' + lbl;
  }
}
(function initTheme() {
  let saved = null;
  try { saved = localStorage.getItem('cybernas-theme'); } catch (e) {}
  applyTheme(saved === 'light' || saved === 'dark' ? saved : currentTheme());
  for (const btn of document.querySelectorAll('.theme-toggle')) {
    btn.addEventListener('click', () => applyTheme(currentTheme() === 'light' ? 'dark' : 'light'));
  }
})();

$('#menu').addEventListener('click', () => $('#tabs').classList.toggle('open'));
$('#mclose').addEventListener('click', closeModal);
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeModal(); });

async function start() {
  try {
    const h = await api('/api/hello');
    $('#ver').textContent = 'v' + h.version;
    document.body.classList.toggle('high', h.theme === 'high');
    if (!h.login) return showLogin();
    boot();
  } catch (e) { document.body.textContent = 'CyberNAS is not answering: ' + e.message; }
}

async function boot() {
  $('#login').classList.add('hidden'); $('#app').classList.remove('hidden');
  PAGES = await api('/api/pages');
  const nav = $('#tabs'); nav.textContent = '';
  for (const p of PAGES) nav.append(el('button', { role: 'tab', id: 'tab-' + p.id, onclick: () => go(p.id) }, p.title));
  route();
}
window.addEventListener('hashchange', route);
function go(id) { if (location.hash === '#' + id) route(); else location.hash = id; }
function route() {
  const id = (location.hash || '#about').slice(1);
  current = PAGES.some(p => p.id === id) ? id : 'about';
  for (const b of document.querySelectorAll('nav button')) b.setAttribute('aria-selected', b.id === 'tab-' + current);
  $('#tabs').classList.remove('open');
  load(true);
}

// ---------------- pages ----------------
async function load(first) {
  clearTimeout(timer); const seq = ++loadSeq, id = current;
  if (id === 'files') return files('');
  if (first) { $('#main').textContent = ''; $('#main').append(el('p', { class: 'dim' }, 'Loading...')); }
  status('Loading ' + id + '...');
  try {
    const p = await api('/api/page/' + id);
    if (seq !== loadSeq) return;
    const keep = $('#main').scrollTop;
    render(id, p);
    if (!first) $('#main').scrollTop = keep;
    status('Updated ' + new Date().toLocaleTimeString());
    if (p.refresh) timer = setTimeout(() => { if (current === id && $('#modal').classList.contains('hidden')) load(false); else timer = setTimeout(() => load(false), 3000); }, p.refresh * 1000);
  } catch (e) { if (seq === loadSeq) { $('#main').textContent = ''; $('#main').append(el('div', { class: 'note bad' }, 'Could not load this page: ' + e.message)); status('Error'); } }
}

function render(id, p) {
  const m = $('#main'); m.textContent = '';
  if (p.about) return about(m, p);
  m.append(el('h1', {}, p.title), el('p', { class: 'intro' }, p.intro || ''));
  if (p.install && p.install.dashboard) m.append(installPanel(p.install));
  if (p.missing && p.missing.length) m.append(missingCard(p.missing));
  if (p.install && !p.install.dashboard) m.append(installPanel(p.install));
  for (const s of p.sections || []) m.append(section(s, id));
  if (p.actions && p.actions.length) { m.append(el('h2', {}, 'Do something')); m.append(el('div', { class: 'actions' }, p.actions.map(a => actionCard(id, a)))); }
}

function installPanel(ip) {
  const n = ip.missing.length;
  const box = el('div', { class: 'install' + (ip.dashboard ? ' big' : '') });
  box.append(el('h3', {}, ip.title + (n ? ' (' + n + ')' : '')));
  if (!n) box.append(el('p', {}, '✔ Everything' + (ip.dashboard ? '' : ' this page needs') + ' is installed.'));
  else {
    box.append(el('p', {}, (ip.dashboard ? 'These tools are not on this computer yet: ' : 'This page needs: ') + ip.missing.map(x => x.label + (x.package ? ' (' + x.package + ')' : ' - ' + x.note)).join(', ') + '.'),
      el('p', { class: 'small dim' }, 'One password prompt. CyberNAS checks with apt-get -s first and stops if anything would be removed, especially NVIDIA drivers. It never removes packages, and checks the NVIDIA driver afterwards.'));
    const jf = el('input', { type: 'checkbox' }), ha = el('input', { type: 'checkbox' });
    if (ip.dashboard) box.append(el('div', { class: 'opts' },
      el('label', { class: 'chk' }, jf, 'Also set up the Jellyfin server in Docker (big download)'),
      el('label', { class: 'chk' }, ha, 'Also set up Home Assistant in Docker (big download)')));
    box.append(el('button', { class: 'biginstall', onclick: () => {
      const extra = [jf.checked ? 'Jellyfin' : '', ha.checked ? 'Home Assistant' : ''].filter(Boolean);
      if (!confirm('Install ' + (ip.dashboard ? 'everything missing' : 'what this page needs') + (extra.length ? ' and set up ' + extra.join(' and ') : '') + '?' + String.fromCharCode(10,10) + 'Nothing will be removed. Continue?')) return;
      runInstall({ page: ip.page, jellyfin: jf.checked, homeassistant: ha.checked }, ip.title);
    } }, ip.title));
  }
  box.append(' ', el('button', { class: 'small', onclick: () => runAct('/api/action/install/simulate', { page: ip.page }, 'Preview (apt-get -s, changes nothing)') }, 'Preview what would be installed'));
  if (ip.rows && ip.dashboard) box.append(el('details', {}, el('summary', {}, 'All tools'), el('div', { class: 'tw' }, el('table', {}, el('tr', {}, ['Tool', 'State', 'Package', 'What it is for'].map(x => el('th', {}, x))),
    ip.rows.map(r => el('tr', {}, r.map((x, i) => el('td', { class: i === 1 ? (x === 'installed' ? 'ok' : 'warn') : null }, x))))))));
  if (ip.dashboard && ip.last) box.append(el('details', {}, el('summary', {}, 'Last install log'), el('pre', {}, ip.last)));
  if (ip.dashboard) box.append(el('p', { class: 'small dim' }, 'From a terminal or over SSH: ', el('code', {}, ip.cli)));
  return box;
}
async function runInstall(args, label) {
  openModal(label, el('p', { class: 'dim' }, 'Starting...'));
  let r; try { r = await api('/api/action/install/install', { method: 'POST', json: args }); } catch (e) { return openModal(label, el('div', { class: 'note bad' }, e.message)); }
  if (!r.needs_admin) return show(label, r, '/api/action/install/install');
  const out = el('pre', {}, 'Waiting...');
  show(label, r, '/api/action/install/install');
  $('#mbody').append(el('h3', {}, 'Progress'), out);
  const t = setInterval(async () => {
    try { const p = await api('/api/install-progress'); if (p.text) { out.textContent = p.text; out.scrollTop = out.scrollHeight; } } catch (e) {}
    if ($('#modal').classList.contains('hidden')) clearInterval(t);
  }, 1500);
}
function missingCard(list) {
  return el('div', { class: 'miss' }, el('h3', {}, 'Missing tools'),
    el('p', { class: 'small dim' }, 'These features need a free tool that is not on this computer yet. Installing asks for the administrator password, and CyberNAS stops if anything would be removed.'),
    el('ul', {}, list.map(x => el('li', {}, el('b', {}, x.package), ' \u2014 ' + x.why + ' ',
      el('button', { class: 'small', onclick: () => runAct('/api/install', { package: x.package }, 'Install ' + x.package) }, 'Install')))));
}

function section(s, page) {
  const c = el('div', { class: 'card' }); if (s.title) c.append(el('h3', {}, s.title));
  if (s.kind === 'kv') c.append(el('table', { class: 'kv' }, s.items.map(([k, v]) => el('tr', {}, el('td', {}, k), el('td', {}, v)))));
  else if (s.kind === 'note') { c.className = 'note ' + (s.level || ''); if (s.title) c.firstChild.remove(); if (s.title) c.append(el('b', {}, s.title + ': ')); c.append(s.text); }
  else if (s.kind === 'pre') c.append(el('pre', {}, s.text));
  else if (s.kind === 'bars') for (const b of s.items) c.append(el('div', { class: 'bar' }, el('div', { class: 'lbl' }, el('span', {}, b.label), el('span', { class: 'dim' }, b.detail)),
    el('div', { class: 'track', role: 'progressbar', 'aria-valuenow': b.pct, 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-label': b.label },
      el('div', { class: 'fill' + (b.pct >= 90 ? ' crit' : b.pct >= 75 ? ' hi' : ''), style: 'width:' + Math.min(100, b.pct) + '%' }))));
  else if (s.kind === 'table') {
    if (!s.rows.length) c.append(el('p', { class: 'dim' }, s.empty));
    else {
      const hasAct = s.rows.some(r => r.actions && r.actions.length);
      c.append(el('div', { class: 'tw' }, el('table', {}, el('tr', {}, s.cols.map(x => el('th', {}, x)), hasAct ? el('th', {}, 'Actions') : null),
        s.rows.map(r => { const cells = Array.isArray(r) ? r : r.cells;
          return el('tr', {}, cells.map(x => el('td', { class: /^(FAILING|DEGRADED|FAILED|bad|failed)/.test(String(x)) ? 'bad' : /^(Healthy|healthy|OK|active|ONLINE)$/.test(String(x)) ? 'ok' : null }, x)),
            hasAct ? el('td', {}, (r.actions || []).map(a => el('button', { class: 'small' + (a.danger ? ' danger' : ''), onclick: () => {
              if (a.danger && !confirm(a.label + ': are you sure?')) return; runAct('/api/action/' + page + '/' + a.id, a.args, a.label); } }, a.label))) : null); }))));
    }
  }
  return c;
}

function isPathField(f) {
  if (f.type === 'password' || f.type === 'number' || f.type === 'select' || f.type === 'multiselect' || f.type === 'checkbox') return false;
  const hay = [f.name, f.label, f.placeholder].filter(Boolean).join(' ');
  return /\b(path|dir|directory|folder|mount|target|dest|destination|source|root|location)\b|^\//i.test(hay);
}
async function openPathBrowser(inp, title) {
  const wrap = el('div', {});
  const render = async (rel) => {
    wrap.textContent = '';
    wrap.append(el('p', { class: 'dim' }, 'Loading folders...'));
    try {
      const d = await api('/api/files?path=' + encodeURIComponent(rel || ''));
      wrap.textContent = '';
      const curPath = d.abs_path || ('/' + (d.path || ''));
      const bar = el('div', { class: 'path-row', style: 'margin-bottom:10px' },
        el('span', { class: 'dim small', style: 'flex:1;word-break:break-all' }, 'Current: ' + curPath),
        el('button', { type: 'button', class: 'primary small', onclick: () => { inp.value = curPath; closeModal(); inp.focus(); } }, 'Use this folder'));
      wrap.append(bar);
      const list = el('div', { class: 'tw' });
      const rows = [];
      if (d.path) {
        const up = d.path.split('/').slice(0, -1).join('/');
        rows.push(el('tr', {}, el('td', { class: 'n', tabindex: 0, onclick: () => render(up) }, '\u2B06 .. (Up one folder)')));
      }
      for (const it of (d.items || []).filter(x => x.dir)) {
        const next = d.path ? d.path + '/' + it.name : it.name;
        rows.push(el('tr', {}, el('td', { class: 'n', tabindex: 0, onclick: () => render(next) }, '\uD83D\uDCC1 ' + it.name)));
      }
      list.append(rows.length ? el('table', {}, el('tbody', {}, rows)) : el('p', { class: 'dim' }, 'No subfolders here. Click "Use this folder" to select it.'));
      wrap.append(list);
    } catch (e) {
      wrap.textContent = '';
      wrap.append(el('div', { class: 'note bad' }, 'Could not browse folders: ' + e.message));
    }
  };
  openModal('Browse: ' + (title || 'Choose folder'), wrap);
  render('');
}
function fieldEl(f) {
  let inp;
  if (f.type === 'select') inp = el('select', { name: f.name }, f.options.map(o => el('option', { value: o, selected: String(o) === String(f.default) }, o)));
  else if (f.type === 'multiselect') inp = el('select', { name: f.name, multiple: true, size: Math.min(5, Math.max(2, f.options.length)) }, f.options.map(o => el('option', { value: o }, o)));
  else if (f.type === 'checkbox') return el('label', { class: 'chk' }, el('input', { type: 'checkbox', name: f.name, checked: !!f.default }), f.label);
  else inp = el('input', { name: f.name, type: f.type === 'number' ? 'number' : f.type === 'password' ? 'password' : 'text', value: f.default ?? '', placeholder: f.placeholder || '', autocomplete: f.type === 'password' ? 'new-password' : 'off' });
  if (isPathField(f)) {
    const browseBtn = el('button', { type: 'button', class: 'small', onclick: () => openPathBrowser(inp, f.label) }, 'Browse\u2026');
    return el('label', {}, f.label, el('div', { class: 'path-row' }, inp, browseBtn));
  }
  return el('label', {}, f.label, inp);
}
function formValues(form) {
  const v = {};
  for (const i of form.querySelectorAll('input,select')) {
    if (i.type === 'checkbox') v[i.name] = i.checked;
    else if (i.multiple) v[i.name] = [...i.selectedOptions].map(o => o.value);
    else v[i.name] = i.value;
  }
  return v;
}
function actionCard(page, a) {
  const form = el('form', {}, a.fields.map(fieldEl), el('button', { type: 'submit', class: a.danger ? 'danger' : 'primary' }, a.label));
  form.addEventListener('submit', ev => { ev.preventDefault();
    if (a.confirm && !confirm(a.confirm + '\n\nContinue?')) return;
    runAct('/api/action/' + page + '/' + a.id, formValues(form), a.label); });
  return el('div', { class: 'act' }, el('h4', {}, a.label), a.help ? el('p', {}, a.help) : null, form);
}

// ---------------- running actions ----------------
function openModal(title, ...body) { $('#mtitle').textContent = title; const b = $('#mbody'); b.textContent = ''; b.append(...body); $('#modal').classList.remove('hidden'); $('#mclose').focus(); }
function closeModal() { if ($('#modal').classList.contains('hidden')) return; $('#modal').classList.add('hidden'); if (current && current !== 'files') load(false); }

async function runAct(path, args, label) {
  openModal(label, el('p', { class: 'dim' }, 'Working...'));
  try { show(label, await api(path, { method: 'POST', json: args || {} }), path); }
  catch (e) { openModal(label, el('div', { class: 'note bad' }, e.message)); }
}
async function copyText(text, pre) {
  if (navigator.clipboard && window.isSecureContext) {
    try { await navigator.clipboard.writeText(text); return true; } catch (e) {}
  }
  const ta = el('textarea', {}); ta.readOnly = true;
  ta.value = text; ta.style.position = 'fixed'; ta.style.left = '-9999px'; ta.style.top = '0';
  document.body.append(ta);
  let ok = false;
  try { ta.focus(); ta.select(); ta.setSelectionRange(0, text.length); ok = document.execCommand('copy'); } catch (e) { ok = false; }
  ta.remove();
  if (!ok && pre) {
    try { const sel = window.getSelection(); const range = document.createRange(); range.selectNodeContents(pre); sel.removeAllRanges(); sel.addRange(range); } catch (e) {}
  }
  return ok;
}
function commandBox(title, text) {
  const pre = el('pre', { class: 'cmd' }, text);
  const fb = el('span', { class: 'small dim', style: 'margin-left:8px' }, '');
  const btn = el('button', { class: 'small', onclick: async () => { const ok = await copyText(text, pre); fb.textContent = ok ? 'Copied' : 'Select and copy'; } }, 'Copy command');
  return [title ? el('p', { class: 'small' }, el('b', {}, title)) : null, pre, btn, fb];
}
function commandBoxes(r) {
  if (r.remote_client && r.remote_command) {
    return [el('p', { class: 'dim' }, 'You are using CyberNAS from another computer, so run this from a terminal on that computer (for example the Cyberdeck). It connects to the NAS over SSH and asks for the NAS login password, then the administrator password:'),
      ...commandBox('From this computer (over SSH):', r.remote_command),
      ...commandBox('Or in a terminal on the NAS itself:', r.command)];
  }
  return commandBox('', r.command);
}
function show(label, r, path) {
  if (r.ask) {
    const form = el('form', {}, r.ask.map(fieldEl), el('button', { type: 'submit', class: 'primary' }, 'Continue'));
    form.addEventListener('submit', ev => { ev.preventDefault(); runAct(path.replace(/[^/]+$/, r.then), Object.assign({}, r.args, formValues(form)), label); });
    return openModal(label, form);
  }
  if (r.needs_admin) {
    const out = el('div', {});
    const parts = [el('p', {}, 'This step needs the administrator password: ', el('b', {}, r.why), '.')];
    if (DESKTOP) {
      parts.push(el('button', { class: 'primary', onclick: () => { if (!/^[0-9a-f]{12}$/.test(String(r.id))) return; location.href = 'cybernas-admin://' + r.id; out.textContent = 'Waiting for the password window...'; poll(r.id, out); } }, 'Enter my password and run it'));
    } else {
      parts.push(el('p', { class: 'dim' }, 'From a browser, CyberNAS can\'t show the computer\'s password window. Do one of these:'),
        el('ul', {}, el('li', {}, 'Click the same button in the CyberNAS app on the NAS itself, or'),
          el('li', {}, 'Turn on Full Admin Mode once (Repair page, from the app), or'),
          el('li', {}, 'Run this on the NAS in a terminal:')),
        ...commandBoxes(r));
    }
    return openModal(label, ...parts, out);
  }
  openModal(label, el('div', { class: 'note' }, 'Done.'), el('pre', {}, r.message || 'Done.'));
}
async function poll(id, out) {
  for (let i = 0; i < 1800; i++) {
    await new Promise(r => setTimeout(r, 1000));
    let s; try { s = await api('/api/pending/' + id + '/status'); } catch (e) { out.textContent = e.message; return; }
    if (s.state === 'done') { out.textContent = ''; out.append(el('div', { class: 'note ' + (s.result.ok ? '' : 'bad') }, s.result.cancelled ? 'Cancelled. Nothing changed.' : s.result.ok ? 'Done.' : 'It did not work:'), el('pre', {}, s.result.message)); return; }
    if (s.state === 'gone') { out.textContent = 'That request expired. Try again.'; return; }
    if (s.state === 'running') out.textContent = 'Running...';
  }
}

// ---------------- about ----------------
function about(m, p) {
  const box = el('div', { class: 'donatebox' }, el('h2', {}, '\u2764 Help me keep this free \u2014 Sponsor Now'),
    el('p', {}, 'CyberNAS is free and open source, built by one disabled Navy veteran with no company behind it. Every test, bug fix and new feature costs real money in AI tools and test hardware. If it keeps your files safe, please chip in. Even $3 keeps the next version coming.'));
  m.append(el('div', { class: 'about' }, el('img', { src: '/icon.svg', width: 128, height: 128, alt: 'CyberNAS logo' }), el('h1', {}, 'CyberNAS'), el('p', { class: 'dim' }, 'Version ' + p.version),
    box, el('a', { href: /^https:\/\/github\.com\/sponsors\/[A-Za-z0-9-]+$/.test(p.donate) ? p.donate : 'https://github.com/sponsors/venuspcs', target: '_blank', rel: 'noopener noreferrer' }, el('button', { class: 'bigdonate' }, '\u2764  Help me keep this free - Sponsor Now')),
    el('p', {}, p.intro), el('p', { class: 'dim' }, 'License: GPL-3.0-or-later'),
    ...(p.sections || []).map(s => section(s, 'about'))));
}

// ---------------- files & streaming ----------------
let filePath = '';
async function files(path) {
  filePath = path; const m = $('#main'); status('Loading files...');
  let d; try { d = await api('/api/files?path=' + encodeURIComponent(path)); } catch (e) { m.textContent = ''; m.append(el('div', { class: 'note bad' }, e.message)); return; }
  m.textContent = ''; m.classList.add('files');
  const parts = d.path ? d.path.split('/') : [];
  const crumbs = el('div', { class: 'crumbs' }, el('button', { class: 'small', onclick: () => files('') }, 'Share'),
    parts.map((x, i) => el('button', { class: 'small', onclick: () => files(parts.slice(0, i + 1).join('/')) }, x)));
  const up = el('input', { type: 'file', multiple: true, 'aria-label': 'Choose files to upload' });
  const player = el('div', { class: 'player' });
  m.append(el('h1', {}, 'Files & Streaming'), el('p', { class: 'intro' }, 'Everything in the built-in share. Click a video, song or photo to play it right here, on any device. Free space: ' + human(d.free) + '.'), crumbs, player);
  if (!d.readonly) m.append(el('div', { class: 'card' }, el('h3', {}, 'Add'), up,
    el('button', { class: 'primary', onclick: () => upload(up.files) }, 'Upload'), ' ',
    el('button', { onclick: async () => { const n = prompt('New folder name'); if (!n) return; try { await api('/api/mkdir', { method: 'POST', json: { path: join(n) } }); files(filePath); } catch (e) { alert(e.message); } } }, 'New folder')));
  else m.append(el('div', { class: 'note' }, 'This share is read-only.'));
  const rows = d.items.map(it => {
    const rel = join(it.name), url = '/files/' + rel.split('/').map(encodeURIComponent).join('/');
    const media = /^(video|audio|image)\//.test(it.type);
    return el('tr', {}, el('td', { class: 'n', tabindex: 0, onclick: () => it.dir ? files(rel) : media ? play(player, it, url) : window.open(url + '?dl=1'),
      onkeydown: e => { if (e.key === 'Enter') e.target.click(); } }, (it.dir ? '\uD83D\uDCC1 ' : media ? '\u25B6 ' : '\uD83D\uDCC4 ') + it.name),
      el('td', {}, it.dir ? '' : human(it.size)), el('td', {}, new Date(it.mtime * 1000).toLocaleString()),
      el('td', {}, it.dir ? null : el('a', { href: url + '?dl=1' }, el('button', { class: 'small' }, 'Download')),
        d.readonly ? null : el('button', { class: 'small', onclick: async () => { const n = prompt('New name', it.name); if (!n || n === it.name) return; try { await api('/api/rename', { method: 'POST', json: { path: rel, name: n } }); files(filePath); } catch (e) { alert(e.message); } } }, 'Rename'),
        d.readonly ? null : el('button', { class: 'small danger', onclick: async () => { if (!confirm('Delete ' + it.name + '?')) return; try { await api('/api/delete', { method: 'POST', json: { path: rel } }); files(filePath); } catch (e) { alert(e.message); } } }, 'Delete')));
  });
  m.append(el('div', { class: 'card tw' }, rows.length ? el('table', {}, el('tr', {}, ['Name', 'Size', 'Changed', ''].map(x => el('th', {}, x))), rows) : el('p', { class: 'dim' }, 'This folder is empty.')));
  status(d.items.length + ' items');
}
function join(n) { return filePath ? filePath + '/' + n : n; }
function play(box, it, url) {
  box.textContent = '';
  const tag = it.type.startsWith('video') ? 'video' : it.type.startsWith('audio') ? 'audio' : 'img';
  box.append(el('h3', {}, it.name), el(tag, tag === 'img' ? { src: url, alt: it.name } : { src: url, controls: true, autoplay: true, preload: 'metadata' }));
  box.scrollIntoView({ behavior: 'smooth' });
}
async function upload(list) {
  for (const f of list) {
    status('Uploading ' + f.name + '...');
    const r = await fetch('/api/upload?path=' + encodeURIComponent(filePath) + '&name=' + encodeURIComponent(f.name), { method: 'POST', body: f, credentials: 'same-origin', headers: { 'X-CyberNAS': '1' } });
    if (!r.ok) { let e = {}; try { e = await r.json(); } catch (x) {} alert('Upload of ' + f.name + ' failed: ' + (e.error || r.status)); }
  }
  files(filePath);
}
start();
