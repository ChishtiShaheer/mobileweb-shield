'use strict';
const $ = s => document.querySelector(s);
const enc = new TextEncoder(), dec = new TextDecoder();
let csrf = null, user = null, editing = null;
const uid = () => crypto.randomUUID();
const store = (k, v) => v === undefined ? JSON.parse(localStorage.getItem(k + user) || '[]') : localStorage.setItem(k + user, JSON.stringify(v));

let statusTimer = null;
function say(msg, bad, warn) {
  const s = $('#status');
  s.textContent = msg;
  s.className = bad ? 'bad' : warn ? 'warn' : 'ok';
  if (statusTimer) clearTimeout(statusTimer);
  if (!bad) statusTimer = setTimeout(() => { s.className = ''; s.textContent = ''; }, 4500);
}
function li(parent, text, ...btns) {
  const e = document.createElement('li');
  const span = document.createElement('span'); span.textContent = text;
  const wrap = document.createElement('span'); wrap.className = 'item-btns';
  btns.forEach(b => wrap.append(b));
  e.append(span, wrap);
  parent.append(e);
}
function btn(label, fn, cls = 'secondary compact') {
  const b = document.createElement('button');
  b.textContent = label; b.className = cls; b.onclick = fn;
  return b;
}

// ----- Two-step confirmation for high-impact actions -----
// First click arms the button ("Confirm ...?"); a second click within CONFIRM_MS runs the action.
// Esc, moving focus away, or the timeout disarms it. No browser dialogs (they block the page).
const CONFIRM_MS = 5000;
let armed = null;
function disarm() {
  if (!armed) return;
  const {b, label, timer} = armed;
  clearTimeout(timer);
  b.textContent = label; b.classList.remove('confirming'); b.removeAttribute('aria-pressed');
  armed = null;
}
function confirmed(prompt, fn) {
  return async function (...a) {
    const b = this instanceof HTMLElement ? this : a[0] && a[0].currentTarget;
    if (armed && armed.b === b) { disarm(); return fn(...a); }
    disarm();
    armed = {b, label: b.textContent, timer: setTimeout(disarm, CONFIRM_MS)};
    b.textContent = `Confirm: ${prompt}?`; b.classList.add('confirming'); b.setAttribute('aria-pressed', 'true');
    say(`Click "${b.textContent}" again within ${CONFIRM_MS / 1000}s to proceed, or press Esc to cancel.`, false, true);
  };
}
addEventListener('keydown', e => { if (e.key === 'Escape' && armed) { disarm(); say('Cancelled'); } });
addEventListener('focusout', e => { if (armed && e.target === armed.b) setTimeout(() => { if (armed && document.activeElement !== armed.b) disarm(); }, 0); });

async function api(path, method = 'GET', body) {
  const h = {'Content-Type': 'application/json'}; if (csrf) h['X-CSRF-Token'] = csrf;
  const r = await fetch('/api' + path, {method, headers: h, body: body ? JSON.stringify(body) : undefined, credentials: 'same-origin'});
  const t = (r.headers.get('content-type') || '').includes('json') ? await r.json() : await r.text();
  if (!r.ok) throw Object.assign(new Error(t.error ? t.error.message : 'Request failed'), {code: t.error && t.error.code, status: r.status});
  return t;
}
const guard = fn => async (...a) => {
  try {
    await fn(...a);
  } catch (e) {
    const msg = e.code ? `${e.code}: ${e.message}` : (e.message || 'Operation failed');
    say(msg, true);
    if (e.status === 401 && user) setUser(null);
  }
};

// ----- Web Crypto: PBKDF2 -> AES-GCM-256 -----
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function deriveKey(pass, salt) {
  const m = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({name: 'PBKDF2', salt, iterations: 310000, hash: 'SHA-256'}, m, {name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
}
async function encrypt(pass, text) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({name: 'AES-GCM', iv}, await deriveKey(pass, salt), enc.encode(text));
  return {iv: b64(iv) + '.' + b64(salt), ct: b64(ct)};   // "iv" field holds "iv.salt"
}
async function decrypt(pass, ivs, ct) {
  const [iv, salt] = ivs.split('.').map(unb64);
  return dec.decode(await crypto.subtle.decrypt({name: 'AES-GCM', iv}, await deriveKey(pass, salt), unb64(ct)));
}

// ----- UI state -----
function setUser(u) {
  user = u && u.username; csrf = u && u.csrf;
  $('#who').textContent = u ? `${u.username} (${u.role})` : 'Signed out';
  $('#logout').hidden = !u; $('#p-login').hidden = !!u;
  const nav = $('#nav-tabs');
  if (nav) nav.hidden = !u;
  const role = u && u.role;
  if ($('#tab-admin')) $('#tab-admin').hidden = role !== 'admin';
  $('#p-notes').hidden = !['admin', 'analyst'].includes(role); $('#p-tools').hidden = $('#p-notes').hidden;
  $('#p-sess').hidden = !u; $('#p-account').hidden = !u; $('#p-report').hidden = !u; $('#p-admin').hidden = role !== 'admin';
  document.querySelectorAll('.tab-btn').forEach(x => x.classList.toggle('active', x.dataset.tab === 'all'));
  if (u) {
    renderNotes();
    if (['admin', 'analyst'].includes(role) && navigator.onLine) loadServerNotes();
    if (role === 'admin') loadSettings();
  } else {
    clearEditing();
    $('#thr').value = '';
  }
}

// Admin: show the current risk threshold as soon as an admin is signed in (login or reload).
async function loadSettings() {
  try { const s = await api('/admin/settings'); $('#thr').value = s.risk_threshold; } catch (e) { /* not admin / offline */ }
}

// ----- Tab navigation -----
document.querySelectorAll('.tab-btn').forEach(b => {
  b.onclick = () => {
    document.querySelectorAll('.tab-btn').forEach(x => x.classList.remove('active'));
    b.classList.add('active');
    const tab = b.dataset.tab;
    const cards = {
      notes: $('#p-notes'),
      sess: $('#p-sess'),
      account: $('#p-account'),
      tools: $('#p-tools'),
      admin: $('#p-admin'),
      report: $('#p-report')
    };
    if (tab === 'all') {
      if (cards.notes) cards.notes.hidden = false;
      if (cards.tools) cards.tools.hidden = false;
      if (cards.sess) cards.sess.hidden = false;
      if (cards.account) cards.account.hidden = false;
      if (cards.report) cards.report.hidden = false;
      if (cards.admin) cards.admin.hidden = false;
    } else {
      Object.entries(cards).forEach(([k, el]) => {
        if (!el) return;
        el.hidden = k !== tab;
        if (k === tab) el.scrollIntoView({behavior: 'smooth', block: 'nearest'});
      });
    }
  };
});
function net() {
  const o = navigator.onLine;
  const badge = $('#net');
  badge.textContent = o ? 'online' : 'offline';
  badge.classList.toggle('offline', !o);
  if (o && user) flush();
}
addEventListener('online', net); addEventListener('offline', net);

// ----- Login -----
$('#login').onclick = guard(async () => {
  const r = await api('/auth/login', 'POST', {username: $('#u').value, password: $('#p').value});
  $('#p').value = ''; setUser({...r.user, csrf: r.csrf}); say('Logged in'); flush();
});
$('#logout').onclick = guard(async () => { await api('/auth/logout', 'POST'); setUser(null); say('Logged out'); });

// ----- Notes + offline queue -----
function clearEditing() {
  editing = null;
  const el = $('#editing');
  if (el) { el.hidden = true; el.textContent = ''; }
}
async function loadServerNotes() {
  try {
    const r = await api('/notes');
    const local = store('notes');
    const byId = new Map(local.filter(x => x.id).map(x => [x.id, x]));
    const merged = local.filter(x => !x.id || x.pending || x.conflict || x.error);
    for (const s of r.notes) {
      const prev = byId.get(s.id);
      if (prev && (prev.pending || prev.conflict || prev.error)) continue;
      merged.push({lid: prev ? prev.lid : s.id, id: s.id, version: s.version, iv: s.iv, ct: s.ct, tag: s.tag, pending: false});
    }
    store('notes', merged);
    renderNotes();
  } catch (e) { /* offline or unauthorized */ }
}
function renderNotes() {
  const ul = $('#notes'); ul.replaceChildren(); $('#qlen').textContent = store('queue').length;
  const q = ($('#nsearch') ? $('#nsearch').value : '').trim().toLowerCase();
  const allNotes = store('notes');
  let count = 0;
  for (const n of allNotes) {
    if (q && !(n.tag || '').toLowerCase().includes(q)) continue;
    count++;
    const status = n.conflict ? `CONFLICT (server v${n.conflict})` : n.error ? `REJECTED ${n.error}` : n.pending ? 'pending' : 'synced';
    const startEdit = guard(async () => {
      if (!$('#pass').value) throw Object.assign(new Error('Enter passphrase to decrypt and edit'), {code: 'LOCAL'});
      $('#body').value = await decrypt($('#pass').value, n.iv, n.ct);
      $('#tag').value = n.tag || '';
      editing = {lid: n.lid, id: n.id, version: n.version};
      $('#editing').textContent = n.error
        ? `Fixing rejected note (${n.error}): correct it, then Save to resend`
        : `Editing "${n.tag || 'no tag'}" (base v${n.version})`;
      $('#editing').hidden = false;
    });
    // A note the server rejected was never stored: offer only "Edit & resend" and Delete.
    const items = n.error ? [btn('Edit & resend', startEdit)] : [
      btn('Decrypt', guard(async () => { $('#opened').textContent = await decrypt($('#pass').value, n.iv, n.ct); })),
      btn('Edit', startEdit)
    ];
    if (n.conflict) items.push(btn('Overwrite server with mine', confirmed('overwrite server copy', guard(async () => { queueOp(n, n.conflict); await flush(); })), 'danger compact'));
    items.push(btn('Delete', confirmed('delete note', guard(async () => {
      if (n.id) await api(`/notes/${n.id}`, 'DELETE');
      store('queue', store('queue').filter(o => o.lid !== n.lid));
      store('notes', store('notes').filter(x => x.lid !== n.lid));
      if (editing && editing.lid === n.lid) { clearEditing(); $('#body').value = ''; }
      say('Note deleted'); renderNotes();
    })), 'danger compact'));
    li(ul, `[${n.tag || 'no tag'}] v${n.version} - ${status}`, ...items);
  }
  if (count === 0) {
    const empty = document.createElement('li');
    empty.className = 'empty-state';
    empty.textContent = q ? `No notes matching "${q}"` : 'Vault is empty. Create your first encrypted note above.';
    ul.append(empty);
  }
}
function queueOp(n, base) {
  const q = store('queue').filter(o => o.lid !== n.lid);
  q.push({op_id: uid(), lid: n.lid, note_id: n.id, base_version: base, iv: n.iv, ct: n.ct, tag: n.tag || null});
  n.pending = true; n.conflict = null; n.error = null; store('queue', q); persist(n);
}
function persist(n) { const l = store('notes').filter(x => x.lid !== n.lid); l.unshift(n); store('notes', l); renderNotes(); }
$('#save').onclick = guard(async () => {
  if (!$('#pass').value || !$('#body').value) throw Object.assign(new Error('Passphrase and note text required'), {code: 'LOCAL'});
  const e = await encrypt($('#pass').value, $('#body').value);
  if (editing) {
    queueOp({lid: editing.lid, id: editing.id, version: editing.version, iv: e.iv, ct: e.ct, tag: $('#tag').value}, editing.version);
    clearEditing();
  } else {
    queueOp({lid: uid(), id: null, version: 0, iv: e.iv, ct: e.ct, tag: $('#tag').value}, 0);
  }
  $('#body').value = ''; say('Saved locally (encrypted) and queued'); await flush();
});
$('#lock').onclick = () => {
  $('#pass').value = ''; $('#body').value = ''; $('#opened').textContent = '';
  clearEditing(); say('Vault locked (passphrase and plaintext cleared)');
};
if ($('#nsearch')) $('#nsearch').oninput = renderNotes;
async function flush() {
  const q = store('queue'); if (!q.length || !navigator.onLine) { renderNotes(); return; }
  const {results} = await api('/notes/sync', 'POST', {ops: q.slice(0, 50).map(({lid, ...o}) => o)});
  const notes = store('notes');
  results.forEach((r, i) => {
    const n = notes.find(x => x.lid === q[i].lid); if (!n) return;
    n.pending = false;
    if (r.status === 'applied' || r.status === 'duplicate') { n.id = r.note_id; n.version = r.version; }
    else if (r.status === 'conflict') n.conflict = r.version; else n.error = r.code;
  });
  store('notes', notes); store('queue', q.slice(results.length));
  // Red if the server rejected anything, amber for conflicts, green only when everything applied.
  const rejected = results.filter(r => r.status === 'rejected');
  const conflicts = results.filter(r => r.status === 'conflict');
  const summary = results.map(r => r.status === 'rejected' && r.code ? `rejected (${r.code})` : r.status).join(', ') || 'Nothing to sync';
  say(summary, rejected.length > 0, conflicts.length > 0); renderNotes();
}
$('#sync').onclick = guard(flush);

// ----- Sessions -----
const loadSessions = guard(async () => {
  const r = await api('/sessions'); const ul = $('#sessions'); ul.replaceChildren();
  if (!r.sessions || !r.sessions.length) {
    const empty = document.createElement('li');
    empty.className = 'empty-state';
    empty.textContent = 'No active sessions found.';
    ul.append(empty);
    return;
  }
  for (const s of r.sessions) {
    const st = s.revoked_at ? `revoked (${s.revoke_reason})` : 'active';
    li(ul, `${s.username} | ${s.ip} | ${(s.ua || '').slice(0, 40)} | ${st}${s.id === r.current ? ' | THIS SESSION' : ''}`,
      ...(s.revoked_at ? [] : [btn('Revoke', confirmed(s.id === r.current ? 'revoke THIS session' : 'revoke session', guard(async () => { await api(`/sessions/${s.id}/revoke`, 'POST'); say('Session revoked'); loadSessions(); })), 'danger compact')]));
  }
});
$('#rsess').onclick = loadSessions;
$('#lost').onclick = confirmed('revoke ALL sessions and sign out', guard(async () => { const r = await api('/device-loss', 'POST', {}); say(`${r.sessions_revoked} session(s) revoked`); setUser(null); }));

// ----- Tools -----
const show = (id, o) => { $(id).textContent = JSON.stringify(o, null, 2); };
$('#rsim').onclick = guard(async () => { const me = await api('/auth/me'); show('#toolout', await api('/risk/simulate', 'POST', {session_id: me.session_id, user_agent: $('#rua').value, ip: $('#rip').value})); });
$('#cver').onclick = guard(async () => show('#toolout', await api('/cache-policy/verify', 'POST', {path: $('#cp').value, sha256: $('#ch').value})));

// ----- Account password change -----
if ($('#newpw')) {
  $('#newpw').oninput = () => {
    const v = $('#newpw').value;
    const bar = $('#pwbar');
    if (!v) {
      $('#pwstrength').textContent = '';
      if (bar) { bar.className = 'pw-bar'; bar.style.width = '0%'; }
      return;
    }
    const checks = [];
    if (v.length < 10) checks.push('10+ chars');
    if (!/[a-z]/.test(v)) checks.push('lowercase');
    if (!/[A-Z]/.test(v)) checks.push('uppercase');
    if (!/\d/.test(v)) checks.push('digit');
    if (bar) {
      bar.style.width = '';
      if (checks.length > 2) {
        bar.className = 'pw-bar weak';
      } else if (checks.length > 0) {
        bar.className = 'pw-bar fair';
      } else {
        bar.className = 'pw-bar strong';
      }
    }
    $('#pwstrength').textContent = checks.length ? `Needs: ${checks.join(', ')}` : 'Policy satisfied';
  };
}
if ($('#chgpw')) {
  $('#chgpw').onclick = confirmed('change password and sign out other devices', guard(async () => {
    const r = await api('/auth/change-password', 'POST', {current_password: $('#curpw').value, new_password: $('#newpw').value});
    $('#curpw').value = ''; $('#newpw').value = ''; $('#pwstrength').textContent = '';
    say(`Password updated (${r.other_sessions_revoked} other session(s) revoked)`);
  }));
}

// ----- Admin -----
$('#setthr').onclick = confirmed('change risk threshold', guard(async () => { show('#adminout', await api('/admin/settings', 'PUT', {risk_threshold: +$('#thr').value})); say('Threshold updated (audited)'); }));
$('#raudit').onclick = guard(async () => {
  const qs = new URLSearchParams({limit: '100'});
  if ($('#afilter') && $('#afilter').value.trim()) qs.set('action', $('#afilter').value.trim());
  if ($('#ofilter') && $('#ofilter').value) qs.set('outcome', $('#ofilter').value);
  const r = await api('/audit?' + qs.toString()); const tb = $('#audit'); tb.replaceChildren();
  for (const e of r.events) {
    const tr = document.createElement('tr');
    [e.id, e.actor, e.action].forEach(v => { const td = document.createElement('td'); td.textContent = v; tr.append(td); });
    const otd = document.createElement('td');
    const pill = document.createElement('span');
    pill.textContent = e.outcome;
    pill.className = 'pill ' + (e.outcome === 'OK' || e.outcome === 'APPLIED' || e.outcome === 'ALLOW' ? 'ok' : e.outcome === 'WARN' || e.outcome === 'FLAG' ? 'warn' : 'bad');
    otd.append(pill); tr.append(otd);
    const dtd = document.createElement('td'); dtd.textContent = e.detail; tr.append(dtd);
    const td = document.createElement('td'); td.append(btn('Explain', guard(async () => { const x = await api('/explain', 'POST', {event_id: e.id}); $('#adminout').textContent = `[${x.source}] ${x.text}`; })));
    tr.append(td); tb.append(tr);
  }
});
$('#vaudit').onclick = guard(async () => show('#adminout', await api('/audit/verify')));
$('#rrep').onclick = guard(async () => show('#repout', await api('/report')));

// ----- Boot -----
(async () => {
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/sw.js').then(reg => {
      reg.update();
    }).catch(() => say('Service worker not installed (integrity check or no network)', true));
  }
  try { const m = await api('/auth/me'); setUser({...m.user, csrf: m.csrf}); } catch (e) { /* signed out */ }
  net();
})();
