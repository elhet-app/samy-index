'use strict';
const CHUNK = 5000;
const cache = new Map();
let KEY = null, HMAC = null;
const ENC = new TextEncoder();
const DEC = new TextDecoder();
const $ = (id) => document.getElementById(id);

function pad(n, w) { return String(n).padStart(w, '0'); }

async function get(name) {
  if (cache.has(name)) return cache.get(name);
  const r = await fetch(name, { cache: 'force-cache' });
  if (!r.ok) throw new Error('missing ' + name + ' (' + r.status + ')');
  const ct = new Uint8Array(await r.arrayBuffer());
  const sig = await crypto.subtle.sign('HMAC', HMAC, ENC.encode(name));
  const iv = new Uint8Array(sig).slice(0, 16);
  const pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CTR', counter: iv, length: 64 }, KEY, ct));
  const out = await new Response(new Blob([pt]).stream().pipeThrough(new DecompressionStream('deflate-raw'))).arrayBuffer();
  const b = new Uint8Array(out);
  cache.set(name, b);
  return b;
}

async function raw(name) {
  const r = await fetch(name, { cache: 'force-cache' });
  if (!r.ok) throw new Error('missing ' + name);
  const ct = new Uint8Array(await r.arrayBuffer());
  const sig = await crypto.subtle.sign('HMAC', HMAC, ENC.encode(name));
  const iv = new Uint8Array(sig).slice(0, 16);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CTR', counter: iv, length: 64 }, KEY, ct));
}

function reader(b) {
  let p = 0;
  return {
    num() { let s = 0, m = 1, x; do { x = b[p++]; s += (x & 0x7f) * m; m *= 128; } while (x & 0x80); return s; },
    raw(n) { const o = b.subarray(p, p + n); p += n; return o; },
    str(n) { return DEC.decode(b.subarray(p, (p += n), p)); }
  };
}

async function unlock(pw) {
  const salt = new Uint8Array(await (await fetch('salt.bin')).arrayBuffer());
  const base = await crypto.subtle.importKey('raw', ENC.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 310000, hash: 'SHA-256' }, base, 256));
  KEY = await crypto.subtle.importKey('raw', bits, { name: 'AES-CTR' }, false, ['decrypt']);
  HMAC = await crypto.subtle.importKey('raw', bits, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  try {
    const chk = await raw('chk.bin');
    return chk[0] === 84 && chk[1] === 71 && chk[2] === 83 && chk[3] === 49;
  } catch (e) { return false; }
}

let UIDX = null, PIDX = null, NIDX = null;

async function loadIndexes() {
  if (!UIDX) {
    const b = await get('uidx.bin'); const r = reader(b);
    const n = r.num(); const a = new Array(n); let v = 0;
    for (let i = 0; i < n; i++) { v += r.num(); a[i] = v; }
    UIDX = a;
  }
  if (!PIDX) {
    const b = await get('p.idx.bin'); const r = reader(b);
    const n = r.num(); const a = new Array(n); let v = 0;
    for (let i = 0; i < n; i++) { v += r.num(); a[i] = v; }
    PIDX = a;
  }
  if (!NIDX) {
    const b = await get('u.idx.bin'); const r = reader(b);
    const n = r.num(); const a = new Array(n);
    for (let i = 0; i < n; i++) { const l = r.num(); a[i] = r.str(l); }
    NIDX = a;
  }
}

function lastLE(arr, v) {
  let lo = 0, hi = arr.length - 1, ans = -1;
  while (lo <= hi) { const m = (lo + hi) >> 1; if (arr[m] <= v) { ans = m; lo = m + 1; } else hi = m - 1; }
  return ans;
}
function lastLES(arr, v) {
  let lo = 0, hi = arr.length - 1, ans = -1;
  while (lo <= hi) { const m = (lo + hi) >> 1; if (arr[m] <= v) { ans = m; lo = m + 1; } else hi = m - 1; }
  return ans;
}

async function readChunk(i) {
  const b = await get('r/' + pad(i, 5) + '.bin');
  const r = reader(b);
  const count = r.num(), first = r.num();
  const out = [];
  let uid = first;
  for (let k = 0; k < count; k++) {
    const d = r.num();
    uid = k === 0 ? first : uid + d;
    const phone = r.num();
    const ul = r.num(); const un = r.str(ul);
    const seen = r.num();
    const nl = r.num(); const nm = r.str(nl);
    const ll = r.num(); const ls = r.str(ll);
    out.push({ uid, phone, un, seen, nm, ls });
  }
  return out;
}

async function byUid(uid) {
  const i = lastLE(UIDX, uid);
  if (i < 0) return [];
  const recs = await readChunk(i);
  return recs.filter(x => x.uid === uid);
}

async function phoneCandidates(input) {
  const d = input.replace(/\D/g, '');
  if (!d) return [];
  const s = new Set([d]);
  s.add(d.replace(/^00/, ''));
  s.add(d.replace(/^0+/, ''));
  if (d.startsWith('0')) s.add(d.slice(1));
  if (d.startsWith('20') && d.length > 10) s.add(d.slice(2));
  s.add('20' + d.replace(/^0+/, ''));
  s.add('0' + d.replace(/^0+/, ''));
  return [...s].filter(x => x.length >= 5 && /^\d+$/.test(x)).map(Number).filter(n => Number.isFinite(n) && n > 0);
}

async function byPhone(num) {
  const j = lastLE(PIDX, num);
  if (j < 0) return [];
  for (const bkt of [j, j + 1]) {
    if (bkt >= PIDX.length) break;
    const b = await get('p/' + pad(bkt, 4) + '.bin');
    const r = reader(b);
    const count = r.num(), first = r.num();
    let ph = first;
    const recids = [];
    for (let k = 0; k < count; k++) {
      const pd = r.num();
      ph = k === 0 ? first : ph + pd;
      const rid = r.num();
      if (ph === num) recids.push(rid);
    }
    if (recids.length) {
      const out = [];
      const byChunk = new Map();
      for (const rid of recids.slice(0, 20)) {
        const c = Math.floor(rid / CHUNK);
        if (!byChunk.has(c)) byChunk.set(c, []);
        byChunk.get(c).push(rid % CHUNK);
      }
      for (const [c, idxs] of byChunk) {
        const recs = await readChunk(c);
        for (const k of idxs) if (recs[k]) out.push(recs[k]);
      }
      return out;
    }
  }
  return [];
}

async function byName(prefix) {
  const p = prefix.toLowerCase();
  let s = lastLES(NIDX, p);
  if (s < 0) s = 0;
  const hits = [];
  for (let bkt = s; bkt < Math.min(NIDX.length, s + 6) && hits.length < 40; bkt++) {
    const b = await get('u/' + pad(bkt, 4) + '.bin');
    const r = reader(b);
    const count = r.num();
    for (let k = 0; k < count && hits.length < 40; k++) {
      const l = r.num(); const name = r.str(l); const rid = r.num();
      if (name.startsWith(p)) hits.push({ name, rid });
      else if (hits.length && name > p + '\uffff') break;
    }
    if (hits.length && bkt + 1 < NIDX.length && NIDX[bkt + 1] > p + '\uffff') break;
  }
  const out = [];
  const byChunk = new Map();
  for (const h of hits) {
    const c = Math.floor(h.rid / CHUNK);
    if (!byChunk.has(c)) byChunk.set(c, []);
    byChunk.get(c).push([h.rid % CHUNK, h.name]);
  }
  for (const [c, list] of byChunk) {
    const recs = await readChunk(c);
    for (const [k, want] of list) {
      const rec = recs[k];
      if (rec) { rec._q = want; out.push(rec); }
    }
  }
  return out;
}

function fmtSeen(s) {
  if (!s) return '—';
  const d = new Date((946684800 + s) * 1000);
  if (isNaN(d)) return '—';
  const p = (n) => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
}

function esc(s) { return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }

function card(rec) {
  const name = (rec.nm + ' ' + rec.ls).trim() || '(بدون اسم)';
  const un = rec.un ? '<a href="https://t.me/' + encodeURIComponent(rec.un) + '" target="_blank" rel="noreferrer">@' + esc(rec.un) + '</a>' : '<span class="muted">—</span>';
  const ph = rec.phone ? '<a href="tel:+' + rec.phone + '">' + rec.phone + '</a>' : '<span class="muted">—</span>';
  return '<div class="card"><div class="nm" dir="auto">' + esc(name) + '</div>' +
    '<div class="row"><span class="k">يوزر</span><span class="v">' + un + '</span></div>' +
    '<div class="row"><span class="k">رقم</span><span class="v">' + ph + '</span></div>' +
    '<div class="row"><span class="k">User_ID</span><span class="v">' + rec.uid + '</span></div>' +
    '<div class="row"><span class="k">آخر ظهور</span><span class="v">' + fmtSeen(rec.seen) + '</span></div></div>';
}

function status(t, cls) { const e = $('status'); e.textContent = t; e.className = cls || ''; }

async function search() {
  const q = $('q').value.trim();
  if (!q) return;
  $('out').innerHTML = '';
  status('بيدوّر…');
  try {
    await loadIndexes();
    let recs = [];
    const digits = /^[0-9+\s\-]+$/.test(q);
    if (digits) {
      const d = q.replace(/\D/g, '');
      if (d.length <= 10 && d.length > 0) {
        const n = Number(d);
        if (n < 8000000000) recs = await byUid(n);
      }
      if (!recs.length) {
        for (const c of await phoneCandidates(q)) {
          recs = await byPhone(c);
          if (recs.length) break;
        }
      }
    } else {
      recs = await byName(q.replace(/^@/, ''));
    }
    if (!recs.length) { status('مفيش نتيجة مطابقة في الملف.', 'warn'); return; }
    const seenIds = new Set();
    recs = recs.filter(r => { const k = r.uid + '|' + r.phone + '|' + r.un; if (seenIds.has(k)) return false; seenIds.add(k); return true; });
    status(recs.length + ' نتيجة', 'ok');
    $('out').innerHTML = recs.slice(0, 40).map(card).join('');
  } catch (e) {
    status('حصل خطأ: ' + e.message, 'warn');
  }
}

async function doUnlock() {
  const pw = $('pw').value;
  if (!pw) return;
  $('unlockMsg').textContent = 'بيفتح…';
  try {
    if (!window.DecompressionStream) { $('unlockMsg').textContent = 'المتصفح ده قديم شوية. افتح الموقع من كروم أو سفاري محدث.'; return; }
    const ok = await unlock(pw);
    if (!ok) { $('unlockMsg').textContent = 'الباسورد غلط.'; return; }
    sessionStorage.setItem('pw', pw);
    showApp();
  } catch (e) { $('unlockMsg').textContent = 'خطأ: ' + e.message; }
}

function showApp() {
  $('lock').style.display = 'none';
  $('app').style.display = 'block';
  $('q').focus();
}

window.addEventListener('DOMContentLoaded', async () => {
  $('go').onclick = doUnlock;
  $('pw').addEventListener('keydown', (e) => { if (e.key === 'Enter') doUnlock(); });
  $('s').onclick = search;
  $('q').addEventListener('keydown', (e) => { if (e.key === 'Enter') search(); });
  const saved = sessionStorage.getItem('pw');
  if (saved) { try { if (await unlock(saved)) { showApp(); return; } } catch (e) { } }
});
