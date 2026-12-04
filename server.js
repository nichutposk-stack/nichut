// Till POS server: serves index.html and saves all POS data in Render Postgres.
// Needs DATABASE_URL (set automatically by render.yaml). Node 18+.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');

const PORT = process.env.PORT || 3000;
const SESSION_HOURS = 12;
if (!process.env.DATABASE_URL) { console.error('DATABASE_URL is not set'); process.exit(1); }
const local = /@(localhost|127\.0\.0\.1)[:/]/.test(process.env.DATABASE_URL) || process.env.PGSSL === 'off';
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: local ? false : { rejectUnauthorized: false }, max: 5 });

const INDEX = path.join(__dirname, 'index.html'); // the till (POS), served at /pos
const SITE = path.join(__dirname, 'site.html'); // the public website, served at /
const PUBLIC_FILES = {
  '/manifest.webmanifest': ['manifest.webmanifest', 'application/manifest+json'],
  '/sw.js': ['sw.js', 'text/javascript; charset=utf-8'],
  '/icons/icon-192.png': ['icons/icon-192.png', 'image/png'],
  '/icons/icon-512.png': ['icons/icon-512.png', 'image/png'],
  '/icons/maskable-512.png': ['icons/maskable-512.png', 'image/png'],
  '/icons/apple-touch-icon.png': ['icons/apple-touch-icon.png', 'image/png'],
  '/apple-touch-icon.png': ['icons/apple-touch-icon.png', 'image/png'],
};
const DOC_ID = /^pos_(g|cust|gc|L_[A-Za-z0-9_-]{1,40}|S_[A-Za-z0-9_-]{1,40}_\d{4}-\d{2}-\d{2}|T_\d{4}-\d{2}-\d{2}|K_\d{4}-\d{2}-\d{2})$/;
let rcptHits = [];
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const clone = o => JSON.parse(JSON.stringify(o));
const oldHash = (pin, salt) => crypto.createHash('sha256').update(salt + ':' + pin).digest('hex'); // before Dec 2026
// PINs are short, so they are stored with scrypt, which makes guessing from a stolen database slow.
const hashPin = (pin, salt) => 's2$' + crypto.scryptSync(String(pin), 'billbex:' + salt, 32, { N: 16384, r: 8, p: 1 }).toString('hex');
const same = (a, b) => typeof a === 'string' && typeof b === 'string' && a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const pinMatches = (u, pin) => !!(u && u.h && u.s) && (u.h.startsWith('s2$') ? same(hashPin(pin, u.s), u.h) : same(oldHash(pin, u.s), u.h));
const okPin = p => typeof p === 'string' && /^\d{4,8}$/.test(p);
const okAdminPin = p => typeof p === 'string' && /^\d{6,8}$/.test(p); // admins can do everything, so they need 6 to 8 digits
const setPin = (u, pin) => { u.s = newSalt(); u.h = hashPin(pin, u.s); u.pl = pin.length; };
const newSalt = () => crypto.randomBytes(16).toString('hex');
const tokHash = t => crypto.createHash('sha256').update(t).digest('hex'); // sessions are stored hashed

// ---------- database ----------
async function initDb() {
  await pool.query(`CREATE TABLE IF NOT EXISTS pos_docs (id text PRIMARY KEY, data jsonb NOT NULL, seq bigint NOT NULL)`);
  await pool.query(`CREATE SEQUENCE IF NOT EXISTS pos_seq`);
  await pool.query(`CREATE TABLE IF NOT EXISTS pos_img (id integer PRIMARY KEY, mime text NOT NULL, data bytea NOT NULL, ver text NOT NULL)`);
  await pool.query(`CREATE TABLE IF NOT EXISTS pos_inv (id text PRIMARY KEY, name text NOT NULL, pages integer NOT NULL, at bigint NOT NULL, data bytea NOT NULL)`);
  await pool.query(`CREATE TABLE IF NOT EXISTS pos_sig (id text PRIMARY KEY, name text NOT NULL, data text NOT NULL, at bigint NOT NULL)`);
  await pool.query(`CREATE TABLE IF NOT EXISTS pos_sessions (token text PRIMARY KEY, name text NOT NULL, exp bigint NOT NULL)`);
  await pool.query(`DELETE FROM pos_sessions WHERE exp < $1 OR length(token) <> 64`, [Date.now()]); // drop expired and old unhashed sessions
  await pool.query(`CREATE TABLE IF NOT EXISTS pos_audit (at bigint NOT NULL, kind text NOT NULL, name text, ip text, info text)`);
  await pool.query(`DELETE FROM pos_audit WHERE at < $1`, [Date.now() - 90 * 864e5]);
  // One-time clean-up: warehouse stock was removed, so add any warehouse numbers into the store's stock.
  for (const r of (await pool.query(`SELECT id,data FROM pos_docs WHERE id LIKE 'pos_L_%'`)).rows) {
    const wh = r.data && r.data.wh;
    if (!wh || typeof wh !== 'object') continue;
    const d = { ...r.data, stock: { ...(r.data.stock || {}) } };
    for (const k in wh) d.stock[k] = (Number(d.stock[k]) || 0) + (Number(wh[k]) || 0);
    delete d.wh;
    await putDoc((s, a) => pool.query(s, a), r.id, d);
  }
}
async function tx(fn) {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    await c.query('SELECT pg_advisory_xact_lock(7171)'); // one writer at a time: simple and safe for a shop
    const out = await fn((sql, args) => c.query(sql, args));
    await c.query('COMMIT');
    return out;
  } catch (e) { try { await c.query('ROLLBACK'); } catch (_) {} throw e; }
  finally { c.release(); }
}
const getDoc = async (q, id) => { const r = await q('SELECT data FROM pos_docs WHERE id=$1', [id]); return r.rows[0] ? r.rows[0].data : null; };
const putDoc = (q, id, data) => q(`INSERT INTO pos_docs (id,data,seq) VALUES ($1,$2::jsonb,nextval('pos_seq'))
  ON CONFLICT (id) DO UPDATE SET data=EXCLUDED.data, seq=EXCLUDED.seq`, [id, JSON.stringify(data)]);
const maxSeq = async q => Number((await q('SELECT COALESCE(MAX(seq),0) AS s FROM pos_docs')).rows[0].s);
async function users(q = (s, a) => pool.query(s, a)) { const g = await getDoc(q, 'pos_g'); return (g && Array.isArray(g.users)) ? g.users : []; }
const hasAdmin = us => us.some(u => u.role === 'admin' && u.h && u.s);

// Never send PIN hashes to browsers.
function publicDoc(id, data) {
  if (id !== 'pos_g' || !data) return data;
  const d = { ...data };
  d.users = (data.users || []).map(u => ({ n: u.n, role: u.role, h: !!u.h, ...(u.role === 'admin' && u.h && !(u.pl >= 6) ? { wk: 1 } : {}) }));
  return d;
}
// Admin settings, person by person: pos_g.rset.rc = employees who may receive stock,
// pos_g.rset.cs = employees who may see unit costs. Everyone else never gets costs.
const rsHas = (g, k, n) => !!(g && g.rset && Array.isArray(g.rset[k]) && g.rset[k].includes(n));
const hideCost = (who, g) => who.role !== 'admin' && !rsHas(g, 'cs', who.n);
const noCost = a => (Array.isArray(a) ? a : []).map(x => isObj(x) ? (({ cost, oldCost, ...r }) => r)(x) : x);
// What a signed-in person receives. Employees don't get unit costs unless an admin allows it.
function docFor(who, id, data, g) {
  data = publicDoc(id, data);
  if (data && id.startsWith('pos_K_') && who.role !== 'admin') return { c: {} }; // stock count reports are for admins
  if (data && id.startsWith('pos_T_') && who.role !== 'admin') return { ...data, sh: Object.fromEntries(Object.entries(data.sh || {}).filter(([k, v]) => v && v.by === who.n)) };
  if (!data || !hideCost(who, g)) return data;
  if (id === 'pos_g') return { ...data, products: noCost(data.products), rcv: (data.rcv || []).map(r => isObj(r) ? { ...r, lines: noCost(r.lines) } : r) };
  if (id.startsWith('pos_L_')) return { ...data, pos: (data.pos || []).map(o => isObj(o) ? { ...o, lines: noCost(o.lines) } : o) };
  return data;
}
// Employees ticked "Can receive stock" may send deliveries for approval (quantities only). They go into
// pos_g.rcvq, keyed by id. Employees can only add new entries; they cannot change, remove or approve them,
// and they cannot add stock this way. An admin approves (adds the stock) or rejects each one.
function empRcv(who, cur, q) {
  if (!rsHas(cur, 'rc', who.n) || !isObj(q)) return null;
  const old = isObj(cur.rcvq) ? cur.rcvq : {}, add = {};
  if (Object.keys(old).length >= 200) return null;
  for (const k of Object.keys(q).slice(0, 20)) {
    const r = q[k];
    if (!/^[a-z0-9]{4,24}$/.test(k) || k in old || !isObj(r)) continue;
    const lines = (Array.isArray(r.lines) ? r.lines : []).slice(0, 500).filter(l => isObj(l) && Number.isInteger(l.id) && Number.isInteger(l.qty) && l.qty > 0 && l.qty < 1e6).map(l => ({ id: l.id, qty: l.qty }));
    const inv = isObj(r.inv) && /^[a-f0-9]{24}$/.test(String(r.inv.id)) ? { id: r.inv.id, pg: Math.max(0, Math.min(500, parseInt(r.inv.pg) || 0)) } : null;
    if (lines.length) add[k] = { at: Date.now(), loc: String(r.loc || '').slice(0, 60), by: who.n, lines, ...(inv ? { inv } : {}) };
  }
  return Object.keys(add).length ? add : null;
}
function dmerge(t, p) {
  for (const k in p) {
    const v = p[k];
    if (v === null) delete t[k];
    else if (isObj(v) && isObj(t[k])) dmerge(t[k], v);
    else t[k] = v;
  }
  return t;
}
const pick = (o, ks) => Object.fromEntries(Object.entries(o || {}).filter(([k]) => ks.includes(k)));

// Employees ticked "Can count stock" may send stock counts for approval (pos_g.cntq). Lines are
// {id, n: counted, s: stock shown when counted}. Only new entries; stock changes only when an admin applies it.
function empCnt(who, cur, q) {
  if (!rsHas(cur, 'ct', who.n) || !isObj(q)) return null;
  const old = isObj(cur.cntq) ? cur.cntq : {}, add = {};
  if (Object.keys(old).length >= 50) return null;
  const int = v => Number.isInteger(v) && Math.abs(v) < 1e7;
  for (const k of Object.keys(q).slice(0, 5)) {
    const r = q[k];
    if (!/^[a-z0-9]{4,24}$/.test(k) || k in old || !isObj(r)) continue;
    const lines = (Array.isArray(r.lines) ? r.lines : []).slice(0, 3000).filter(l => isObj(l) && Number.isInteger(l.id) && int(l.n) && l.n >= 0 && int(l.s)).map(l => ({ id: l.id, n: l.n, s: l.s }));
    if (lines.length) add[k] = { at: Date.now(), loc: String(r.loc || '').slice(0, 60), by: who.n, lines };
  }
  return Object.keys(add).length ? add : null;
}

// Time clock (pos_T_<day>.sh): employees only touch their own shifts, and the server clock sets every time:
// clock in, break start/end, clock out. After clocking out they sign; a signed shift can no longer be changed by them.
const KEY = /^[a-z0-9]{4,24}$/;
function empShift(who, id, cur, sh) {
  if (!isObj(sh)) return {};
  const old = cur && isObj(cur.sh) ? cur.sh : {}, out = {}, now = Date.now(), day = Date.parse(id.slice(6) + 'T12:00:00Z');
  for (const k of Object.keys(sh).slice(0, 10)) {
    const v = sh[k], o = old[k];
    if (!isObj(v)) continue;
    if (!o) { // clock in
      if (!KEY.test(k) || !(Math.abs(day - now) < 2.5 * 864e5)) continue;
      if (Object.values(old).some(x => x && x.by === who.n && (!x.out || !x.sig))) continue; // already in, or last shift not signed
      out[k] = { by: who.n, loc: String(v.loc || '').slice(0, 60), in: now };
      continue;
    }
    if (o.by !== who.n || o.sig) continue;
    const u = {}, ob = isObj(o.b) ? o.b : {}, open = Object.keys(ob).find(bk => isObj(ob[bk]) && !ob[bk].e);
    if (!o.out && isObj(v.b)) for (const bk of Object.keys(v.b).slice(0, 5)) {
      const bv = v.b[bk];
      if (!isObj(bv)) continue;
      if (!ob[bk] && !open && !u.b && KEY.test(bk) && Object.keys(ob).length < 20) u.b = { [bk]: { s: now } };
      else if (bk === open && bv.e) u.b = { [bk]: { e: now } };
    }
    if (v.out && !o.out) { u.out = now; if (open) u.b = { ...(u.b || {}), [open]: { e: now } }; }
    if (typeof v.note === 'string') u.note = v.note.slice(0, 300);
    if ((o.out || u.out) && typeof v.sig === 'string') { u.sig = v.sig; u.sa = now; }
    if (Object.keys(u).length) out[k] = u;
  }
  return out;
}

// Every text value written to the database loses '<', '>' and control characters, so stored text can never
// turn into code on a screen. Item descriptions for the online shop (desc) may keep simple formatting.
function clean(v, k, depth = 0) {
  if (depth > 12) return null;
  if (typeof v === 'string') return k === 'desc' ? v.slice(0, 20000) : v.replace(/[<>\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').slice(0, 5000);
  if (Array.isArray(v)) return v.slice(0, 5000).map(x => clean(x, k, depth + 1));
  if (isObj(v)) { const o = {}; for (const key of Object.keys(v).slice(0, 20000)) o[key] = clean(v[key], key, depth + 1); return o; }
  return typeof v === 'number' ? (Number.isFinite(v) ? v : 0) : v;
}
// Employees may update loyalty customers only with sane numbers: points 0 to 1 million, visits and spend never going down.
function empCust(cur, merge) {
  const out = {}, old = cur || {};
  for (const k of Object.keys(merge).slice(0, 50)) {
    const v = merge[k], o = isObj(old[k]) ? old[k] : {};
    if (!/^[0-9+()\-\s.]{3,24}$/.test(k) || !isObj(v)) continue;
    const n = x => Number.isFinite(x) ? x : 0, pts = n(v.pts), spent = n(v.spent), visits = n(v.visits);
    if (pts < 0 || pts > 1e6 || spent < n(o.spent) - .01 || visits < n(o.visits) || visits > n(o.visits) + 5 || spent > n(o.spent) + 1e5) continue;
    out[k] = { pts, spent, visits };
  }
  return out;
}

// Gift cards and store credit (pos_gc.cards, keyed by card number). Employees sell gift cards and take them as payment,
// so they may add cards and change balances, within limits. Only admins can delete a card.
function empGc(cur, m) {
  const out = {}, old = isObj(cur) ? cur : {};
  if (!isObj(m)) return out;
  for (const k of Object.keys(m).slice(0, 50)) {
    const v = m[k];
    if (!/^[A-Z0-9-]{4,40}$/.test(k) || !isObj(v)) continue;
    const bal = Number(v.bal);
    if (!Number.isFinite(bal) || bal < -0.005 || bal > 10000) continue;
    const o = isObj(old[k]) ? old[k] : {};
    out[k] = { bal: Math.round(bal * 100) / 100, at: Number(o.at || v.at) || Date.now(), kind: v.kind === 'credit' ? 'credit' : (o.kind || 'gift'), log: Array.isArray(v.log) ? v.log.slice(-200) : (o.log || []) };
  }
  return out;
}

// What each role may change. Admins: everything except staff/PINs (those use /api/users).
// Employees: put orders on hold, record new sales, customer points, stock going down/up from sales, drawer counts.
function allowed(who, id, cur, op) {
  const role = who.role;
  const merge = isObj(op.merge) ? clean({ ...op.merge }) : {}, inc = isObj(op.inc) ? op.inc : {};
  if (id === 'pos_g') delete merge.users;
  if (role === 'admin') return { merge, inc };
  if (id === 'pos_g') {
    const m = pick(merge, ['held']), q = empRcv(who, cur, merge.rcvq);
    if (q) m.rcvq = q;
    const c = empCnt(who, cur, merge.cntq);
    if (c) m.cntq = c;
    return { merge: m, inc: {} };
  }
  if (id === 'pos_cust') return { merge: empCust(cur, merge), inc: {} };
  if (id === 'pos_gc') return { merge: { cards: empGc(cur && cur.cards, merge.cards) }, inc: {} };
  if (id.startsWith('pos_L_')) return { merge: pick(merge, ['dl']), inc: pick(inc, ['stock']) };
  if (id.startsWith('pos_T_')) return { merge: { sh: empShift(who, id, cur, merge.sh) }, inc: {} };
  if (id.startsWith('pos_S_')) {
    const s = isObj(merge.sales) ? merge.sales : {}, ex = (cur && cur.sales) || {}, ok = {};
    for (const k in s) if (!(k in ex) && isObj(s[k])) ok[k] = s[k]; // new sales only: no editing or refunding
    return { merge: { sales: ok }, inc: {} };
  }
  return null;
}

// Signatures are stored in their own table so the shift documents stay small; the shift keeps sig: 1.
async function keepSigs(q, cur, sh, who) {
  for (const k in sh) {
    const v = sh[k];
    if (!isObj(v) || !('sig' in v) || v.sig === null || v.sig === 1) continue;
    const by = (cur && cur.sh && cur.sh[k] && cur.sh[k].by) || v.by || who.n;
    if (typeof v.sig === 'string' && v.sig.length < 300000 && /^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(v.sig)) {
      await q(`INSERT INTO pos_sig (id,name,data,at) VALUES ($1,$2,$3,$4) ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name,data=EXCLUDED.data,at=EXCLUDED.at`, [k, by, v.sig, Date.now()]);
      v.sig = 1;
    } else delete v.sig;
  }
}

// ---------- WooCommerce sync ----------
// Set WOO_URL (https://yourshop.com), WOO_KEY (ck_...), WOO_SECRET (cs_...) in Render > Environment.
// Optional WOO_LOC: which till location's stock/price to publish (default: the first location).
// Items ticked "Sell online" + "WooCommerce" are created/updated; unticked ones that were synced are set to draft.
// An item is matched to a Woo product whose SKU is POS-<id> or one of the item's barcodes.
const WOO = { url: (process.env.WOO_URL || '').replace(/\/+$/, ''), key: process.env.WOO_KEY || '', secret: process.env.WOO_SECRET || '' };
// Public address of this app, so WooCommerce can download product images. Render sets RENDER_EXTERNAL_URL itself.
const PUBLIC_URL = (process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || '').replace(/\/+$/, '');
const wooOn = () => !!(WOO.url && WOO.key && WOO.secret);
let wooLast = null, wooBusy = false, wooTimer = null;
async function woo(method, p, body) {
  const r = await fetch(WOO.url + '/wp-json/wc/v3' + p, { method, headers: { Authorization: 'Basic ' + Buffer.from(WOO.key + ':' + WOO.secret).toString('base64'), 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  const t = await r.text(); let j; try { j = JSON.parse(t); } catch (e) { j = null; }
  if (!r.ok) throw new Error('WooCommerce said ' + r.status + ': ' + ((j && j.message) || t.slice(0, 160)));
  if (j === null) throw new Error('WooCommerce did not send JSON. Check WOO_URL is your shop address.');
  return j;
}
async function wooSync() {
  if (!wooOn()) throw new Error('WooCommerce is not set up');
  if (wooBusy) return wooLast;
  wooBusy = true;
  try {
    const q = (sql, a) => pool.query(sql, a), g = (await getDoc(q, 'pos_g')) || {}, locs = g.locs || [];
    const loc = locs.find(l => l.id === process.env.WOO_LOC) || locs[0];
    const L = loc ? ((await getDoc(q, 'pos_L_' + loc.id)) || {}) : {};
    const bySku = new Map();
    for (let page = 1; page < 50; page++) {
      const list = await woo('GET', '/products?per_page=100&status=any&page=' + page);
      list.forEach(w => { if (w.sku) bySku.set(w.sku, w); });
      if (list.length < 100) break;
    }
    const create = [], update = [], seen = new Set();
    for (const p of g.products || []) {
      const want = !!(p.web && (p.ch || []).includes('woo'));
      const w = bySku.get('POS-' + p.id) || (p.bc || []).map(b => bySku.get(b)).find(Boolean);
      if (w) seen.add(w.id);
      if (!want) { if (w && w.status !== 'draft' && w.sku === 'POS-' + p.id) update.push({ id: w.id, status: 'draft' }); continue; }
      const price = p.wp != null ? p.wp : ((L.price || {})[p.id] != null ? L.price[p.id] : p.base);
      const d = { name: p.name, regular_price: Number(price || 0).toFixed(2), status: 'publish', manage_stock: !p.nt };
      if (!p.nt) d.stock_quantity = Math.max(0, Number((L.stock || {})[p.id]) || 0);
      if (p.desc) d.description = p.desc;
      const wImg = w && ((w.meta_data || []).find(m => m.key === 'pos_img') || {}).value;
      if (p.img && PUBLIC_URL && wImg !== p.img) { d.images = [{ src: PUBLIC_URL + '/img/' + p.id + '.jpg?v=' + p.img, alt: p.name }]; d.meta_data = [{ key: 'pos_img', value: p.img }]; }
      else if (!p.img && w && wImg) { d.images = []; d.meta_data = [{ key: 'pos_img', value: '' }]; }
      if (p.meta) { // SEO meta description, read by Yoast SEO and Rank Math
        d.meta_data = [...(d.meta_data || []), { key: '_yoast_wpseo_metadesc', value: p.meta }, { key: 'rank_math_description', value: p.meta }];
      }
      if (w) update.push({ id: w.id, ...d }); else create.push({ sku: 'POS-' + p.id, type: 'simple', ...d });
    }
    let errors = [];
    for (let i = 0; i < Math.max(create.length, update.length); i += 100) {
      const r = await woo('POST', '/products/batch', { create: create.slice(i, i + 100), update: update.slice(i, i + 100) });
      [...(r.create || []), ...(r.update || [])].forEach(x => { if (x.error) errors.push(x.error.message); });
    }
    wooLast = { at: Date.now(), ok: !errors.length, created: create.length, updated: update.length, location: loc ? loc.name : '', error: errors[0] || '' };
  } catch (e) { wooLast = { at: Date.now(), ok: false, error: e.message }; }
  finally { wooBusy = false; }
  return wooLast;
}
const wooSoon = () => { if (!wooOn()) return; clearTimeout(wooTimer); wooTimer = setTimeout(() => wooSync().catch(e => console.error('woo', e)), 20000); };

// ---------- sessions & sign-in ----------
// ---------- sign-in protection ----------
// Wrong PINs: each name gets 5 tries, then a lock that doubles each time (1 min, 2, 4 ... up to 1 hour).
// Each network address gets 15 wrong PINs per 15 minutes (any names), then it is blocked for 30 minutes.
// Every address is limited to 600 requests a minute. All of this is in memory and resets on restart.
const tries = new Map(), ipFails = new Map(), ipHits = new Map();
const ipOf = req => String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim().slice(0, 64);
setInterval(() => { const t = Date.now();
  for (const [k, v] of tries) if (v.until < t && v.at < t - 864e5) tries.delete(k);
  for (const [k, v] of ipFails) if (v.until < t && v.at < t - 15 * 6e4) ipFails.delete(k);
  for (const [k, v] of ipHits) if (v.at < t - 6e4) ipHits.delete(k); }, 6e4).unref();
function tooMany(req) { const ip = ipOf(req), t = Date.now(), h = ipHits.get(ip) || { at: t, n: 0 };
  if (t - h.at > 6e4) { h.at = t; h.n = 0 } h.n++; ipHits.set(ip, h); return h.n > 600; }
async function audit(kind, name, ip, info) { try { await pool.query('INSERT INTO pos_audit (at,kind,name,ip,info) VALUES ($1,$2,$3,$4,$5)', [Date.now(), kind, name ? String(name).slice(0, 60) : null, ip || null, info ? String(info).slice(0, 200) : null]); } catch (e) { console.error('audit', e.message); } }
async function newSession(name) {
  const token = crypto.randomBytes(32).toString('hex');
  await pool.query('INSERT INTO pos_sessions (token,name,exp) VALUES ($1,$2,$3)', [tokHash(token), name, Date.now() + SESSION_HOURS * 36e5]);
  return token;
}
async function whoIs(req) {
  const m = /^Bearer ([a-f0-9]{64})$/.exec(req.headers.authorization || '');
  if (!m) return null;
  const r = await pool.query('SELECT name,exp FROM pos_sessions WHERE token=$1', [tokHash(m[1])]);
  if (!r.rows[0] || Number(r.rows[0].exp) < Date.now()) return null;
  const u = (await users()).find(x => x.n === r.rows[0].name && x.h);
  return u ? { n: u.n, role: u.role, token: tokHash(m[1]) } : null; // role is always read fresh
}

// ---------- http ----------
function send(res, code, body, headers = {}) {
  const isStr = typeof body === 'string';
  res.writeHead(code, { 'Content-Type': isStr ? 'text/plain; charset=utf-8' : 'application/json', 'Cache-Control': 'no-store', ...headers });
  res.end(isStr ? body : JSON.stringify(body));
}
function readBody(req, limit = 8 * 1024 * 1024) {
  return new Promise((ok, bad) => {
    let n = 0; const chunks = [];
    req.on('data', c => { n += c.length; if (n > limit) { bad(Object.assign(new Error('Too large'), { code: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { ok(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch (e) { bad(Object.assign(new Error('Bad JSON'), { code: 400 })); } });
    req.on('error', bad);
  });
}

const routes = {
  'GET /api/status': async () => {
    const us = await users();
    return { ok: true, setup: hasAdmin(us), staff: us.filter(u => u.h).map(u => ({ n: u.n, role: u.role })) };
  },

  // First run only: create the owner (admin) and upload this device's existing data.
  'POST /api/setup': async (req, b) => {
    const name = String(b.name || '').trim().slice(0, 40);
    if (!name || !okAdminPin(b.pin)) return [400, { error: 'Enter a name and a 6 to 8 digit PIN' }];
    const docs = isObj(b.docs) ? b.docs : {};
    const res = await tx(async q => {
      if (hasAdmin(await users(q))) return null;
      for (const id in docs) if (DOC_ID.test(id) && isObj(docs[id])) await putDoc(q, id, docs[id]);
      const g = (await getDoc(q, 'pos_g')) || {};
      g.users = (Array.isArray(g.users) ? g.users : []).filter(u => u && typeof u.n === 'string')
        .map(u => ({ n: u.n, role: u.role === 'admin' ? 'admin' : 'employee', ...(typeof u.h === 'string' && typeof u.s === 'string' ? { h: u.h, s: u.s } : {}) }));
      let u = g.users.find(x => x.n.toLowerCase() === name.toLowerCase());
      if (!u) { u = { n: name }; g.users.unshift(u); }
      u.role = 'admin'; setPin(u, b.pin);
      g.staff = g.users.map(x => x.n);
      await putDoc(q, 'pos_g', g);
      return u.n;
    });
    if (!res) return [409, { error: 'This POS is already set up. Sign in instead.' }];
    await audit('setup', res, ipOf(req));
    return { token: await newSession(res), me: { n: res, role: 'admin' } };
  },

  'POST /api/login': async (req, b) => {
    const name = String(b.name || '').slice(0, 60), ip = ipOf(req), now = Date.now();
    const f = ipFails.get(ip) || { n: 0, at: now, until: 0 };
    if (now < f.until) return [429, { error: 'Too many wrong PINs from this device. Try again in ' + Math.ceil((f.until - now) / 6e4) + ' minutes.' }];
    const t = tries.get(name) || { n: 0, locks: 0, until: 0, at: now };
    if (now < t.until) { const w = Math.ceil((t.until - now) / 1000); return [429, { error: 'Too many wrong tries. Wait ' + (w > 90 ? Math.ceil(w / 60) + ' minutes.' : w + ' seconds.') }]; }
    const u = (await users()).find(x => x.n === name && x.h && x.s);
    if (!u || !okPin(b.pin) || !pinMatches(u, b.pin)) {
      t.n++; t.at = now;
      if (t.n >= 5) { t.n = 0; t.locks++; t.until = now + Math.min(36e5, 6e4 * Math.pow(2, t.locks - 1)); await audit('lock', name, ip, 'locked ' + Math.round((t.until - now) / 6e4) + ' min'); }
      tries.set(name, t);
      if (now - f.at > 15 * 6e4) { f.n = 0; f.at = now; } f.n++;
      if (f.n >= 15) { f.n = 0; f.until = now + 30 * 6e4; await audit('block', name, ip, 'device blocked 30 min'); }
      ipFails.set(ip, f);
      await audit('fail', u ? name : '(unknown) ' + name, ip);
      return [401, { error: 'Wrong PIN' }];
    }
    tries.delete(name);
    if (!u.h.startsWith('s2$')) await tx(async q => { const g = await getDoc(q, 'pos_g'), x = g && (g.users || []).find(y => y.n === u.n); if (x && pinMatches(x, b.pin)) { x.h = hashPin(b.pin, x.s); x.pl = b.pin.length; await putDoc(q, 'pos_g', g); } });
    await audit('login', u.n, ip);
    return { token: await newSession(u.n), me: { n: u.n, role: u.role } };
  },

  // Admin: sign-in history and security events, newest first.
  'GET /api/audit': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const r = await pool.query('SELECT at,kind,name,ip,info FROM pos_audit ORDER BY at DESC LIMIT 200');
    const s = await pool.query('SELECT name,exp FROM pos_sessions WHERE exp > $1 ORDER BY exp DESC', [Date.now()]);
    return { events: r.rows.map(x => ({ ...x, at: Number(x.at) })), sessions: s.rows.map(x => ({ n: x.name, exp: Number(x.exp) })) };
  },
  // Admin: sign out every device except this one (for a lost tablet or a PIN someone saw).
  'POST /api/logout-all': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const r = await pool.query('DELETE FROM pos_sessions WHERE token <> $1', [who.token]);
    await audit('logout-all', who.n, ipOf(req), r.rowCount + ' devices signed out');
    return { ok: true, n: r.rowCount };
  },

  'POST /api/logout': async (req, b, who) => { if (who) await pool.query('DELETE FROM pos_sessions WHERE token=$1', [who.token]); return { ok: true }; },

  'GET /api/docs': async (req, b, who, url) => {
    if (!who) return [401, { error: 'Sign in' }];
    const since = Math.max(0, parseInt(url.searchParams.get('since')) || 0);
    const r = await pool.query('SELECT id,data,seq FROM pos_docs WHERE seq>$1 ORDER BY seq', [since]);
    const g = who.role === 'admin' ? null : await getDoc((s, a) => pool.query(s, a), 'pos_g');
    return { me: { n: who.n, role: who.role }, seq: r.rows.length ? Number(r.rows[r.rows.length - 1].seq) : since, docs: r.rows.map(x => ({ id: x.id, data: docFor(who, x.id, x.data, g) })) };
  },

  // Save changes. ops: [{id, merge:{...deep patch, null deletes}, inc:{stock:{productId:+/-n}}}]
  'POST /api/push': async (req, b, who) => {
    if (!who) return [401, { error: 'Sign in' }];
    const ops = Array.isArray(b.ops) ? b.ops.slice(0, 500) : [];
    const seq = await tx(async q => {
      for (const op of ops) {
        if (!op || !DOC_ID.test(op.id)) continue;
        const cur = await getDoc(q, op.id), p = allowed(who, op.id, cur, op);
        if (!p) continue;
        if (op.id.startsWith('pos_T_') && isObj(p.merge.sh)) await keepSigs(q, cur, p.merge.sh, who);
        const t = cur ? clone(cur) : {};
        dmerge(t, p.merge);
        for (const f in p.inc) {
          if (!isObj(p.inc[f])) continue;
          t[f] = isObj(t[f]) ? t[f] : {};
          for (const k in p.inc[f]) { const d = Number(p.inc[f][k]); if (Number.isFinite(d) && d) t[f][k] = (Number(t[f][k]) || 0) + d; }
        }
        if (JSON.stringify(t) !== JSON.stringify(cur)) await putDoc(q, op.id, t);
      }
      return maxSeq(q);
    });
    wooSoon(); // keep WooCommerce prices and stock up to date after changes
    return { ok: true, seq };
  },

  // Admin: staff and PINs. body: {op:'add'|'role'|'pin'|'del', n, role, pin}
  'POST /api/users': async (req, b, who) => {
    if (!who) return [401, { error: 'Sign in' }];
    if (who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const r = await tx(async q => {
      const g = (await getDoc(q, 'pos_g')) || {}; g.users = Array.isArray(g.users) ? g.users : [];
      const n = String(b.n || '').trim().slice(0, 40), u = g.users.find(x => x.n === n), role = b.role === 'admin' ? 'admin' : 'employee';
      const admins = () => g.users.filter(x => x.role === 'admin' && x.h).length;
      if (b.op === 'add') {
        if (!n) return 'Enter a name';
        if (g.users.some(x => x.n.toLowerCase() === n.toLowerCase())) return 'That name is already used';
        if (role === 'admin' ? !okAdminPin(b.pin) : !okPin(b.pin)) return role === 'admin' ? 'Admin PINs must be 6 to 8 digits' : 'PIN must be 4 to 8 digits';
        const nu = { n, role }; setPin(nu, b.pin); g.users.push(nu);
      } else if (!u) return 'Person not found';
      else if (b.op === 'role') {
        if (u.n === who.n) return 'You cannot change your own role';
        if (u.role === 'admin' && role !== 'admin' && u.h && admins() < 2) return 'Keep at least one admin with a PIN';
        if (role === 'admin' && u.role !== 'admin' && u.h && !(u.pl >= 6)) return 'Give ' + u.n + ' a 6 to 8 digit PIN first, then make them an admin';
        u.role = role;
      } else if (b.op === 'pin') {
        if (u.role === 'admin' ? !okAdminPin(b.pin) : !okPin(b.pin)) return u.role === 'admin' ? 'Admin PINs must be 6 to 8 digits' : 'PIN must be 4 to 8 digits';
        setPin(u, b.pin);
        await q('DELETE FROM pos_sessions WHERE name=$1 AND name<>$2', [u.n, who.n]);
      } else if (b.op === 'del') {
        if (u.n === who.n) return 'You cannot remove yourself';
        if (u.role === 'admin' && u.h && admins() < 2) return 'Keep at least one admin with a PIN';
        g.users = g.users.filter(x => x !== u);
        await q('DELETE FROM pos_sessions WHERE name=$1', [u.n]);
      } else return 'Unknown action';
      g.staff = g.users.map(x => x.n);
      await putDoc(q, 'pos_g', g);
      return null;
    });
    if (!r) await audit('staff-' + b.op, who.n, ipOf(req), String(b.n || '').slice(0, 40) + (b.op === 'role' ? ' → ' + b.role : ''));
    return r ? [400, { error: r }] : { ok: true };
  },

  // A shift signature, for admins or the person who signed it.
  'GET /api/sig': async (req, b, who, url) => {
    if (!who) return [401, { error: 'Sign in' }];
    const r = await pool.query('SELECT name,data FROM pos_sig WHERE id=$1', [String(url.searchParams.get('id') || '')]);
    const row = r.rows[0];
    if (!row || (who.role !== 'admin' && row.name !== who.n)) return [404, { error: 'Not found' }];
    const m = /^data:image\/png;base64,(.+)$/.exec(row.data);
    return ['raw', Buffer.from(m ? m[1] : '', 'base64'), 'image/png'];
  },

  'GET /api/woo': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    return { on: wooOn(), url: WOO.url, busy: wooBusy, last: wooLast };
  },
  'POST /api/woo/sync': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    if (!wooOn()) return [400, { error: 'WooCommerce is not set up yet' }];
    return { last: await wooSync() };
  },

  // Admin: set or remove an item's picture. body: {id, data: 'data:image/jpeg;base64,...' | null}
  'POST /api/img': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const id = parseInt(b.id);
    if (!(id > 0)) return [400, { error: 'Bad item' }];
    if (!b.data) { await pool.query('DELETE FROM pos_img WHERE id=$1', [id]); return { ver: null }; }
    const m = /^data:(image\/(jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/.exec(String(b.data));
    if (!m) return [400, { error: 'Use a JPG, PNG or WebP picture' }];
    const buf = Buffer.from(m[3], 'base64');
    if (buf.length > 3 * 1024 * 1024) return [413, { error: 'Picture is too large (max 3 MB)' }];
    const sig = { jpeg: [0xff, 0xd8, 0xff], png: [0x89, 0x50, 0x4e, 0x47] }[m[2]], isWebp = m[2] === 'webp' && buf.subarray(0, 4).toString() === 'RIFF' && buf.subarray(8, 12).toString() === 'WEBP';
    if (!(isWebp || (sig && sig.every((x, i) => buf[i] === x)))) return [400, { error: 'That file is not a real picture' }];
    const ver = crypto.createHash('sha1').update(buf).digest('hex').slice(0, 10);
    await pool.query(`INSERT INTO pos_img (id,mime,data,ver) VALUES ($1,$2,$3,$4) ON CONFLICT (id) DO UPDATE SET mime=EXCLUDED.mime,data=EXCLUDED.data,ver=EXCLUDED.ver`, [id, m[1], buf, ver]);
    return { ver };
  },

  // Invoice PDF for a delivery (photos joined into one PDF by the till). Admins and employees ticked
  // "Can receive stock" may upload; admins or the person who uploaded it may open it.
  'POST /api/invoice': async (req, b, who) => {
    if (!who) return [401, { error: 'Sign in' }];
    if (who.role !== 'admin' && !rsHas(await getDoc((s, a) => pool.query(s, a), 'pos_g'), 'rc', who.n)) return [403, { error: 'Not allowed to receive stock' }];
    const m = /^data:application\/pdf;base64,([A-Za-z0-9+/=]+)$/.exec(String(b.data || ''));
    if (!m) return [400, { error: 'Not a PDF' }];
    const buf = Buffer.from(m[1], 'base64');
    if (buf.length > 20 * 1024 * 1024) return [413, { error: 'Invoice is too large (max 20 MB)' }];
    if (buf.subarray(0, 5).toString() !== '%PDF-') return [400, { error: 'Not a PDF' }];
    // Invoices are pictures of paper. A PDF that can run scripts, open files or carry attachments is refused.
    if (/\/(JavaScript|JS|Launch|EmbeddedFile|RichMedia|XFA|SubmitForm|ImportData|GoToE)\b/.test(buf.toString('latin1'))) {
      await audit('upload-blocked', who.n, ipOf(req), 'PDF with active content');
      return [400, { error: 'This PDF contains scripts or attachments, so it was not saved. Photograph the paper invoice instead.' }];
    }
    const id = crypto.randomBytes(12).toString('hex'), pages = Math.max(0, Math.min(500, parseInt(b.pages) || 0));
    await pool.query('INSERT INTO pos_inv (id,name,pages,at,data) VALUES ($1,$2,$3,$4,$5)', [id, who.n, pages, Date.now(), buf]);
    return { id, pages };
  },
  'GET /api/invoice': async (req, b, who, url) => {
    if (!who) return [401, { error: 'Sign in' }];
    const r = await pool.query('SELECT name,data FROM pos_inv WHERE id=$1', [String(url.searchParams.get('id') || '')]);
    const row = r.rows[0];
    if (!row || (who.role !== 'admin' && row.name !== who.n)) return [404, { error: 'Not found' }];
    return ['raw', row.data, 'application/pdf'];
  },

  // Email or text a receipt. Email uses Resend (RESEND_API_KEY, RECEIPT_FROM); text uses Twilio (TWILIO_SID, TWILIO_TOKEN, TWILIO_FROM).
  'POST /api/receipt': async (req, b, who) => {
    if (!who) return [401, { error: 'Sign in' }];
    const via = b.via === 'sms' ? 'sms' : 'email', to = String(b.to || '').trim(), text = String(b.text || '').slice(0, 6000);
    if (!text) return [400, { error: 'Nothing to send' }];
    const now = Date.now(); rcptHits = rcptHits.filter(t => now - t < 36e5); if (rcptHits.length >= 300) return [429, { error: 'Too many receipts sent this hour' }]; rcptHits.push(now);
    if (via === 'email') {
      if (!/^[^\s@<>,;]{1,64}@[^\s@<>,;]{1,190}\.[a-z]{2,}$/i.test(to)) return [400, { error: 'Check the email address' }];
      if (!process.env.RESEND_API_KEY || !process.env.RECEIPT_FROM) return [400, { error: 'Email receipts are not set up yet. In Render add RESEND_API_KEY and RECEIPT_FROM (for example Bill Bex <receipts@billbex.com>).' }];
      const html = '<pre style="font:14px/1.4 ui-monospace,Menlo,Consolas,monospace">' + text.replace(/[&<>]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c])) + '</pre>';
      const r = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + process.env.RESEND_API_KEY, 'Content-Type': 'application/json' }, body: JSON.stringify({ from: process.env.RECEIPT_FROM, to: [to], subject: 'Your receipt' + (b.no ? ' #' + String(b.no).slice(0, 12) : ''), text, html }) });
      if (!r.ok) return [502, { error: 'The email service refused it (' + r.status + ')' }];
    } else {
      let ph = to.replace(/[^\d+]/g, ''); if (/^\d{10}$/.test(ph)) ph = '+1' + ph; else if (/^1\d{10}$/.test(ph)) ph = '+' + ph;
      if (!/^\+\d{8,15}$/.test(ph)) return [400, { error: 'Check the mobile number' }];
      const { TWILIO_SID: sid, TWILIO_TOKEN: tok, TWILIO_FROM: from } = process.env;
      if (!sid || !tok || !from) return [400, { error: 'Text receipts are not set up yet. In Render add TWILIO_SID, TWILIO_TOKEN and TWILIO_FROM.' }];
      const r = await fetch('https://api.twilio.com/2010-04-01/Accounts/' + encodeURIComponent(sid) + '/Messages.json', { method: 'POST', headers: { Authorization: 'Basic ' + Buffer.from(sid + ':' + tok).toString('base64'), 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ To: ph, From: from, Body: text.slice(0, 1500) }) });
      if (!r.ok) return [502, { error: 'The text service refused it (' + r.status + ')' }];
    }
    await audit('receipt', who.n, ipOf(req), via);
    return [200, { ok: true }];
  },

  // Admin: download everything as one JSON file (keep it safe; free databases expire).
  'GET /api/export': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const r = await pool.query('SELECT id,data FROM pos_docs ORDER BY id');
    await audit('export', who.n, ipOf(req));
    const out = { exported: new Date().toISOString(), docs: Object.fromEntries(r.rows.map(x => [x.id, x.id === 'pos_g' ? publicDoc(x.id, x.data) : x.data])) };
    return [200, out, { 'Content-Disposition': 'attachment; filename="till-backup-' + new Date().toISOString().slice(0, 10) + '.json"' }];
  },
};

// Security headers on every response. The pages may only talk to this server (connect-src 'self'), cannot be shown
// inside another site (clickjacking), and browsers must use HTTPS. Inline code is allowed because the till is one file.
const CSP = ["default-src 'self'", "script-src 'self' 'unsafe-inline'", "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com", "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data: blob:", "connect-src 'self' http://127.0.0.1:17890", "frame-src 'self' blob:", "worker-src 'self'", "manifest-src 'self'", "object-src 'none'", "base-uri 'self'", "form-action 'self'", "frame-ancestors 'none'"].join('; ');
function secure(res) {
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('Permissions-Policy', 'camera=(self), microphone=(), geolocation=(), payment=(), usb=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-site');
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  secure(res);
  if (url.pathname.startsWith('/img/')) res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin'); // product pictures are shown on your online shop
  try {
    if (req.method === 'GET' && url.pathname === '/') {
      return send(res, 200, fs.readFileSync(SITE, 'utf8'), { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
    }
    if (req.method === 'GET' && (url.pathname === '/pos' || url.pathname === '/pos/' || url.pathname === '/index.html')) {
      return send(res, 200, fs.readFileSync(INDEX, 'utf8'), { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
    }
    const si = req.method === 'GET' && /^\/site\/([a-z0-9-]+)\.webp$/.exec(url.pathname);
    if (si) { // website pictures
      const fp = path.join(__dirname, 'public', 'site', si[1] + '.webp');
      if (!fs.existsSync(fp)) return send(res, 404, 'Not found');
      res.writeHead(200, { 'Content-Type': 'image/webp', 'Cache-Control': 'public, max-age=86400' });
      return res.end(fs.readFileSync(fp));
    }
    if (req.method === 'GET' && url.pathname === '/healthz') return send(res, 200, 'ok');
    // Phone app (installable web app) files
    const pub = PUBLIC_FILES[url.pathname];
    if (req.method === 'GET' && pub) {
      res.writeHead(200, { 'Content-Type': pub[1], 'Cache-Control': url.pathname === '/sw.js' ? 'no-cache' : 'public, max-age=86400' });
      return res.end(fs.readFileSync(path.join(__dirname, 'public', pub[0])));
    }
    // Bill Bex Bridge for Windows (connects the till to a PAX card terminal on the store network)
    if (req.method === 'GET' && url.pathname === '/bridge/BillBexBridge.cmd') {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Disposition': 'attachment; filename="BillBexBridge.cmd"', 'Cache-Control': 'no-cache' });
      return res.end(fs.readFileSync(path.join(__dirname, 'public', 'bridge', 'BillBexBridge.cmd')));
    }
    const im = req.method === 'GET' && /^\/img\/(\d+)\.jpg$/.exec(url.pathname);
    if (im) { // product pictures are public so online shops can show them
      const r = await pool.query('SELECT mime,data FROM pos_img WHERE id=$1', [parseInt(im[1])]);
      if (!r.rows[0]) return send(res, 404, 'Not found');
      res.writeHead(200, { 'Content-Type': r.rows[0].mime, 'Cache-Control': 'public, max-age=31536000, immutable' });
      return res.end(r.rows[0].data);
    }
    const h = routes[req.method + ' ' + url.pathname];
    if (!h) return send(res, 404, 'Not found');
    if (tooMany(req)) return send(res, 429, { error: 'Too many requests. Wait a minute and try again.' }, { 'Retry-After': '60' });
    if (url.pathname === '/api/setup' && hasAdmin(await users())) return send(res, 409, { error: 'This POS is already set up. Sign in instead.' });
    const lim = { '/api/invoice': 28 * 1024 * 1024, '/api/login': 4096, '/api/logout': 4096, '/api/logout-all': 4096, '/api/users': 8192 }[url.pathname];
    const body = req.method === 'POST' ? await readBody(req, lim) : {};
    const who = url.pathname === '/api/status' || url.pathname === '/api/setup' || url.pathname === '/api/login' ? null : await whoIs(req);
    const out = await h(req, body, who, url);
    if (Array.isArray(out) && out[0] === 'raw') { res.writeHead(200, { 'Content-Type': out[2] || 'application/octet-stream', 'Cache-Control': 'private, max-age=3600', 'Content-Security-Policy': "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'", 'Content-Disposition': 'inline' }); return res.end(out[1]); }
    if (Array.isArray(out)) return send(res, out[0], out[1], out[2]);
    return send(res, 200, out);
  } catch (e) {
    console.error(e);
    send(res, e.code === 413 ? 413 : e.code === 400 ? 400 : 500, { error: e.code === 413 ? 'Too much data' : e.code === 400 ? 'Bad request' : 'Server error' });
  }
});

server.requestTimeout = 60000; server.headersTimeout = 20000; // slow or stuck connections are closed
initDb().then(() => server.listen(PORT, () => console.log('Till POS on port ' + PORT)))
  .catch(e => { console.error('Database setup failed', e); process.exit(1); });
