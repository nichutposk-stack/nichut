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
const DOC_ID = /^pos_(g|cust|gc|cpn|mkt|L_[A-Za-z0-9_-]{1,40}|S_[A-Za-z0-9_-]{1,40}_\d{4}-\d{2}-\d{2}|T_\d{4}-\d{2}-\d{2}|K_\d{4}-\d{2}-\d{2})$/;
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
  if (data && id === 'pos_mkt' && who.role !== 'admin') return {}; // campaign records are for admins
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
  if (typeof v === 'string') return k === 'desc' ? v.slice(0, 20000) : (k === 'logo' || k === 'd') && /^(data:image\/png;base64,)?[A-Za-z0-9+/=]+$/.test(v) ? v.slice(0, 200000) : v.replace(/[<>\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').slice(0, 5000);
  if (Array.isArray(v)) return v.slice(0, 5000).map(x => clean(x, k, depth + 1));
  if (isObj(v)) { const o = {}; for (const key of Object.keys(v).slice(0, 20000)) o[key] = clean(v[key], key, depth + 1); return o; }
  return typeof v === 'number' ? (Number.isFinite(v) ? v : 0) : v;
}
// Employees may update loyalty customers only with sane numbers: points 0 to 1 million, visits and spend never going down.
function empCust(cur, merge) {
  const out = {}, old = isObj(cur) ? cur : {};
  if (!isObj(merge)) return out;
  for (const k of Object.keys(merge).slice(0, 50)) {
    const v = merge[k], o = isObj(old[k]) ? old[k] : {};
    if (!/^[0-9A-Za-z%+()\-\s.]{3,60}$/.test(k) || !isObj(v)) continue;
    const n = x => Number.isFinite(x) ? x : 0, pts = 'pts' in v ? n(v.pts) : n(o.pts), spent = 'spent' in v ? n(v.spent) : n(o.spent), visits = 'visits' in v ? n(v.visits) : n(o.visits);
    if (pts < 0 || pts > 1e6 || spent < n(o.spent) - .01 || visits < n(o.visits) || visits > n(o.visits) + 5 || spent > n(o.spent) + 1e5) continue;
    const prof = {};
    for (const f of ['nm', 'em', 'dob', 'src']) if (typeof v[f] === 'string') prof[f] = v[f].slice(0, 120);
    if (Number.isFinite(v.last)) prof.last = v.last;
    for (const ch of ['sms', 'eml']) if (isObj(v[ch])) prof[ch] = v[ch];
    out[k] = { pts, spent, visits, ...prof };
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
  if (id === 'pos_mkt') return { merge: {}, inc: {} }; // written by the server only
  if (id === 'pos_cust' && isObj(merge.cust)) guardConsent(merge.cust);
  if (role === 'admin') return { merge, inc };
  if (id === 'pos_g') {
    const m = pick(merge, ['held']), q = empRcv(who, cur, merge.rcvq);
    if (q) m.rcvq = q;
    const c = empCnt(who, cur, merge.cntq);
    if (c) m.cntq = c;
    return { merge: m, inc: {} };
  }
  if (id === 'pos_cust') return { merge: { cust: empCust(cur && cur.cust, merge.cust) }, inc: {} };
  if (id === 'pos_cpn') return { merge: { c: empCpn(cur && cur.c, merge.c) }, inc: {} };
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

// ---------------- Loyalty marketing: consent, double opt-in, opt-out, campaigns ----------------
// Consent is only ever switched ON here on the server, when the customer themselves confirms (replies YES to a text,
// or clicks the link in an email). Staff can ask for a confirmation to be sent and can switch consent OFF, never ON.
// Texts: 8am-8pm store time (Washington's quiet hours), a monthly limit per person, business name + STOP in every text,
// and no tobacco / vape words (US carriers block that content). Emails: unsubscribe link and the store's mailing address.
const MKT_SECRET = process.env.MKT_SECRET || crypto.createHash('sha256').update('bbmkt:' + (process.env.DATABASE_URL || '')).digest('hex');
const mtok = (kind, key) => { const p = Buffer.from(kind + ':' + key).toString('base64url'); return p + '.' + crypto.createHmac('sha256', MKT_SECRET).update(p).digest('base64url').slice(0, 24); };
const muntok = (t, kind) => {
  const [p, s] = String(t || '').split('.'); if (!p || !s) return null;
  const e = crypto.createHmac('sha256', MKT_SECRET).update(p).digest('base64url').slice(0, 24);
  if (s.length !== e.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(e))) return null;
  const v = Buffer.from(p, 'base64url').toString(); return v.startsWith(kind + ':') ? v.slice(kind.length + 1) : null;
};
const e164 = s => { let p = String(s || '').replace(/[^\d+]/g, ''); if (/^\d{10}$/.test(p)) p = '+1' + p; else if (/^1\d{10}$/.test(p)) p = '+' + p; return /^\+\d{8,15}$/.test(p) ? p : null; };
const SHAFT = /\b(vape|vapes|vaping|vapor|e-?cig\w*|cig\w*|nicotine|tobacco|smok\w*|juul|e-?juice|e-?liquid|hookah|shisha|cbd|thc|kratom|cannabis|weed|delta-?8|pods?|disposables?|puffs?|mods?|coils?|cigar\w*|snus|zyn|alcohol|beer|wine|liquor|vodka|firearm\w*|guns?|ammo)\b/i;
const esch = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const ageOf = dob => { const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dob || ''); if (!m) return -1; const d = new Date(+m[1], +m[2] - 1, +m[3]), n = new Date(); let a = n.getFullYear() - d.getFullYear(); if (n < new Date(n.getFullYear(), d.getMonth(), d.getDate())) a--; return a; };
const consentOn = c => !!(c && c.on && !(c.off > c.at));
async function mktCfg(q) {
  const g = (await getDoc(q, 'pos_g')) || {}, m = isObj(g.mkt) ? g.mkt : {};
  return { name: String(m.name || 'Bill Bex').slice(0, 40), addr: String(m.addr || '').slice(0, 200), tz: m.tz || 'America/Los_Angeles', cap: Math.min(10, Math.max(1, parseInt(m.cap) || 4)), help: String(m.help || '').slice(0, 80) };
}
function quietNow(tz) { // marketing texts only 8:00-19:59 in the store's time zone
  let h = 0; try { h = parseInt(new Intl.DateTimeFormat('en-US', { timeZone: tz, hour: 'numeric', hourCycle: 'h23' }).format(new Date())); } catch (e) { h = new Date().getHours(); }
  return h < 8 || h >= 20;
}
async function smsSend(to, body) {
  const { TWILIO_SID: sid, TWILIO_TOKEN: tk, TWILIO_FROM: from } = process.env;
  if (!sid || !tk || !from) return 'Texts are not set up (TWILIO_SID, TWILIO_TOKEN, TWILIO_FROM)';
  try {
    const r = await fetch('https://api.twilio.com/2010-04-01/Accounts/' + encodeURIComponent(sid) + '/Messages.json', { method: 'POST', headers: { Authorization: 'Basic ' + Buffer.from(sid + ':' + tk).toString('base64'), 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ To: to, From: from, Body: body.slice(0, 1500) }) });
    if (!r.ok) { const j = await r.json().catch(() => ({})); return 'Text refused (' + r.status + (j.message ? ': ' + j.message : '') + ')'; }
    return '';
  } catch (e) { return 'Text failed: ' + e.message; }
}
async function emailSend(to, subject, text, html, unsub) {
  if (!process.env.RESEND_API_KEY || !process.env.RECEIPT_FROM) return 'Email is not set up (RESEND_API_KEY, RECEIPT_FROM)';
  try {
    const r = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + process.env.RESEND_API_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: process.env.RECEIPT_FROM, to: [to], subject, text, html, ...(unsub ? { headers: { 'List-Unsubscribe': '<' + unsub + '>', 'List-Unsubscribe-Post': 'List-Unsubscribe=One-Click' } } : {}) }) });
    return r.ok ? '' : 'Email refused (' + r.status + ')';
  } catch (e) { return 'Email failed: ' + e.message; }
}
const base = () => PUBLIC_URL || 'https://billbex.com';
async function custEdit(key, fn) { // change one customer inside a transaction
  return tx(async q => { const d = (await getDoc(q, 'pos_cust')) || { cust: {} }; d.cust = d.cust || {}; const c = d.cust[key]; if (!isObj(c)) return null; const out = fn(c, d); await putDoc(q, 'pos_cust', d); return out === undefined ? c : out; });
}
async function custByPhone(ph) { const d = (await getDoc((s, a) => pool.query(s, a), 'pos_cust')) || {}; for (const [k, c] of Object.entries(d.cust || {})) if (isObj(c) && (c.ph === ph || e164(decodeURIComponent(k)) === ph)) return k; return null; }
// Send the confirmation text / email for channels the customer asked for (sms.rq / eml.rq), at most once a day each.
async function sendOptins(key) {
  const q = (s, a) => pool.query(s, a), cfg = await mktCfg(q), d = (await getDoc(q, 'pos_cust')) || {}, c = (d.cust || {})[key];
  if (!isObj(c)) return { error: 'Customer not found' };
  if (ageOf(c.dob) < 21) return { error: 'Marketing needs a date of birth showing 21 or older' };
  const out = {}, now = Date.now();
  if (isObj(c.sms) && c.sms.rq && !consentOn(c.sms) && !(now - (c.sms.sent || 0) < 864e5)) {
    const ph = e164(c.ph || decodeURIComponent(key));
    if (!ph) out.sms = 'Check the mobile number';
    else {
      out.sms = await smsSend(ph, cfg.name + ': Reply YES to get offers and rewards by text. Up to ' + cfg.cap + ' msgs/mo. Msg & data rates may apply. Consent is not a condition of purchase. Reply HELP for help, STOP to cancel.') || 'sent';
      if (out.sms === 'sent') await custEdit(key, x => { x.ph = ph; x.sms = { ...(isObj(x.sms) ? x.sms : {}), sent: now }; });
    }
  }
  if (isObj(c.eml) && c.eml.rq && !consentOn(c.eml) && !(now - (c.eml.sent || 0) < 864e5) && c.em) {
    const link = base() + '/c?t=' + mtok('e', key);
    out.email = await emailSend(c.em, 'Please confirm: offers from ' + cfg.name,
      'Hi' + (c.nm ? ' ' + c.nm : '') + ',\n\nPlease confirm you want offers and rewards news from ' + cfg.name + ' by email:\n' + link + '\n\nIf you did not ask for this, ignore this email.\n\n' + cfg.name + (cfg.addr ? '\n' + cfg.addr : ''),
      '<p>Hi' + esch(c.nm ? ' ' + c.nm : '') + ',</p><p>Please confirm you want offers and rewards news from ' + esch(cfg.name) + ' by email.</p><p><a href="' + link + '" style="display:inline-block;background:#FF5A1F;color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none">Yes, sign me up</a></p><p style="color:#777;font-size:12px">If you did not ask for this, ignore this email.<br>' + esch(cfg.name) + (cfg.addr ? '<br>' + esch(cfg.addr) : '') + '</p>') || 'sent';
    if (out.email === 'sent') await custEdit(key, x => { x.eml = { ...(isObj(x.eml) ? x.eml : {}), sent: now }; });
  }
  return out;
}
// Staff may only ask for a confirmation (rq) or switch consent off (off); everything else about consent is set here.
function guardConsent(merge) {
  for (const k of Object.keys(merge)) {
    const v = merge[k]; if (!isObj(v)) continue;
    for (const ch of ['sms', 'eml']) {
      if (v[ch] === null) delete v[ch];
      else if (isObj(v[ch])) { const o = {}; if (Number.isFinite(v[ch].rq)) o.rq = v[ch].rq; if (Number.isFinite(v[ch].off)) o.off = v[ch].off; v[ch] = o; }
      else if (ch in v) delete v[ch];
    }
    delete v.ph; // the confirmed mobile number is set by the server
  }
  return merge;
}
// Coupons (pos_cpn.c): admins create them; employees can only mark an unused coupon as used.
function empCpn(cur, m) {
  const out = {}, old = isObj(cur) ? cur : {};
  if (!isObj(m)) return out;
  for (const k of Object.keys(m).slice(0, 20)) { const v = m[k], o = old[k]; if (!isObj(o) || o.used || !isObj(v) || !isObj(v.used)) continue; out[k] = { used: { at: Number(v.used.at) || Date.now(), sale: Number(v.used.sale) || 0, by: String(v.used.by || '').slice(0, 60) } }; }
  return out;
}
let mktBusy = false;
async function runCampaign(id) { // sends one campaign in the background, one message at a time
  if (mktBusy) return; mktBusy = true;
  try {
    const q = (s, a) => pool.query(s, a);
    const md = (await getDoc(q, 'pos_mkt')) || {}, camp = (md.camps || {})[id]; if (!isObj(camp) || camp.done) return;
    const cfg = await mktCfg(q), cust = ((await getDoc(q, 'pos_cust')) || {}).cust || {}, cpns = ((await getDoc(q, 'pos_cpn')) || {}).c || {};
    const hist = md.hist || {}, now = Date.now(), res = { sent: 0, skip: 0, fail: 0, why: {} };
    const note = w => { res.why[w] = (res.why[w] || 0) + 1; };
    for (const r of camp.list || []) {
      const c = cust[r.k], h = (hist[r.k] = (hist[r.k] || []).filter(x => now - x.t < 30 * 864e5));
      if (!isObj(c) || ageOf(c.dob) < 21) { res.skip++; note('not 21+ or removed'); continue; }
      const cp = r.cpn && cpns[r.cpn], vars = { name: c.nm ? String(c.nm).split(' ')[0] : 'Hi', code: r.cpn || '', offer: r.offer || '', expires: cp && cp.exp ? new Date(cp.exp + 'T12:00').toLocaleDateString('en-US', { month: 'short', day: 'numeric' }) : '', store: cfg.name };
      const fill = t => String(t || '').replace(/\{(name|code|offer|expires|store)\}/g, (_, k) => vars[k]);
      let err = '';
      if (camp.ch === 'sms') {
        if (!consentOn(c.sms) || !c.ph) { res.skip++; note('not subscribed to texts'); continue; }
        if (h.filter(x => x.ch === 'sms').length >= cfg.cap) { res.skip++; note('monthly text limit reached'); continue; }
        if (quietNow(cfg.tz)) { res.skip++; note('after 8pm or before 8am'); continue; }
        const body = cfg.name + ': ' + fill(camp.body).trim() + ' Reply STOP to opt out';
        if (SHAFT.test(body)) { res.skip++; note('blocked words'); continue; }
        err = await smsSend(c.ph, body); if (!err) h.push({ t: Date.now(), ch: 'sms', c: id });
      } else {
        if (!consentOn(c.eml) || !c.em) { res.skip++; note('not subscribed to email'); continue; }
        if (h.filter(x => x.ch === 'email').length >= 8) { res.skip++; note('monthly email limit reached'); continue; }
        if (!cfg.addr) { res.skip++; note('store mailing address missing'); continue; }
        const unsub = base() + '/u?t=' + mtok('u', r.k), text = fill(camp.body);
        err = await emailSend(c.em, fill(camp.subj || 'A thank-you from ' + cfg.name), text + '\n\n' + (r.cpn ? 'Your code: ' + r.cpn + (vars.expires ? ' (use by ' + vars.expires + ')' : '') + '\nShow this at the counter. In-store only.\n\n' : '') + 'Unsubscribe: ' + unsub + '\n' + cfg.name + '\n' + cfg.addr,
          '<div style="font:15px/1.5 system-ui,sans-serif;max-width:520px"><p>' + esch(text).replace(/\n/g, '<br>') + '</p>' + (r.cpn ? '<p style="border:2px dashed #FF5A1F;border-radius:10px;padding:12px;text-align:center">Your code<br><b style="font-size:22px;letter-spacing:.06em">' + esch(r.cpn) + '</b>' + (vars.expires ? '<br><span style="color:#777">Use by ' + esch(vars.expires) + ' · in-store only</span>' : '') + '</p>' : '') + '<p style="color:#888;font-size:12px">' + esch(cfg.name) + '<br>' + esch(cfg.addr) + '<br><a href="' + unsub + '">Unsubscribe</a></p></div>', unsub);
        if (!err) h.push({ t: Date.now(), ch: 'email', c: id });
      }
      if (err) { res.fail++; note(err.slice(0, 80)); } else res.sent++;
      await new Promise(ok => setTimeout(ok, 250));
    }
    await tx(async qq => { const d = (await getDoc(qq, 'pos_mkt')) || {}; d.hist = { ...(d.hist || {}), ...hist }; d.camps = d.camps || {}; d.camps[id] = { ...(d.camps[id] || camp), ...res, done: Date.now(), list: undefined, n: (camp.list || []).length }; await putDoc(qq, 'pos_mkt', d); });
  } catch (e) { console.error('campaign', e); } finally { mktBusy = false; }
}
function page(title, body) {
  return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' + esch(title) + '</title><style>body{margin:0;font:16px/1.5 system-ui,sans-serif;background:#f6f3ef;color:#222}main{max-width:460px;margin:0 auto;padding:28px 18px}h1{font-size:24px;margin:0 0 6px}.c{background:#fff;border-radius:16px;padding:20px;box-shadow:0 1px 4px rgba(0,0,0,.08);display:flex;flex-direction:column;gap:10px}label{font-size:14px;color:#555}input{font:inherit;padding:10px 12px;border:1px solid #ccc;border-radius:10px}.ck{display:flex;gap:10px;align-items:flex-start;font-size:13px;color:#444}.ck input{margin-top:3px}button{font:inherit;font-weight:700;background:#FF5A1F;color:#fff;border:0;border-radius:12px;padding:12px}small{color:#777}.logo{color:#FF5A1F;font-weight:800;letter-spacing:.04em}</style></head><body><main><div class="logo">BILL BEX</div>' + body + '</main></body></html>';
}
async function mktPublic(req, res, url) { // pages customers open: join, confirm email, unsubscribe, text terms
  const q = (s, a) => pool.query(s, a), cfg = await mktCfg(q), H = { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' };
  if (url.pathname === '/join') {
    return send(res, 200, page('Join ' + cfg.name, `<h1>Join ${esch(cfg.name)} rewards</h1><p>Earn points on every visit and get offers. You must be 21 or older.</p>
<form class="c" method="post" action="/join"><label>Name<br><input name="nm" maxlength="60" required style="width:100%;box-sizing:border-box"></label>
<label>Mobile number<br><input name="ph" type="tel" inputmode="tel" required style="width:100%;box-sizing:border-box"></label>
<label>Email (optional)<br><input name="em" type="email" style="width:100%;box-sizing:border-box"></label>
<label>Date of birth<br><input name="dob" type="date" required style="width:100%;box-sizing:border-box"></label>
<label class="ck"><input type="checkbox" name="sms" value="1"><span>Text me offers. By checking this box I agree to receive recurring automated marketing text messages from ${esch(cfg.name)} at the number above. Consent is not a condition of purchase. Up to ${cfg.cap} msgs/month. Msg &amp; data rates may apply. Reply HELP for help, STOP to cancel. <a href="/sms-terms">Terms</a></span></label>
<label class="ck"><input type="checkbox" name="eml" value="1"><span>Email me offers. Unsubscribe any time.</span></label>
<input name="hp" style="display:none" tabindex="-1" autocomplete="off"><button>Join</button><small>We'll text or email you to confirm.</small></form>`), H);
  }
  if (url.pathname === '/sms-terms') {
    return send(res, 200, page('Text terms', `<h1>${esch(cfg.name)} text offers</h1><div class="c"><p>What you get: offers and rewards updates from ${esch(cfg.name)}, up to ${cfg.cap} messages a month, sent between 8am and 8pm.</p><p>Message and data rates may apply. Consent is not a condition of purchase.</p><p>Reply <b>STOP</b> to cancel at any time; you will get one message confirming you are unsubscribed. Reply <b>HELP</b> for help${cfg.help ? ' or contact ' + esch(cfg.help) : ''}.</p><p>We only text people who confirm they are 21 or older. We do not sell or share your number. Mobile numbers and consent records are used only to send these messages.</p>${cfg.addr ? '<p>' + esch(cfg.name) + ', ' + esch(cfg.addr) + '</p>' : ''}</div>`), H);
  }
  if (url.pathname === '/c') {
    const key = muntok(url.searchParams.get('t'), 'e'); if (!key) return send(res, 400, page('Link not valid', '<h1>This link is not valid</h1>'), H);
    const c = await custEdit(key, x => { if (ageOf(x.dob) < 21) return null; x.eml = { ...(isObj(x.eml) ? x.eml : {}), on: 1, at: Date.now(), ev: 'Clicked the confirm link', ip: ipOf(req) }; delete x.eml.off; });
    return send(res, 200, page('Subscribed', c ? `<h1>You're in!</h1><p>You'll get offers from ${esch(cfg.name)} by email. Every email has an unsubscribe link.</p>` : '<h1>We could not sign you up</h1>'), H);
  }
  if (url.pathname === '/u') {
    const key = muntok(url.searchParams.get('t'), 'u'); if (!key) return send(res, 400, page('Link not valid', '<h1>This link is not valid</h1>'), H);
    if (req.method === 'POST') { await custEdit(key, x => { x.eml = { ...(isObj(x.eml) ? x.eml : {}), off: Date.now(), ev: 'Unsubscribed by link' }; }); return send(res, 200, page('Unsubscribed', `<h1>You're unsubscribed</h1><p>You won't get marketing emails from ${esch(cfg.name)} any more.</p>`), H); }
    return send(res, 200, page('Unsubscribe', `<h1>Unsubscribe?</h1><form class="c" method="post"><p>Stop marketing emails from ${esch(cfg.name)}.</p><button>Unsubscribe</button></form>`), H);
  }
  return send(res, 404, 'Not found');
}
const joinHits = new Map();
async function mktJoin(req, res) { // the public join form
  const raw = await new Promise((ok, bad) => { let n = 0; const ch = []; req.on('data', c => { n += c.length; if (n > 8192) { req.destroy(); bad(new Error('big')) } else ch.push(c) }); req.on('end', () => ok(Buffer.concat(ch).toString())); req.on('error', bad); });
  const f = Object.fromEntries(new URLSearchParams(raw)), cfg = await mktCfg((s, a) => pool.query(s, a)), H = { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' };
  const ip = ipOf(req), t = Date.now(), hh = (joinHits.get(ip) || []).filter(x => t - x < 36e5); hh.push(t); joinHits.set(ip, hh);
  if (hh.length > 6 || f.hp) return send(res, 429, page('Try later', '<h1>Please try again later</h1>'), H);
  const ph = e164(f.ph), nm = String(f.nm || '').trim().slice(0, 60), em = String(f.em || '').trim().slice(0, 120), dob = String(f.dob || '');
  if (!ph || !nm) return send(res, 400, page('Check your details', '<h1>Check your name and mobile number</h1><p><a href="/join">Go back</a></p>'), H);
  if (ageOf(dob) < 21) return send(res, 200, page('Sorry', '<h1>Sorry</h1><p>You must be 21 or older to join.</p>'), H);
  if (em && !/^[^\s@<>]{1,64}@[^\s@<>]{1,190}\.[a-z]{2,}$/i.test(em)) return send(res, 400, page('Check your email', '<h1>Check your email address</h1><p><a href="/join">Go back</a></p>'), H);
  const key = encodeURIComponent(ph.replace(/^\+1/, '')).replace(/\./g, '%2E'), now = Date.now();
  await tx(async q => { const d = (await getDoc(q, 'pos_cust')) || { cust: {} }; d.cust = d.cust || {}; const c = d.cust[key] = isObj(d.cust[key]) ? d.cust[key] : { pts: 0, spent: 0, visits: 0 };
    c.nm = c.nm || nm; if (em) c.em = em; c.dob = dob; c.src = c.src || 'join page';
    if (f.sms) c.sms = { ...(isObj(c.sms) ? c.sms : {}), rq: now, how: 'join page', ip }; if (f.eml && em) c.eml = { ...(isObj(c.eml) ? c.eml : {}), rq: now, how: 'join page', ip };
    await putDoc(q, 'pos_cust', d); });
  const r = await sendOptins(key);
  return send(res, 200, page('Almost done', `<h1>Thanks, ${esch(nm.split(' ')[0])}!</h1><p>You're a ${esch(cfg.name)} rewards member. Give your mobile number at the counter to earn points.</p>${f.sms ? '<p><b>Check your texts</b> and reply YES to get offers by text.</p>' : ''}${f.eml && em ? '<p><b>Check your email</b> and tap the confirm button.</p>' : ''}${r.error ? '<p>' + esch(r.error) + '</p>' : ''}`), H);
}
// Twilio calls this when a customer texts back (YES, STOP, HELP...). Set it as the number's "A message comes in" webhook.
async function mktTwilio(req, res) {
  const raw = await new Promise((ok, bad) => { let n = 0; const ch = []; req.on('data', c => { n += c.length; if (n > 65536) { req.destroy(); bad(new Error('big')) } else ch.push(c) }); req.on('end', () => ok(Buffer.concat(ch).toString())); req.on('error', bad); });
  const p = Object.fromEntries(new URLSearchParams(raw)), tk = process.env.TWILIO_TOKEN || '';
  const want = crypto.createHmac('sha1', tk).update(base() + '/api/twilio/in' + Object.keys(p).sort().map(k => k + p[k]).join('')).digest('base64'), got = String(req.headers['x-twilio-signature'] || '');
  if (!tk || got.length !== want.length || !crypto.timingSafeEqual(Buffer.from(got), Buffer.from(want))) return send(res, 403, 'Bad signature');
  const from = e164(p.From), word = String(p.Body || '').trim().toUpperCase().replace(/[^A-Z]/g, ''), cfg = await mktCfg((s, a) => pool.query(s, a));
  const twiml = m => { res.writeHead(200, { 'Content-Type': 'text/xml' }); res.end('<?xml version="1.0" encoding="UTF-8"?><Response>' + (m ? '<Message>' + esch(m) + '</Message>' : '') + '</Response>'); };
  const key = from && await custByPhone(from);
  if (['STOP', 'STOPALL', 'UNSUBSCRIBE', 'CANCEL', 'END', 'QUIT', 'OPTOUT', 'REVOKE'].includes(word)) {
    if (key) await custEdit(key, x => { x.sms = { ...(isObj(x.sms) ? x.sms : {}), off: Date.now(), ev: 'Replied ' + word }; delete x.sms.rq; });
    await audit('sms-stop', null, null, from ? from.slice(-4) : ''); return twiml(''); // the carrier / Twilio sends the opt-out confirmation
  }
  if (['HELP', 'INFO'].includes(word)) return twiml(cfg.name + ': offers & rewards texts, up to ' + cfg.cap + ' msgs/mo.' + (cfg.help ? ' Help: ' + cfg.help + '.' : '') + ' Msg & data rates may apply. Reply STOP to cancel.');
  if (['YES', 'Y', 'START', 'UNSTOP', 'JOIN'].includes(word) && key) {
    const ok = await custEdit(key, x => { if (ageOf(x.dob) < 21 || !isObj(x.sms) || !(x.sms.rq || x.sms.at)) return false; x.sms = { ...x.sms, on: 1, at: Date.now(), ev: 'Replied ' + word, ph: from }; x.ph = from; delete x.sms.off; return true; });
    if (ok) return twiml(cfg.name + ": You're in! Offers & rewards by text, up to " + cfg.cap + ' msgs/mo. Msg & data rates may apply. Reply HELP for help, STOP to cancel.');
  }
  return twiml('');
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

  // Ask for the confirmation text / email to be sent to a customer who wants offers
  'POST /api/optin': async (req, b, who) => {
    if (!who) return [401, { error: 'Sign in' }];
    const r = await sendOptins(String(b.k || ''));
    return r.error ? [400, r] : [200, r];
  },
  // Admin: send a campaign (texts or emails) to customers who have confirmed
  'POST /api/mkt/send': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const ch = b.ch === 'sms' ? 'sms' : 'email', body = String(b.body || '').trim(), list = Array.isArray(b.list) ? b.list.slice(0, 5000) : [];
    if (!body) return [400, { error: 'Write the message' }];
    if (!list.length) return [400, { error: 'Nobody to send to' }];
    const cfg = await mktCfg((s, a) => pool.query(s, a));
    if (ch === 'sms') {
      if (body.length > 300) return [400, { error: 'Keep the text under 300 characters' }];
      if (SHAFT.test(body)) return [400, { error: 'Texts can\'t mention tobacco, vape or other restricted products. Phone carriers block them. Keep the text about the offer itself.' }];
      if (quietNow(cfg.tz)) return [400, { error: 'Marketing texts can only be sent between 8am and 8pm store time.' }];
    } else if (!cfg.addr) return [400, { error: 'Add the store mailing address in Customers > Settings first (the law requires it in marketing emails).' }];
    const id = Date.now().toString(36);
    await tx(async q => { const d = (await getDoc(q, 'pos_mkt')) || {}; d.camps = d.camps || {}; d.camps[id] = { at: Date.now(), by: who.n, ch, name: String(b.name || '').slice(0, 80), subj: String(b.subj || '').slice(0, 120), body: body.slice(0, 4000), list: list.map(x => ({ k: String(x.k || '').slice(0, 60), cpn: String(x.cpn || '').slice(0, 20), offer: String(x.offer || '').slice(0, 80) })) }; await putDoc(q, 'pos_mkt', d); });
    await audit('campaign', who.n, ipOf(req), ch + ' to ' + list.length);
    runCampaign(id);
    return [200, { ok: true, id, n: list.length }];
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
    if (['/join', '/c', '/u', '/sms-terms'].includes(url.pathname) || url.pathname === '/api/twilio/in') {
      if (tooMany(req)) return send(res, 429, 'Too many requests');
      if (url.pathname === '/api/twilio/in' && req.method === 'POST') return mktTwilio(req, res);
      if (url.pathname === '/join' && req.method === 'POST') return mktJoin(req, res);
      return mktPublic(req, res, url);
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
