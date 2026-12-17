// Till POS server: serves index.html and saves all POS data in Render Postgres.
// Needs DATABASE_URL (set automatically by render.yaml). Node 18+.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');
const backup = require('./backup'); // nightly encrypted backup to Cloudflare R2 (see backup.js)

const PORT = process.env.PORT || 3000;
const SESSION_HOURS = 12;
if (!process.env.DATABASE_URL) { console.error('DATABASE_URL is not set'); process.exit(1); }
const local = /@(localhost|127\.0\.0\.1)[:/]/.test(process.env.DATABASE_URL) || process.env.PGSSL === 'off';
const rawPool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: local ? false : { rejectUnauthorized: false }, max: 8 });
const { AsyncLocalStorage } = require('async_hooks');
const bctx = new AsyncLocalStorage(); // which business this request / job belongs to (see "Businesses" below)
const rwSql = sql => { const st = bctx.getStore(), b = st && st.b; if (!b || b === 'main') return sql; const s = 't_' + b; let h = 0; for (const c of s) h = (h * 31 + c.charCodeAt(0)) | 0;
  return sql.replace(/\bpos_(docs|img|media|inv|sig|sessions|esl|audit|seq|push|pushsub|appr|scan|timg|shop|val|termtx|term)\b/g, s + '.pos_$1').replace('pg_advisory_xact_lock(7171)', 'pg_advisory_xact_lock(7171, ' + h + ')'); };
const pool = { query: (sql, args) => rawPool.query(rwSql(sql), args), connect: async () => { const c = await rawPool.connect(); return { query: (s, a) => c.query(rwSql(s), a), release: () => c.release() }; } };
const LEGACY = 'main';
const biz = () => (bctx.getStore() || {}).b || LEGACY;
const devOf = () => (bctx.getStore() || {}).dev || null;
const schemaOf = b => b === LEGACY ? null : 't_' + b;
const bq = (sep = '?') => biz() === LEGACY ? '' : sep + 'b=' + biz();
class TMap extends Map { // a Map whose keys are kept apart per business
  k(x) { return String(x).includes('\u0001') ? x : biz() + '\u0001' + x; }
  get(x) { return super.get(this.k(x)); } set(x, v) { return super.set(this.k(x), v); } has(x) { return super.has(this.k(x)); } delete(x) { return super.delete(this.k(x)); }
}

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
const DOC_ID = /^pos_(g|cust|gc|cpn|mkt|L_[A-Za-z0-9_-]{1,40}|S_[A-Za-z0-9_-]{1,40}_\d{4}-\d{2}-\d{2}|T_\d{4}-\d{2}-\d{2}|K_\d{4}-\d{2}-\d{2}|lot|tasks|valh|auto|Q_\d{4}-\d{2}-\d{2})$/;
let rcptHits = [];
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const clone = o => JSON.parse(JSON.stringify(o));
const oldHash = (pin, salt) => crypto.createHash('sha256').update(salt + ':' + pin).digest('hex'); // before Dec 2026
// PINs are short, so they are stored with scrypt, which makes guessing from a stolen database slow.
const hashPin = (pin, salt) => 's2$' + crypto.scryptSync(String(pin), 'billbex:' + salt, 32, { N: 16384, r: 8, p: 1 }).toString('hex');
const same = (a, b) => typeof a === 'string' && typeof b === 'string' && a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const pinMatches = (u, pin) => !!(u && u.h && u.s) && (u.h.startsWith('s2$') ? same(hashPin(pin, u.s), u.h) : same(oldHash(pin, u.s), u.h));
const okPin = p => typeof p === 'string' && /^\d{4,8}$/.test(p); // sign-in still accepts older 4-digit PINs
const okNewPin = p => typeof p === 'string' && /^\d{5,8}$/.test(p); // new and changed employee PINs: 5 to 8 digits
// Sign-in is by PIN alone (no name), so every PIN must belong to one person. Same check as pinMatches, but off the main thread.
const scryptA = (pin, salt) => new Promise((ok, no) => crypto.scrypt(String(pin), 'billbex:' + salt, 32, { N: 16384, r: 8, p: 1 }, (e, k) => e ? no(e) : ok('s2$' + k.toString('hex'))));
async function pinOwners(us, pin, skip) {
  const list = us.filter(u => u && u !== skip && u.h && u.s);
  const hits = await Promise.all(list.map(async u => u.h.startsWith('s2$') ? same(await scryptA(pin, u.s), u.h) : same(oldHash(pin, u.s), u.h)));
  return list.filter((u, i) => hits[i]);
}
const okAdminPin = p => typeof p === 'string' && /^\d{6,8}$/.test(p); // admins can do everything, so they need 6 to 8 digits
const setPin = (u, pin) => { u.s = newSalt(); u.h = hashPin(pin, u.s); u.pl = pin.length; };
const newSalt = () => crypto.randomBytes(16).toString('hex');
const tokHash = t => crypto.createHash('sha256').update(t).digest('hex'); // sessions are stored hashed

// ---------- database ----------
// pictures and videos for the customer display slides
const MEDIA_SQL = `CREATE TABLE IF NOT EXISTS pos_media (id text PRIMARY KEY, mime text NOT NULL, data bytea NOT NULL, at bigint NOT NULL)`;
// saves already applied (see POST /api/push), kept 60 days
const PUSH_SQL = `CREATE TABLE IF NOT EXISTS pos_push (bid text PRIMARY KEY, at bigint NOT NULL)`, pushReady = new Set();
async function initDb() {
  await pool.query(`CREATE TABLE IF NOT EXISTS pos_docs (id text PRIMARY KEY, data jsonb NOT NULL, seq bigint NOT NULL)`);
  await pool.query(`CREATE SEQUENCE IF NOT EXISTS pos_seq`);
  await pool.query(`CREATE TABLE IF NOT EXISTS pos_img (id integer PRIMARY KEY, mime text NOT NULL, data bytea NOT NULL, ver text NOT NULL)`);
  await pool.query(MEDIA_SQL);
  await pool.query(PUSH_SQL); pushReady.add(LEGACY);
  await pool.query(`DELETE FROM pos_push WHERE at < $1`, [Date.now() - 60 * 864e5]);
  await pool.query(`CREATE TABLE IF NOT EXISTS pos_inv (id text PRIMARY KEY, name text NOT NULL, pages integer NOT NULL, at bigint NOT NULL, data bytea NOT NULL)`);
  await pool.query(`CREATE TABLE IF NOT EXISTS pos_sig (id text PRIMARY KEY, name text NOT NULL, data text NOT NULL, at bigint NOT NULL)`);
  await pool.query(`CREATE TABLE IF NOT EXISTS pos_sessions (token text PRIMARY KEY, name text NOT NULL, exp bigint NOT NULL)`);
  for (const c of ['dev text', 'kind text', 'at bigint', 'ua text']) await pool.query(`ALTER TABLE pos_sessions ADD COLUMN IF NOT EXISTS ${c}`); // which till, PIN or email, when, which browser
  await pool.query(`DELETE FROM pos_sessions WHERE exp < $1 OR length(token) <> 64`, [Date.now()]); // drop expired and old unhashed sessions
  await pool.query(`CREATE TABLE IF NOT EXISTS pos_esl (loc text PRIMARY KEY, brand text NOT NULL, cfg text NOT NULL, sent jsonb NOT NULL DEFAULT '{}', last jsonb)`);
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
  d.users = (data.users || []).map(u => ({ n: u.n, role: u.role, h: !!u.h, ...(u.role === 'admin' && u.ac ? { ac: 1 } : u.role === 'admin' && u.h && !(u.pl >= 6) ? { wk: 1 } : {}), ...(u.dup ? { dup: 1 } : {}), ...(u.h && u.role !== 'admin' && u.pl && u.pl < 5 ? { sh: 1 } : {}) }));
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
  if (data && id === 'pos_auto' && who.role !== 'admin') return {}; // smart task notes and weekly summaries are for admins
  if (data && id === 'pos_prn' && who.role !== 'admin') return {}; // cloud printer keys
  if (data && (id === 'pos_acct' || id === 'pos_rptlog')) return {}; // accounting tokens stay on the server
  if (data && id.startsWith('pos_T_') && who.role !== 'admin') return { ...data, sh: Object.fromEntries(Object.entries(data.sh || {}).filter(([k, v]) => v && v.by === who.n)) };
  if (!data || !hideCost(who, g)) return data;
  if (id === 'pos_g') return { ...data, products: noCost(data.products), rcv: (data.rcv || []).map(r => isObj(r) ? { ...r, lines: noCost(r.lines) } : r) };
  if (id.startsWith('pos_S_')) return { ...data, sales: Object.fromEntries(Object.entries(isObj(data.sales) ? data.sales : {}).map(([k, s]) => [k, isObj(s) ? { ...s, lines: noCost(s.lines) } : s])) };
  if (id.startsWith('pos_L_')) return { ...data, pos: (data.pos || []).map(o => isObj(o) ? { ...o, lines: noCost(o.lines) } : o), adj: Object.fromEntries(Object.entries(isObj(data.adj) ? data.adj : {}).map(([k, a]) => [k, isObj(a) ? { ...a, lines: noCost(a.lines) } : a])) };
  return data;
}
// Employees ticked "Can receive stock" may send deliveries for approval (quantities only). They go into
// pos_g.rcvq, keyed by id. Employees can only add new entries; they cannot change, remove or approve them,
// and they cannot add stock this way. An admin approves (adds the stock) or rejects each one.
function empRcv(who, cur, q) {
  if (!(rsHas(cur, 'rc', who.n) || rsHas(cur, 'ed', who.n)) || !isObj(q)) return null; // "Add and edit items": starting stock for new items, approved by an admin
  const old = isObj(cur.rcvq) ? cur.rcvq : {}, add = {};
  if (Object.keys(old).length >= 200) return null;
  for (const k of Object.keys(q).slice(0, 20)) {
    const r = q[k];
    if (!/^[a-z0-9]{4,24}$/.test(k) || k in old || !isObj(r)) continue;
    const lines = (Array.isArray(r.lines) ? r.lines : []).slice(0, 500).filter(l => isObj(l) && Number.isInteger(l.id) && Number.isInteger(l.qty) && l.qty > 0 && l.qty < 1e6).map(l => ({ id: l.id, qty: l.qty, ...(/^\d{4}-\d{2}-\d{2}$/.test(l.ex || '') ? { ex: l.ex } : {}) }));
    const inv = isObj(r.inv) && /^[a-f0-9]{24}$/.test(String(r.inv.id)) ? { id: r.inv.id, pg: Math.max(0, Math.min(500, parseInt(r.inv.pg) || 0)) } : null;
    if (lines.length) add[k] = { at: Date.now(), loc: String(r.loc || '').slice(0, 60), by: who.n, lines, ...(inv ? { inv } : {}), ...(r.nw ? { nw: 1 } : {}) };
  }
  return Object.keys(add).length ? add : null;
}
// Employees ticked "Order stock" (pos_g.rset.or) ask for stock from the Register (pos_g.orq): items and quantities only,
// no costs. An admin approves it (it goes onto that store's draft purchase orders) or rejects it.
function empOrq(who, cur, q) {
  if (!rsHas(cur, 'or', who.n) || !isObj(q)) return null;
  const old = isObj(cur.orq) ? cur.orq : {}, add = {};
  if (Object.keys(old).length >= 200) return null;
  for (const k of Object.keys(q).slice(0, 10)) {
    const r = q[k];
    if (!/^[a-z0-9]{4,24}$/.test(k) || k in old || !isObj(r)) continue;
    const lines = (Array.isArray(r.lines) ? r.lines : []).slice(0, 300).filter(l => isObj(l) && Number.isInteger(l.id) && Number.isInteger(l.qty) && l.qty > 0 && l.qty < 1e5).map(l => ({ id: l.id, qty: l.qty }));
    if (lines.length) add[k] = { at: Date.now(), loc: String(r.loc || '').slice(0, 60), by: who.n, lines, ...(r.note ? { note: String(r.note).slice(0, 300) } : {}) };
  }
  return Object.keys(add).length ? add : null;
}
// Employees ask to move stock between stores (pos_g.xfq); an admin approves it before any stock moves.
function empXfer(who, cur, q) {
  if (!isObj(q)) return null;
  const old = isObj(cur && cur.xfq) ? cur.xfq : {}, add = {};
  if (Object.keys(old).length >= 200) return null;
  for (const k of Object.keys(q).slice(0, 10)) {
    const r = q[k];
    if (!/^[a-z0-9]{4,24}$/.test(k) || k in old || !isObj(r) || !Number.isInteger(r.id) || !Number.isInteger(r.q) || r.q <= 0 || r.q >= 1e6) continue;
    const from = String(r.from || '').slice(0, 60), to = String(r.to || '').slice(0, 60);
    if (from && to && from !== to) add[k] = { at: Date.now(), by: who.n, id: r.id, from, to, q: r.q };
  }
  return Object.keys(add).length ? add : null;
}
// Employees ticked "Add and edit items" (pos_g.rset.ed) may add items and change item details.
// They cannot delete items, change pictures, or touch stock (stock lives in pos_L_ and is not changed here).
// Unit costs: kept as they are unless the employee may also see costs. New items without a cost get 55% of price.
const ITEM_KEYS = ['name', 'cat', 'base', 'sup', 'tags', 'bc', 'pk', 'nt', 'nd', 'na', 'tx', 'ebt', 'web', 'ch', 'wp', 'desc', 'meta', 'vg', 'vn', 'min', 'sn', 'bu', 'vs', 'dc', 'mp', 'mps'];
function empItems(who, cur, list) {
  if (!rsHas(cur, 'ed', who.n) || !Array.isArray(list)) return null;
  const old = (Array.isArray(cur.products) ? cur.products : []).filter(isObj), byId = new Map(old.map(p => [p.id, p])), costOk = rsHas(cur, 'cs', who.n);
  const inc = new Map(list.filter(p => isObj(p) && Number.isInteger(p.id) && p.id > 0).map(p => [p.id, p]));
  const fields = p => { const o = {}; for (const k of ITEM_KEYS) if (k in p) o[k] = p[k]; if (!(Number(o.base) >= 0)) delete o.base; return o; };
  const out = old.map(p => { const n = inc.get(p.id); if (!n) return p; // employees cannot delete items
    const o = { ...p }; for (const k of ITEM_KEYS) { if (k in n) o[k] = n[k]; else delete o[k]; }
    if (!(Number(o.base) >= 0)) o.base = p.base;
    if (costOk && Number(n.cost) >= 0) o.cost = Number(n.cost);
    return o; });
  let added = 0;
  for (const [id, n] of inc) {
    if (byId.has(id) || ++added > 50 || typeof n.name !== 'string' || !n.name.trim() || !(Number(n.base) >= 0)) continue;
    out.push({ id, ...fields(n), cost: costOk && Number(n.cost) >= 0 ? Number(n.cost) : Math.round(Number(n.base) * 55) / 100, img: null });
  }
  return out;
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
function empShift(who, id, cur, sh, g) {
  if (!isObj(sh)) return {};
  const old = cur && isObj(cur.sh) ? cur.sh : {}, out = {}, now = Date.now(), day = Date.parse(id.slice(6) + 'T12:00:00Z');
  for (const k of Object.keys(sh).slice(0, 10)) {
    const v = sh[k], o = old[k];
    if (!isObj(v)) continue;
    if (!o) { // clock in
      if (!KEY.test(k) || !(Math.abs(day - now) < 2.5 * 864e5)) continue;
      if (Object.values(old).some(x => x && x.by === who.n && (!x.out || !x.sig))) continue; // already in, or last shift not signed
      const loc = String(v.loc || '').slice(0, 60), geo = geoCheck(g, loc, v.g);
      if (geo === false) continue; // this store asks phones to be at the store to clock in
      out[k] = { by: who.n, loc, in: now, ...(geo ? { g: geo } : {}) };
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

// Clock in by location: a store's geo = {lat, lng, r: metres, m: 'flag' | 'block'}. The phone sends where it is; the server works out
// the distance itself. Tills at the store (with the card machine or receipt printer set up) don't need it. Returns the location to keep on the shift, null, or false (not allowed).
function geoDist(a, b) { const R = 6371e3, t = x => x * Math.PI / 180, dl = t(b.lat - a.lat), dn = t(b.lng - a.lng), h = Math.sin(dl / 2) ** 2 + Math.cos(t(a.lat)) * Math.cos(t(b.lat)) * Math.sin(dn / 2) ** 2; return 2 * R * Math.asin(Math.sqrt(h)); }
function geoCheck(g, loc, v) {
  const l = (g && Array.isArray(g.locs) ? g.locs : []).find(x => isObj(x) && x.id === loc), G = l && isObj(l.geo) ? l.geo : null;
  if (!G || (G.m !== 'flag' && G.m !== 'block') || !Number.isFinite(Number(G.lat)) || !Number.isFinite(Number(G.lng))) return null;
  const st = bctx.getStore() || {}, hw = st.dev ? hwRead(st.dev.hw) : null; // a till at this store: it has the card machine or receipt printer set up
  if (st.dev && st.dev.loc === loc && hw && ((isObj(hw.pax) && (hw.pax.on || hw.pax.ip)) || (isObj(hw.prn) && hw.prn.on))) return null;
  const p = isObj(v) ? { lat: Number(v.lat), lng: Number(v.lng), acc: Math.max(0, Math.min(5000, Number(v.acc) || 0)) } : null;
  if (!p || !Number.isFinite(p.lat) || !Number.isFinite(p.lng) || Math.abs(p.lat) > 90 || Math.abs(p.lng) > 180) return G.m === 'block' ? false : { ok: 0, err: 1 };
  const d = Math.round(geoDist(p, { lat: Number(G.lat), lng: Number(G.lng) })), ok = d <= (Number(G.r) || 150) + Math.min(p.acc, 100) ? 1 : 0;
  if (!ok && G.m === 'block') return false;
  return { d, acc: Math.round(p.acc), ok };
}

// Every text value written to the database loses '<', '>' and control characters, so stored text can never
// turn into code on a screen. Item descriptions for the online shop (desc) may keep simple formatting.
function clean(v, k, depth = 0) {
  if (depth > 12) return null;
  if (typeof v === 'string') return k === 'desc' ? v.slice(0, 20000) : (k === 'logo' || k === 'd') && /^(data:image\/png;base64,)?[A-Za-z0-9+/=]+$/.test(v) ? v.slice(0, 200000) : v.replace(/[<>\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').slice(0, 5000);
  // Big catalogs: the item list and the per-store stock and price maps may hold up to 50,000 items; other lists stay capped at 5,000.
  if (Array.isArray(v)) return v.slice(0, k === 'products' ? 50000 : 5000).map(x => clean(x, k, depth + 1));
  if (isObj(v)) { const o = {}; for (const key of Object.keys(v).slice(0, k === 'stock' || k === 'price' ? 50000 : 20000)) o[key] = clean(v[key], key, depth + 1); return o; }
  return typeof v === 'number' ? (Number.isFinite(v) ? v : 0) : v;
}
// Employees may update loyalty customers only with sane numbers: points 0 to 1 million, visits and spend never going down.
function empCust(cur, merge, canEd) { // canEd: the employee may change saved name, email and birthday
  const out = {}, old = isObj(cur) ? cur : {};
  if (!isObj(merge)) return out;
  for (const k of Object.keys(merge).slice(0, 50)) {
    const v = merge[k], o = isObj(old[k]) ? old[k] : {};
    if (!/^[0-9A-Za-z%+()\-\s.]{3,60}$/.test(k) || !isObj(v)) continue;
    const n = x => Number.isFinite(x) ? x : 0, pts = 'pts' in v ? n(v.pts) : n(o.pts), spent = 'spent' in v ? n(v.spent) : n(o.spent), visits = 'visits' in v ? n(v.visits) : n(o.visits);
    if (pts < 0 || pts > 1e6 || spent < n(o.spent) - .01 || visits < n(o.visits) || visits > n(o.visits) + 5 || spent > n(o.spent) + 1e5) continue;
    const prof = {};
    for (const f of ['nm', 'em', 'dob', 'src']) if (typeof v[f] === 'string' && (canEd || f === 'src' || !(typeof o[f] === 'string' && o[f]))) prof[f] = v[f].slice(0, 120);
    if (Number.isFinite(v.last)) prof.last = v.last;
    if (typeof v.ref === 'string' && !o.ref && /^[0-9A-Za-z%+()\-\s.]{3,60}$/.test(v.ref)) prof.ref = v.ref;
    if (v.refOk === 1 || v.refOk === 0) prof.refOk = v.refOk;
    if (Number.isInteger(v.refN) && v.refN >= n(o.refN) && v.refN <= n(o.refN) + 3) prof.refN = v.refN;
    if (typeof v.mc === 'string' && !o.mc && /^[A-Z0-9]{6,12}$/.test(v.mc)) prof.mc = v.mc;
    for (const ch of ['sms', 'eml']) if (isObj(v[ch])) prof[ch] = v[ch];
    out[k] = { pts, spent, visits, ...prof };
  }
  return out;
}

// Points, spending and visits arrive as changes (inc.cust[key] = {pts, spent, visits}) so tills never overwrite each other.
function empCustInc(m) {
  const out = {};
  if (!isObj(m)) return out;
  for (const k of Object.keys(m).slice(0, 50)) {
    const v = m[k]; if (!/^[0-9A-Za-z%+()\-\s.]{3,60}$/.test(k) || !isObj(v)) continue;
    const p = Number(v.pts) || 0, sp = Number(v.spent) || 0, vi = Number(v.visits) || 0, o = {};
    if (p && Number.isFinite(p) && p >= -1e6 && p <= 1e4) o.pts = Math.round(p);
    if (sp && Number.isFinite(sp) && sp > 0 && sp <= 1e5) o.spent = Math.round(sp * 100) / 100;
    if (vi && Number.isInteger(vi) && vi > 0 && vi <= 5) o.visits = vi;
    const hb = Number(v.hab) || 0; if (hb && Number.isFinite(hb) && hb >= -1e4 && hb <= 5000) o.hab = Math.round(hb * 100) / 100; // account charges and payments
    if (isObj(v.pc)) { const pc = {}; for (const id of Object.keys(v.pc).slice(0, 10)) { const d = Number(v.pc[id]); if (/^[0-9a-z]{1,20}$/i.test(id) && Number.isInteger(d) && d >= -200 && d <= 50 && d) pc[id] = d; } if (Object.keys(pc).length) o.pc = pc; }
    for (const f of ['ys', 'sv']) if (isObj(v[f])) { const m = {}; for (const y of Object.keys(v[f]).slice(0, 3)) { const d = Number(v[f][y]); if (/^20\d\d$/.test(y) && Number.isFinite(d) && d && d >= -1e5 && d <= 1e5) m[y] = Math.round(d * 100) / 100; } if (Object.keys(m).length) o[f] = m; }
    if (Object.keys(o).length) out[k] = o;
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

// Lottery packs (pos_lot.books). Employees may receive a pack (new, in the safe), activate it into a bin, move it, or mark it sold out.
// Games, settings and returns are for admins only.
function empLot(who, cur, m) {
  const out = {}, old = isObj(cur && cur.books) ? cur.books : {}, games = isObj(cur && cur.games) ? cur.games : {};
  if (!isObj(m) || !isObj(m.books)) return {};
  const str = (v, n) => String(v ?? '').slice(0, n), now = Date.now();
  for (const k of Object.keys(m.books).slice(0, 60)) {
    const v = m.books[k], o = old[k];
    if (!/^[a-z0-9]{4,24}$/i.test(k) || !isObj(v)) continue;
    if (!o) { // receive: a new pack of a game that is already set up
      const g = str(v.g, 12), pk = str(v.pk, 16);
      if (v.st === 'in' && /^\d+$/.test(g) && /^\d+$/.test(pk) && games[g] && typeof v.loc === 'string')
        out[k] = { loc: str(v.loc, 40), g, pk, st: 'in', in: now, by: who.n };
      continue;
    }
    if (!isObj(o)) continue;
    if (o.st === 'in' && v.st === 'act') { const s0 = Number(v.s0); if (Number.isInteger(s0) && s0 >= 0 && s0 <= 1000) out[k] = { ...o, st: 'act', bin: str(v.bin, 6), act: now, s0, aby: who.n }; }
    else if (o.st === 'act' && v.st === 'out') out[k] = { ...o, st: 'out', out: now, oby: who.n };
    else if (o.st === 'act' && (v.st === undefined || v.st === 'act') && v.bin !== undefined && String(v.bin) !== String(o.bin)) out[k] = { ...o, bin: str(v.bin, 6) };
  }
  return Object.keys(out).length ? { books: out } : {};
}
// Lottery counts (pos_Q_<day>.c): employees add new counts, in their own name, and can't change old ones
function empLotCount(who, cur, c) {
  const out = {}, ex = isObj(cur && cur.c) ? cur.c : {};
  if (!isObj(c)) return out;
  for (const k of Object.keys(c).slice(0, 10)) {
    const v = c[k];
    if (k in ex || !/^[a-z0-9]{4,24}$/i.test(k) || !isObj(v) || !isObj(v.t) || typeof v.loc !== 'string') continue;
    const t = {};
    for (const [id, x] of Object.entries(v.t).slice(0, 300)) if (/^[a-z0-9]{4,24}$/i.test(id) && (x === 'end' || (Number.isInteger(x) && x >= -1 && x <= 1000))) t[id] = x;
    const n = x => (x == null || !Number.isFinite(Number(x)) ? undefined : Math.round(Number(x) * 100) / 100);
    out[k] = { loc: String(v.loc).slice(0, 40), at: Date.now(), by: who.n, t, ...(n(v.os) != null ? { os: n(v.os) } : {}), ...(n(v.oc) != null ? { oc: n(v.oc) } : {}), ...(typeof v.note === 'string' && v.note ? { note: v.note.slice(0, 120) } : {}) };
  }
  return out;
}

// Staff tasks (pos_tasks.t): employees can only mark a task theirs to do as done (with a photo id and a note), for its current period
// what an employee may send back with a task Bill Bex made: counted numbers, cooler temperatures, ticked checklist items
function taskData(t, x) {
  const o = {};
  if ((t.g === 'cnt' || t.g === 'rc') && Array.isArray(t.it) && isObj(x.cnt)) { const c = {}; for (const id of t.it) { const n = x.cnt[id]; if (Number.isInteger(n) && n >= 0 && n <= 99999) c[id] = n; } if (Object.keys(c).length) o.cnt = c; }
  if (t.g === 'tmp' && Array.isArray(t.cool) && Array.isArray(x.tmp)) o.tmp = t.cool.map((_, i) => { const v = Number(x.tmp[i]); return Number.isFinite(v) && v > -40 && v < 120 ? Math.round(v * 10) / 10 : null; });
  if (Array.isArray(t.cl) && Number.isInteger(x.cl)) o.cl = Math.max(0, Math.min(t.cl.length, x.cl));
  return o;
}
function empTasks(who, cur, m) {
  const old = isObj(cur && cur.t) ? cur.t : {}, out = {};
  if (!isObj(m) || !isObj(m.t)) return {};
  for (const k of Object.keys(m.t).slice(0, 20)) {
    const t = old[k], v = m.t[k];
    if (!isObj(t) || !isObj(v) || !isObj(v.log) || t.off || (t.who && t.who !== who.n) || (t.not && t.not === who.n)) continue; // a recount is done by someone else
    for (const per of Object.keys(v.log).slice(0, 3)) {
      const x = v.log[per], o = isObj(t.log) && isObj(t.log[per]) ? t.log[per] : null;
      if (!/^(\d{4}-\d{2}-\d{2}|once)$/.test(per) || !isObj(x) || x.st !== 'done' || (o && o.st !== 'redo')) continue;
      if (t.ph && !(typeof x.img === 'string' && /^[a-f0-9]{20}$/.test(x.img))) continue; // the photo must have been uploaded
      (out[k] = out[k] || { log: {} }).log[per] = { by: who.n, at: Date.now(), st: 'done', ...(typeof x.img === 'string' && /^[a-f0-9]{20}$/.test(x.img) ? { img: x.img } : {}), ...(typeof x.note === 'string' && x.note ? { note: x.note.slice(0, 160) } : {}), ...taskData(t, x) };
    }
  }
  return Object.keys(out).length ? { t: out } : {};
}

// What each role may change. Admins: everything except staff/PINs (those use /api/users).
// Employees: put orders on hold, record new sales, customer points, stock going down/up from sales, drawer counts.
function allowed(who, id, cur, op, g) { // g: pos_g, for employees' settings
  const role = who.role;
  const merge = isObj(op.merge) ? clean({ ...op.merge }) : {}, inc = isObj(op.inc) ? op.inc : {};
  if (id === 'pos_g') delete merge.users;
  if (id === 'pos_mkt') return { merge: {}, inc: {} }; // written by the server only
  if (id === 'pos_cust' && isObj(merge.cust)) guardConsent(merge.cust);
  if (role === 'admin') return { merge, inc };
  if (id === 'pos_g') {
    const m = pick(merge, ['held']), q = empRcv(who, cur, merge.rcvq);
    if (q) m.rcvq = q;
    const items = 'products' in merge ? empItems(who, cur || {}, merge.products) : null;
    if (items) m.products = items;
    if (items && isObj(merge.sup)) { const old = isObj(cur && cur.sup) ? cur.sup : {}, add = {}; for (const k of Object.keys(merge.sup).slice(0, 20)) if (!(k in old) && k.trim()) add[k] = {}; if (Object.keys(add).length) m.sup = add; } // new suppliers only
    const c = empCnt(who, cur, merge.cntq);
    if (c) m.cntq = c;
    const x = empXfer(who, cur, merge.xfq);
    if (x) m.xfq = x;
    const o = empOrq(who, cur, merge.orq);
    if (o) m.orq = o;
    return { merge: m, inc: {} };
  }
  if (id === 'pos_cust') { const ic = empCustInc(inc.cust); if (!(g && g.haOn && rsHas(g, 'ha', who.n))) for (const k in ic) { delete ic[k].hab; if (!Object.keys(ic[k]).length) delete ic[k]; } // account charges: only staff an admin allows
    return { merge: { cust: empCust(cur && cur.cust, merge.cust, rsHas(g, 'ce', who.n)) }, inc: { cust: ic } }; }
  if (id === 'pos_cpn') return { merge: { c: empCpn(cur && cur.c, merge.c) }, inc: {} };
  if (id === 'pos_gc') return { merge: { cards: empGc(cur && cur.cards, merge.cards) }, inc: {} };
  if (id.startsWith('pos_L_')) return { merge: pick(merge, rsHas(g, 'ed', who.n) ? ['dl', 'price'] : ['dl']), inc: pick(inc, ['stock']) };
  if (id.startsWith('pos_T_')) return { merge: { sh: empShift(who, id, cur, merge.sh, g) }, inc: {} };
  if (id === 'pos_lot') return { merge: empLot(who, cur, merge), inc: {} };
  if (id === 'pos_tasks') return { merge: empTasks(who, cur, merge), inc: {} };
  if (id.startsWith('pos_Q_')) return { merge: { c: empLotCount(who, cur, merge.c) }, inc: {} };
  if (id.startsWith('pos_S_')) {
    const s = isObj(merge.sales) ? merge.sales : {}, ex = (cur && cur.sales) || {}, ok = {};
    for (const k in s) {
      if (!(k in ex) && isObj(s[k])) ok[k] = s[k]; // new sales only: no editing or refunding
      else if (isObj(s[k]) && isObj(ex[k]) && who.g && who.g.has(Number(ex[k].no)) && Array.isArray(s[k].returns)) { // ...except one return a manager approved
        const old = Array.isArray(ex[k].returns) ? ex[k].returns : [], r = s[k].returns[old.length], gr = who.g.get(Number(ex[k].no));
        if (s[k].returns.length !== old.length + 1 || !isObj(r) || !Array.isArray(r.lines)) continue;
        const left = new Map(); (Array.isArray(ex[k].lines) ? ex[k].lines : []).forEach(l => { if (isObj(l) && !l.gc) left.set(l.id, (left.get(l.id) || 0) + (Number(l.qty) || 0)); });
        old.forEach(x => (isObj(x) && Array.isArray(x.lines) ? x.lines : []).forEach(l => left.set(l.id, (left.get(l.id) || 0) - (Number(l.qty) || 0))));
        if (!r.lines.every(l => isObj(l) && Number.isInteger(Number(l.qty)) && l.qty > 0 && l.qty <= (left.get(l.id) || 0))) continue;
        ok[k] = { returns: [...old, { ...r, by: who.n, ap: gr.ap, at: Date.now() }] }; who.gUsed.add(gr.id);
        if (r.restock) { const loc = id.slice(6, -11), b = who.back[loc] = who.back[loc] || {}; r.lines.forEach(l => { b[l.id] = (b[l.id] || 0) + Number(l.qty); }); }
      }
    }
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

// ---------- Electronic shelf labels (ESL) ----------
// One standard item format for every brand, and a small translator per brand that turns it into that brand's API.
// Standard item: { id, sku, barcode, name, price (dollars, number), category, taxExempt, ebt }
// Label-system passwords and keys are encrypted in the database and never sent to any browser.
const SECRET_KEY = crypto.createHash('sha256').update(process.env.SECRET_KEY || process.env.DATABASE_URL || 'billbex').digest();
const seal = o => { const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', SECRET_KEY, iv); const e = Buffer.concat([c.update(JSON.stringify(o)), c.final()]); return Buffer.concat([iv, c.getAuthTag(), e]).toString('base64'); };
const unseal = s => { try { const b = Buffer.from(String(s), 'base64'), d = crypto.createDecipheriv('aes-256-gcm', SECRET_KEY, b.subarray(0, 12)); d.setAuthTag(b.subarray(12, 28)); return JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString()); } catch (e) { return null; } };
// Only HTTPS addresses on the public internet: the server will not call into private networks (no SSRF).
const dns = require('dns').promises, net = require('net');
const privateIp = ip => { if (net.isIPv4(ip)) { const [a, b] = ip.split('.').map(Number); return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224; }
  const x = ip.toLowerCase(); return x === '::1' || x === '::' || x.startsWith('fc') || x.startsWith('fd') || x.startsWith('fe80') || x.startsWith('::ffff:') && privateIp(x.slice(7)); };
async function safeUrl(u) {
  let url; try { url = new URL(String(u)); } catch (e) { throw new Error('Enter a full web address starting with https://'); }
  if (process.env.ESL_ALLOW_LOCAL === '1' && process.env.NODE_ENV !== 'production' && /^https?:$/.test(url.protocol)) return url; // automated tests only; never set on Render
  if (url.protocol !== 'https:') throw new Error('The address must start with https:// so prices travel encrypted');
  const addrs = await dns.lookup(url.hostname, { all: true }).catch(() => { throw new Error('Cannot find ' + url.hostname); });
  if (!addrs.length || addrs.some(a => privateIp(a.address))) throw new Error('That address points to a private network, which is not allowed');
  return url;
}
async function eslFetch(u, opts = {}) {
  const url = await safeUrl(u), ctl = new AbortController(), t = setTimeout(() => ctl.abort(), 20000);
  try {
    const r = await fetch(url, { ...opts, redirect: 'error', signal: ctl.signal });
    const text = await r.text(); let j = null; try { j = JSON.parse(text); } catch (e) {}
    return { status: r.status, ok: r.ok, j, text: text.slice(0, 500) };
  } catch (e) { throw new Error(e.name === 'AbortError' ? 'The label system did not answer within 20 seconds' : 'Could not reach the label system: ' + (e.cause && e.cause.code || e.message)); }
  finally { clearTimeout(t); }
}
const chunks = (a, n) => { const o = []; for (let i = 0; i < a.length; i += n) o.push(a.slice(i, i + n)); return o; };

// Integration link (used for Hanshow, Minew and any other brand): Bill Bex POSTs the standard format as JSON,
// signed with HMAC-SHA256 so the receiver can prove it came from Bill Bex and was not changed on the way.
function hookPush(cfg, store, items, event = 'prices') {
  const body = JSON.stringify({ event, source: 'Bill Bex', store: { id: store.id, name: store.name }, sentAt: new Date().toISOString(), items }), ts = String(Math.floor(Date.now() / 1000));
  const sig = crypto.createHmac('sha256', cfg.secret || '').update(ts + '.' + body).digest('hex');
  return eslFetch(cfg.url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-BillBex-Timestamp': ts, 'X-BillBex-Signature': 'sha256=' + sig }, body }).then(r => { if (!r.ok) throw new Error('The integration link answered ' + r.status + (r.text ? ': ' + r.text.slice(0, 120) : '')); return r; });
}
const HOOK_FIELDS = [{ k: 'url', label: 'Integration link (https://…)', ph: 'https://' }, { k: 'secret', label: 'Signing secret (shared with your installer)', secret: 1 }];
const zkTokens = new Map(); // cache key -> {token, at}
async function zkLogin(cfg, fresh) {
  const key = cfg.server + '|' + cfg.account, c = zkTokens.get(key);
  if (!fresh && c && Date.now() - c.at < 6 * 864e5) return c.token;
  const base = cfg.server.replace(/\/+$/, '');
  const k = await eslFetch(base + '/zk/user/getErpPublicKey');
  if (!k.j || !k.j.success || !k.j.data) throw new Error('ZKONG did not give a login key (' + (k.j && k.j.message || k.status) + ')');
  const pem = '-----BEGIN PUBLIC KEY-----\n' + String(k.j.data).trim().match(/.{1,64}/g).join('\n') + '\n-----END PUBLIC KEY-----';
  const pw = crypto.publicEncrypt({ key: pem, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(cfg.password || '', 'utf8')).toString('base64');
  const r = await eslFetch(base + '/zk/user/login', { method: 'POST', headers: { 'Content-Type': 'application/json;charset=utf-8' }, body: JSON.stringify({ account: cfg.account, password: pw, loginType: 3 }) });
  if (!r.j || !r.j.success || !r.j.data || !r.j.data.token) throw new Error('ZKONG sign-in failed: ' + (r.j && r.j.message || r.status));
  zkTokens.set(key, { token: r.j.data.token, at: Date.now() });
  return r.j.data.token;
}
const ESL_BRANDS = {
  zkong: {
    label: 'ZKONG (direct)', direct: 1,
    note: 'Connects straight to your ZKONG cloud. Use the merchant admin account. Labels are matched to items by barcode.',
    fields: [{ k: 'server', label: 'ZKONG server', ph: 'https://esl-eu.zkong.com' }, { k: 'account', label: 'Account' }, { k: 'password', label: 'Password', secret: 1 },
      { k: 'merchantId', label: 'Merchant ID' }, { k: 'agencyId', label: 'Agency ID (if you have one)' }, { k: 'storeId', label: 'Store ID in ZKONG' }],
    need: ['server', 'account', 'password', 'merchantId', 'storeId'],
    async test(cfg) { await zkLogin(cfg, true); return 'Signed in to ZKONG'; },
    async push(cfg, store, items) {
      const base = cfg.server.replace(/\/+$/, '');
      for (const part of chunks(items, 200)) {
        const body = JSON.stringify({ merchantId: cfg.merchantId, agencyId: cfg.agencyId || '', storeId: cfg.storeId, unitName: 1,
          itemList: part.map(i => ({ barCode: i.barcode, itemTitle: i.name, price: i.price.toFixed(2), attrCategory: i.category || 'default', attrName: 'default', productCode: i.sku, productSku: i.sku })) });
        let r;
        for (let tryNo = 0; tryNo < 2; tryNo++) {
          r = await eslFetch(base + '/zk/item/batchImportItem', { method: 'POST', headers: { 'Content-Type': 'application/json;charset=utf-8', Authorization: await zkLogin(cfg, tryNo > 0) }, body });
          if (r.status !== 401) break;
        }
        if (!r.j || !r.j.success) throw new Error('ZKONG refused the update: ' + (r.j && r.j.message || r.status));
      }
    },
  },
  hanshow: { label: 'Hanshow (integration link)', note: 'Hanshow runs its own integration server. Give your Hanshow installer the link details below; Bill Bex sends signed price updates to it in the standard format. A direct Hanshow translator can be added once you have the Hanshow API document.', fields: HOOK_FIELDS, need: ['url', 'secret'], test: async cfg => { await hookPush(cfg, { id: 'test', name: 'Test' }, [], 'test'); return 'The integration link answered'; }, push: (cfg, store, items) => hookPush(cfg, store, items) },
  minew: { label: 'Minew (integration link)', note: 'Minew gives its API to customers on request. Until then, send prices through an integration link set up by your installer, or import the price file into the Minew cloud. A direct Minew translator can be added once you have the Minew API document.', fields: HOOK_FIELDS, need: ['url', 'secret'], test: async cfg => { await hookPush(cfg, { id: 'test', name: 'Test' }, [], 'test'); return 'The integration link answered'; }, push: (cfg, store, items) => hookPush(cfg, store, items) },
  webhook: { label: 'Other brand (integration link)', note: 'For any label system that accepts web updates. Bill Bex sends signed JSON price updates to the link.', fields: HOOK_FIELDS, need: ['url', 'secret'], test: async cfg => { await hookPush(cfg, { id: 'test', name: 'Test' }, [], 'test'); return 'The integration link answered'; }, push: (cfg, store, items) => hookPush(cfg, store, items) },
  file: { label: 'Price file only', note: 'No automatic sending. Download the price file (CSV) and import it into your label software.', fields: [], need: [] },
};
// What a store's labels should show, built from the saved data.
async function eslItems(loc) {
  const q = (s, a) => pool.query(s, a), g = (await getDoc(q, 'pos_g')) || {}, L = (await getDoc(q, 'pos_L_' + loc)) || {}, pr = L.price || {};
  return (g.products || []).filter(p => p && Number.isInteger(p.id)).map(p => {
    const price = Number(pr[p.id] ?? p.base) || 0, bc = (p.bc || []).find(Boolean);
    return { id: p.id, sku: 'BB-' + p.id, barcode: String(bc || 'BB-' + p.id), name: String(p.name || ''), price: Math.round(price * 100) / 100, category: String(p.cat || ''), taxExempt: !!p.tx, ebt: !!p.ebt };
  });
}
const itemHash = i => crypto.createHash('sha1').update(JSON.stringify([i.barcode, i.name, i.price, i.category, i.taxExempt, i.ebt])).digest('hex').slice(0, 16);
async function eslRow(loc) { const r = await pool.query('SELECT brand,cfg,sent,last FROM pos_esl WHERE loc=$1', [loc]); return r.rows[0] || null; }
const eslBusy = new TMap(), eslWant = new TMap();
// Send what changed since the last successful send (or everything when all = true). One run per store at a time.
async function eslSync(loc, all = false) {
  if (eslBusy.get(loc)) { eslWant.set(loc, eslWant.get(loc) || all); return eslBusy.get(loc); }
  const run = (async () => {
    const row = await eslRow(loc), b = row && ESL_BRANDS[row.brand];
    if (!b || !b.push) return { skipped: 1 };
    const cfg = unseal(row.cfg) || {}, g = (await getDoc((s, a) => pool.query(s, a), 'pos_g')) || {}, store = { id: loc, name: ((g.locs || []).find(l => l.id === loc) || {}).name || loc };
    const items = await eslItems(loc), sent = all ? {} : (row.sent || {}), changed = items.filter(i => sent[i.id] !== itemHash(i));
    let last;
    if (!changed.length) last = { at: Date.now(), ok: true, n: 0, msg: 'Everything was already up to date' };
    else try {
      await b.push(cfg, store, changed);
      const next = { ...(all ? {} : sent) }; changed.forEach(i => next[i.id] = itemHash(i));
      await pool.query('UPDATE pos_esl SET sent=$2 WHERE loc=$1', [loc, JSON.stringify(next)]);
      last = { at: Date.now(), ok: true, n: changed.length, msg: 'Sent ' + changed.length + ' item' + (changed.length > 1 ? 's' : '') };
    } catch (e) { last = { at: Date.now(), ok: false, n: changed.length, msg: String(e.message || e).slice(0, 300) }; await audit('esl-error', null, null, store.name + ': ' + last.msg); }
    await pool.query('UPDATE pos_esl SET last=$2 WHERE loc=$1', [loc, JSON.stringify(last)]);
    return last;
  })().finally(() => { eslBusy.delete(loc); if (eslWant.has(loc)) { const a = eslWant.get(loc); eslWant.delete(loc); setTimeout(() => eslSync(loc, a).catch(e => console.error('esl', e.message)), 1000); } });
  eslBusy.set(loc, run);
  return run;
}
// After prices change, send to the labels a few seconds later (changes are grouped).
const eslTimers = new TMap();
function eslSoon(locs) { for (const loc of locs) { clearTimeout(eslTimers.get(loc)); eslTimers.set(loc, setTimeout(() => { eslTimers.delete(loc); eslSync(loc).catch(e => console.error('esl', e.message)); }, 4000)); } }
async function eslAfterPush(ids) {
  try {
    const r = await pool.query('SELECT loc FROM pos_esl WHERE brand <> $1', ['file']);
    if (!r.rows.length) return;
    const all = ids.includes('pos_g'), locs = r.rows.map(x => x.loc).filter(l => all || ids.includes('pos_L_' + l));
    if (locs.length) eslSoon(locs);
  } catch (e) { console.error('esl', e.message); }
}
// Retry failed stores every 10 minutes.
setInterval(() => forEachBiz(async () => { try { const r = await pool.query('SELECT loc,last FROM pos_esl WHERE brand <> $1', ['file']); r.rows.filter(x => x.last && x.last.ok === false).forEach(x => eslSync(x.loc).catch(() => {})); } catch (e) {} }), 10 * 6e4).unref();
const csvCell = v => { const s = String(v ?? ''); return /[",\n]/.test(s) || /^[=+\-@]/.test(s) ? '"' + (/^[=+\-@]/.test(s) ? "'" : '') + s.replace(/"/g, '""') + '"' : s; }; // also stops spreadsheet formula tricks

// ---------- WooCommerce sync ----------
// Set WOO_URL (https://yourshop.com), WOO_KEY (ck_...), WOO_SECRET (cs_...) in Render > Environment.
// Optional WOO_LOC: which till location's stock/price to publish (default: the first location).
// Items ticked "Sell online" + "WooCommerce" are created/updated; unticked ones that were synced are set to draft.
// An item is matched to a Woo product whose SKU is POS-<id> or one of the item's barcodes.
const WOO = { url: (process.env.WOO_URL || '').replace(/\/+$/, ''), key: process.env.WOO_KEY || '', secret: process.env.WOO_SECRET || '' };
// Public address of this app, so WooCommerce can download product images. Render sets RENDER_EXTERNAL_URL itself.
const PUBLIC_URL = (process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || '').replace(/\/+$/, '');
const wooOn = () => !!(WOO.url && WOO.key && WOO.secret) && biz() === LEGACY; // WooCommerce keys in Render belong to the original business only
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
const wooSoon = () => { if (!wooOn() || biz() !== LEGACY) return; clearTimeout(wooTimer); wooTimer = setTimeout(() => wooSync().catch(e => console.error('woo', e)), 20000); };

// ---------- sessions & sign-in ----------
// ---------- sign-in protection ----------
// Wrong PINs: each name gets 5 tries, then a lock that doubles each time (1 min, 2, 4 ... up to 1 hour).
// Each network address gets 15 wrong PINs per 15 minutes (any names), then it is blocked for 30 minutes.
// Every address is limited to 600 requests a minute. All of this is in memory and resets on restart.
const tries = new TMap(), ipFails = new Map(), ipHits = new Map();
const ipOf = req => String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim().slice(0, 64);
setInterval(() => { const t = Date.now();
  for (const [k, v] of tries) if (v.until < t && v.at < t - 864e5) tries.delete(k);
  for (const [k, v] of ipFails) if (v.until < t && v.at < t - 15 * 6e4) ipFails.delete(k);
  for (const [k, v] of ipHits) if (v.at < t - 6e4) ipHits.delete(k); }, 6e4).unref();
function tooMany(req) { const ip = ipOf(req), t = Date.now(), h = ipHits.get(ip) || { at: t, n: 0 };
  if (t - h.at > 6e4) { h.at = t; h.n = 0 } h.n++; ipHits.set(ip, h); return h.n > 600; }
async function audit(kind, name, ip, info) { try { await pool.query('INSERT INTO pos_audit (at,kind,name,ip,info) VALUES ($1,$2,$3,$4,$5)', [Date.now(), kind, name ? String(name).slice(0, 60) : null, ip || null, info ? String(info).slice(0, 200) : null]); } catch (e) { console.error('audit', e.message); } }

// ---------- admin sign-in: email + password + authenticator app ----------
// Admins sign in with email and password, then a 6-digit code from an authenticator app
// (or a one-time backup code). Employees keep their PIN for the register.
// Stored on the admin's entry in pos_g.users (never sent to browsers, see publicDoc):
//   ac = account is on, em = email, ps/ph = password salt/hash, tk = sealed app secret,
//   tl = last code step used (a code works once), bk = hashed backup codes, pend = sealed setup in progress.
const QR = require('./qr');
const MAIL = { key: process.env.RESEND_API_KEY || '', from: process.env.MAIL_FROM || 'Bill Bex <onboarding@resend.dev>' };
const APP_URL = (process.env.APP_URL || PUBLIC_URL || 'https://billbex.com').replace(/\/+$/, '');
const mailOn = () => !!MAIL.key;
const okEmail = e => typeof e === 'string' && e.length <= 120 && /^[^\s@<>"']+@[^\s@<>"']+\.[a-z]{2,}$/i.test(e);
const okPassword = p => typeof p === 'string' && p.length >= 10 && p.length <= 128;
const hashPw = (pw, salt) => 'p1$' + crypto.scryptSync(String(pw), 'billbex-pw:' + salt, 32, { N: 16384, r: 8, p: 1 }).toString('hex');
const DUMMY_SALT = newSalt();
const pwMatches = (u, pw) => { const ok = !!(u && u.ph && u.ps) && same(hashPw(pw, u.ps), u.ph); if (!u || !u.ph) hashPw(pw, DUMMY_SALT); return ok; }; // same work either way
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const b32enc = buf => { let bits = '', out = ''; for (const b of buf) bits += b.toString(2).padStart(8, '0'); for (let i = 0; i < bits.length; i += 5) out += B32[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)]; return out; };
const b32dec = s => { let bits = ''; for (const c of String(s).toUpperCase().replace(/[^A-Z2-7]/g, '')) bits += B32.indexOf(c).toString(2).padStart(5, '0'); const out = []; for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2)); return Buffer.from(out); };
function totpAt(secret, step) {
  const c = Buffer.alloc(8); c.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac('sha1', b32dec(secret)).update(c).digest(), o = h[19] & 15;
  return String((((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1e6).padStart(6, '0');
}
// Returns the matching time step (so it can't be used twice), or 0.
function totpCheck(secret, code, last = 0) {
  code = String(code || '').replace(/\s/g, '');
  if (!secret || !/^\d{6}$/.test(code)) return 0;
  const now = Math.floor(Date.now() / 30000);
  for (const s of [now, now - 1, now + 1]) if (s > last && same(totpAt(secret, s), code)) return s;
  return 0;
}
const bkHash = c => crypto.createHash('sha256').update('bk:' + String(c).toLowerCase().replace(/[^a-z0-9]/g, '')).digest('hex');
const newBackupCodes = () => [...Array(8)].map(() => { const t = b32enc(crypto.randomBytes(5)).toLowerCase(); return t.slice(0, 4) + '-' + t.slice(4, 8); });
// Check an authenticator code or a backup code for admin u (changes u: marks the code used). Returns 'app', 'backup' or ''.
function secondStep(u, code) {
  const sec = (unseal(u.tk) || {}).s, step = totpCheck(sec, code, u.tl || 0);
  if (step) { u.tl = step; return 'app'; }
  const h = bkHash(code), i = (u.bk || []).findIndex(x => same(x, h));
  if (String(code || '').replace(/[^a-z0-9]/gi, '').length === 8 && i >= 0) { u.bk.splice(i, 1); return 'backup'; }
  return '';
}
const adminByEmail = (us, em) => us.find(u => u.role === 'admin' && u.ac && u.h && u.em === em);
// Short-lived steps between screens, kept in memory: password checked -> waiting for code; reset links.
const tickets = new TMap(), resets = new TMap();
setInterval(() => { const t = Date.now(); for (const m of [tickets, resets]) for (const [k, v] of m) if (v.exp < t) m.delete(k); }, 6e4).unref();
// Wrong password/code limits, shared with PIN sign-in: 5 per account then a growing lock, 15 per device per 15 minutes.
function gateCheck(key, ip, now = Date.now()) {
  const f = ipFails.get(ip); if (f && now < f.until) return 'Too many wrong tries from this device. Try again in ' + Math.ceil((f.until - now) / 6e4) + ' minutes.';
  const t = tries.get(key); if (t && now < t.until) { const w = Math.ceil((t.until - now) / 1000); return 'Too many wrong tries. Wait ' + (w > 90 ? Math.ceil(w / 60) + ' minutes.' : w + ' seconds.'); }
  return '';
}
async function gateFail(key, ip, kind, name) {
  const now = Date.now(), t = tries.get(key) || { n: 0, locks: 0, until: 0, at: now }, f = ipFails.get(ip) || { n: 0, at: now, until: 0 };
  t.n++; t.at = now;
  if (t.n >= 5) { t.n = 0; t.locks++; t.until = now + Math.min(36e5, 6e4 * Math.pow(2, t.locks - 1)); await audit('lock', name, ip, 'locked ' + Math.round((t.until - now) / 6e4) + ' min'); }
  tries.set(key, t);
  if (now - f.at > 15 * 6e4) { f.n = 0; f.at = now; } f.n++;
  if (f.n >= 15) { f.n = 0; f.until = now + 30 * 6e4; await audit('block', name, ip, 'device blocked 30 min'); }
  ipFails.set(ip, f);
  await audit(kind, name, ip);
}
// Sign-in with a PIN alone: Bill Bex finds whose PIN it is. Wrong PINs count per device (5, then a growing lock),
// plus the 15-per-15-minutes device block. A PIN two people share signs in neither and is flagged for an admin.
// u no longer shares a PIN: clear its flag, and the other person's too if only one is left in that group.
function undup(g, u) { if (!u.dup) return; const grp = u.dup, rest = g.users.filter(x => x !== u && x.dup === grp); delete u.dup; if (rest.length < 2) for (const x of rest) delete x.dup; }
const PIN_TAKEN = 'Someone else already has that PIN. Choose a different one.';
async function pinLogin(req, b) {
  const ip = ipOf(req), key = 'pin:' + ip, pin = String(b.pin || '');
  const wait = gateCheck(key, ip); if (wait) return [429, { error: wait }];
  const us = await users(), hit = okPin(pin) ? await pinOwners(us, pin) : [];
  if (!hit.length) { await gateFail(key, ip, 'fail', '(PIN only)'); return [401, { error: 'Wrong PIN' }]; }
  if (hit.length > 1) {
    const grp = crypto.randomBytes(4).toString('hex'), names = hit.map(u => u.n);
    await tx(async q => { const g = await getDoc(q, 'pos_g'); if (!g) return; for (const x of g.users || []) if (names.includes(x.n)) x.dup = grp; await putDoc(q, 'pos_g', g); });
    await audit('pin-shared', names.join(', '), ip);
    return [409, { error: 'This PIN is used by more than one person, so Bill Bex cannot tell who you are. Ask an admin to give you a new PIN.' }];
  }
  const u = hit[0];
  if (u.role === 'admin' && u.ac) return [403, { error: 'Admins sign in with email and password', email: 1 }];
  if (!onTill() && await pinOnlyNow()) return [403, { error: PIN_ONLY, till: 1 }];
  tries.delete(key);
  if (!u.h.startsWith('s2$')) await tx(async q => { const g = await getDoc(q, 'pos_g'), x = g && (g.users || []).find(y => y.n === u.n); if (x && pinMatches(x, pin)) { x.h = hashPin(pin, x.s); x.pl = pin.length; await putDoc(q, 'pos_g', g); } });
  await audit('login', u.n, ip, 'PIN');
  return { token: await newSession(u.n, req, 'pin'), me: { n: u.n, role: u.role } };
}
// Change one admin's entry inside a transaction. fn(u, g) returns an error text or a result object.
async function withAdmin(name, fn) {
  return tx(async q => {
    const g = await getDoc(q, 'pos_g'), u = g && (g.users || []).find(x => x.n === name && x.role === 'admin');
    if (!u) return { err: 'Admin not found' };
    const out = await fn(u, g, q);
    if (typeof out === 'string') return { err: out };
    await putDoc(q, 'pos_g', g);
    return out || {};
  });
}
async function sendMail(to, subject, text, html) {
  const c = new AbortController(), t = setTimeout(() => c.abort(), 15000);
  try {
    const r = await fetch('https://api.resend.com/emails', { method: 'POST', signal: c.signal, headers: { Authorization: 'Bearer ' + MAIL.key, 'Content-Type': 'application/json' }, body: JSON.stringify({ from: MAIL.from, to: [to], subject, text, html }) });
    if (!r.ok) throw new Error('Resend said ' + r.status + ': ' + (await r.text()).slice(0, 200));
  } finally { clearTimeout(t); }
}
const escH = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const forgotHits = new Map(); // per email and per device: 3 emails an hour
const AUTH_ROUTES = new Set(['/api/login-email', '/api/login-code', '/api/forgot', '/api/reset']);
async function newSession(name, req, kind) {
  const token = crypto.randomBytes(32).toString('hex'), st = bctx.getStore() || {}, ua = String((req && req.headers['user-agent']) || '').slice(0, 160);
  await pool.query('INSERT INTO pos_sessions (token,name,exp,dev,kind,at,ua) VALUES ($1,$2,$3,$4,$5,$6,$7)', [tokHash(token), name, Date.now() + SESSION_HOURS * 36e5, st.dev ? st.dev.id : null, kind || 'pin', Date.now(), ua]);
  return token;
}
// "Staff PINs work only on store tills" (pos_g.pinOnly): PIN sign-in needs a till linked to the business. Admins sign in with email anywhere.
const PIN_ONLY = "Staff PINs work only on this business's tills. This device isn't linked as a till. Admins can sign in with email.";
const pinOnlyNow = async () => { const g = await getDoc((s, a) => pool.query(s, a), 'pos_g'); return !!(g && g.pinOnly); };
const onTill = () => { const st = bctx.getStore() || {}; return !!st.dev; };
async function whoIs(req) {
  const m = /^Bearer ([a-f0-9]{64})$/.exec(req.headers.authorization || '');
  if (!m) return null;
  const r = await pool.query('SELECT name,exp,dev,kind FROM pos_sessions WHERE token=$1', [tokHash(m[1])]);
  if (!r.rows[0] || Number(r.rows[0].exp) < Date.now()) return null;
  const g = await getDoc((s, a) => pool.query(s, a), 'pos_g'), us = (g && Array.isArray(g.users)) ? g.users : [];
  if (g && g.pinOnly && r.rows[0].kind !== 'email' && r.rows[0].kind !== 'setup' && !r.rows[0].dev) return null; // a PIN sign-in from a device that isn't a till
  const u = us.find(x => x.n === r.rows[0].name && x.h);
  return u ? { n: u.n, role: u.role, token: tokHash(m[1]) } : null; // role is always read fresh
}

// ---------- http ----------
// Replies are compressed when the browser allows it: the till page is about 4x smaller and data loads much faster.
const zlib = require('zlib');
const wants = (res, enc) => new RegExp('\\b' + enc + '\\b').test(String((res.req && res.req.headers['accept-encoding']) || ''));
function send(res, code, body, headers = {}) {
  const isStr = typeof body === 'string';
  let out = Buffer.from(isStr ? body : JSON.stringify(body), 'utf8');
  const h = { 'Content-Type': isStr ? 'text/plain; charset=utf-8' : 'application/json', 'Cache-Control': 'no-store', ...headers };
  if (out.length > 1024 && wants(res, 'gzip')) { out = zlib.gzipSync(out, { level: 5 }); h['Content-Encoding'] = 'gzip'; h['Vary'] = 'Accept-Encoding'; }
  res.writeHead(code, h);
  res.end(out);
}
// The till and website pages are read and compressed once at start-up instead of on every visit.
const pageCache = {};
function sendPage(res, file) {
  let c = pageCache[file];
  if (!c) { const raw = fs.readFileSync(file); c = pageCache[file] = { raw, br: zlib.brotliCompressSync(raw, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 11 } }), gz: zlib.gzipSync(raw, { level: 9 }), tag: '"' + crypto.createHash('sha1').update(raw).digest('hex').slice(0, 20) + '"' }; }
  const h = { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache', 'ETag': c.tag, 'Vary': 'Accept-Encoding' };
  if (res.req && res.req.headers['if-none-match'] === c.tag) { res.writeHead(304, h); return res.end(); } // unchanged since last visit: nothing to download
  let body = c.raw;
  if (wants(res, 'br')) { body = c.br; h['Content-Encoding'] = 'br'; } else if (wants(res, 'gzip')) { body = c.gz; h['Content-Encoding'] = 'gzip'; }
  res.writeHead(200, h); res.end(body);
}
function readBody(req, limit = 8 * 1024 * 1024) {
  return new Promise((ok, bad) => {
    let n = 0; const chunks = [];
    req.on('data', c => { n += c.length; if (n > limit) { bad(Object.assign(new Error('Too large'), { code: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { ok(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch (e) { bad(Object.assign(new Error('Bad JSON'), { code: 400 })); } });
    req.on('error', bad);
  });
}

// ---------------- Cloud receipt printing (Star CloudPRNT, Epson Server Direct Print) ----------------
// A device makes a private printer key (pos_prn.keys). The till queues receipts for that key; the printer itself polls
// /cloudprnt (Star) or /epson-sdp (Epson) with ?k=key and prints them. Jobs live in memory for 10 minutes.
const PQ = new Map(); // biz|key -> [{id, at, png (base64), xml, kick}]
const pqKey = k => biz() + '|' + k;
const pqList = k => { const a = (PQ.get(pqKey(k)) || []).filter(j => Date.now() - j.at < 10 * 6e4); PQ.set(pqKey(k), a); return a; };
async function prnKeyOk(k) { if (!/^[A-Za-z0-9_-]{20,40}$/.test(String(k || ''))) return false; const d = (await getDoc((s, a) => pool.query(s, a), 'pos_prn')) || {}; return !!(isObj(d.keys) && d.keys[k]); }
async function cloudPrint(req, res, url) {
  const k = url.searchParams.get('k') || '';
  if (!(await prnKeyOk(k))) return send(res, 404, 'Unknown printer');
  const jobs = pqList(k), first = jobs[0];
  if (url.pathname === '/cloudprnt') { // Star CloudPRNT
    if (req.method === 'POST') { try { await new Promise((ok, bad) => { let n = 0; req.on('data', c => { n += c.length; if (n > 65536) req.destroy(); }); req.on('end', ok); req.on('error', bad); }); } catch (e) {}
      return send(res, 200, { jobReady: !!(first && first.png), mediaTypes: ['image/png'], ...(first ? { jobToken: first.id } : {}) }); }
    if (req.method === 'GET') { if (!first || !first.png) return send(res, 404, 'No job');
      res.writeHead(200, { 'Content-Type': 'image/png', 'X-Star-Cut': 'partial; feed=true', ...(first.kick ? { 'X-Star-CashDrawer': 'start' } : {}), 'Cache-Control': 'no-store' });
      return res.end(Buffer.from(first.png, 'base64')); }
    if (req.method === 'DELETE') { const t = url.searchParams.get('token'); PQ.set(pqKey(k), jobs.filter((j, i) => t ? j.id !== t : i > 0)); return send(res, 200, 'ok'); }
    return send(res, 405, 'Method not allowed');
  }
  // Epson Server Direct Print: form posts with ConnectionType GetRequest / SetResponse
  let form = '';
  if (req.method === 'POST') form = await new Promise(ok => { let n = 0; const ch = []; req.on('data', c => { n += c.length; if (n < 262144) ch.push(c); }); req.on('end', () => ok(Buffer.concat(ch).toString('utf8'))); req.on('error', () => ok('')); });
  const f = new URLSearchParams(form), ct = f.get('ConnectionType') || '';
  if (ct === 'SetResponse') { const m = /<printjobid>([^<]+)<\/printjobid>/.exec(f.get('ResponseFile') || ''); PQ.set(pqKey(k), jobs.filter((j, i) => m ? j.id !== m[1] : i > 0)); return send(res, 200, '', { 'Content-Type': 'text/plain' }); }
  const ej = jobs.find(j => j.xml);
  if (!ej) return send(res, 200, '', { 'Content-Type': 'text/xml; charset=utf-8' });
  return send(res, 200, '<?xml version="1.0" encoding="utf-8"?><PrintRequestInfo Version="2.00"><ePOSPrint><Parameter><devid>local_printer</devid><timeout>10000</timeout><printjobid>' + ej.id + '</printjobid></Parameter><PrintData>' + ej.xml + '</PrintData></ePOSPrint></PrintRequestInfo>', { 'Content-Type': 'text/xml; charset=utf-8' });
}

// ---------------- Loyalty marketing: consent, double opt-in, opt-out, campaigns ----------------
// Consent is only ever switched ON here on the server, when the customer themselves confirms (replies YES to a text,
// or clicks the link in an email). Staff can ask for a confirmation to be sent and can switch consent OFF, never ON.
// Texts: 8am-8pm store time (Washington's quiet hours), a monthly limit per person, business name + STOP in every text,
// and no tobacco / vape words (US carriers block that content). Emails: unsubscribe link and the store's mailing address.
const MKT_SECRET = process.env.MKT_SECRET || crypto.createHash('sha256').update('bbmkt:' + (process.env.DATABASE_URL || '')).digest('hex');
const mtok = (kind, key) => { const p = Buffer.from(kind + ':' + biz() + '|' + key).toString('base64url'); return p + '.' + crypto.createHmac('sha256', MKT_SECRET).update(p).digest('base64url').slice(0, 24); };
const muntok = (t, kind) => {
  const [p, s] = String(t || '').split('.'); if (!p || !s) return null;
  const e = crypto.createHmac('sha256', MKT_SECRET).update(p).digest('base64url').slice(0, 24);
  if (s.length !== e.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(e))) return null;
  const v = Buffer.from(p, 'base64url').toString(), pre = kind + ':' + biz() + '|'; return v.startsWith(pre) ? v.slice(pre.length) : null;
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
  const { sid, tk, from } = await twCreds();
  if (!sid || !tk || !from) return biz() === LEGACY ? 'Texts are not set up (TWILIO_SID, TWILIO_TOKEN, TWILIO_FROM)' : 'Texts are not set up: add your Twilio details in Settings > Integrations';
  try {
    const r = await fetch('https://api.twilio.com/2010-04-01/Accounts/' + encodeURIComponent(sid) + '/Messages.json', { method: 'POST', headers: { Authorization: 'Basic ' + Buffer.from(sid + ':' + tk).toString('base64'), 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ To: to, From: from, Body: body.slice(0, 1500) }) });
    if (!r.ok) { const j = await r.json().catch(() => ({})); return 'Text refused (' + r.status + (j.message ? ': ' + j.message : '') + ')'; }
    return '';
  } catch (e) { return 'Text failed: ' + e.message; }
}
async function emailSend(to, subject, text, html, unsub, att) {
  if (!process.env.RESEND_API_KEY || !process.env.RECEIPT_FROM) return 'Email is not set up (RESEND_API_KEY, RECEIPT_FROM)';
  try {
    const r = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + process.env.RESEND_API_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: process.env.RECEIPT_FROM, to: [to], subject, text, html, ...(Array.isArray(att) && att.length ? { attachments: att } : {}), ...(unsub ? { headers: { 'List-Unsubscribe': '<' + unsub + '>', 'List-Unsubscribe-Post': 'List-Unsubscribe=One-Click' } } : {}) }) });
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
    const link = base() + '/c?t=' + mtok('e', key) + bq('&');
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
const mktBusy = new Set();
async function bdayJob() {
  const q = (s, a) => pool.query(s, a), g = (await getDoc(q, 'pos_g')) || {}, L = isObj(g.loy) ? g.loy : {}, bd = isObj(L.bd) ? L.bd : { t: 'pts', v: 100 };
  const t = ['pts', '$', '%'].includes(bd.t) ? bd.t : 'pts', v = Number(bd.v) || 0;
  if (bd.off || !(v > 0) || (t === '%' && v > 100)) return;
  const cfg = await mktCfg(q), now = ymOf(cfg.tz, new Date()); if (!now) return;
  const hr = Number(new Intl.DateTimeFormat('en-US', { timeZone: cfg.tz, hour: 'numeric', hourCycle: 'h23' }).format(new Date()));
  if (hr < 10 || hr >= 18) return; // daytime, store time, so texts aren't sent at night
  const md = (await getDoc(q, 'pos_mkt')) || {}; // finish birthday messages that didn't go out (sender was busy)
  for (const [id, c] of Object.entries(md.camps || {})) if (isObj(c) && !c.done && c.by === 'Birthday rewards' && Date.now() - (c.at || 0) < 7 * 864e5) await runCampaign(id);
  const y = String(now.year), m = String(now.month).padStart(2, '0'), exp = y + '-' + m + '-' + String(new Date(Date.UTC(+y, +m, 0)).getUTCDate()).padStart(2, '0');
  const offer = t === 'pts' ? v + ' bonus points' : t === '%' ? v + '% off' : '$' + v.toFixed(2).replace(/\.00$/, '') + ' off', made = [];
  await tx(async q => {
    const d = (await getDoc(q, 'pos_cust')) || {}, cp = (await getDoc(q, 'pos_cpn')) || {}; d.cust = isObj(d.cust) ? d.cust : {}; cp.c = isObj(cp.c) ? cp.c : {};
    for (const [k, c] of Object.entries(d.cust)) {
      if (!isObj(c) || typeof c.dob !== 'string' || c.bdy === y) continue;
      const mm = /^\d{4}-(\d{2})-\d{2}$/.exec(c.dob); if (!mm || mm[1] !== m) continue;
      let code; do code = 'BD' + Array.from(crypto.randomBytes(6), x => 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'[x % 32]).join(''); while (cp.c[code]);
      let raw = k; try { raw = decodeURIComponent(k); } catch (e) {}
      cp.c[code] = { k: raw, t, v, min: 0, exp, bd: 1, at: Date.now(), camp: '', seg: 'Birthday' }; c.bdy = y;
      made.push({ k, cpn: code, ch: consentOn(c.sms) && c.ph ? 'sms' : consentOn(c.eml) && c.em ? 'email' : '' });
      if (made.length >= 500) break;
    }
    if (made.length) { await putDoc(q, 'pos_cust', d); await putDoc(q, 'pos_cpn', cp); }
  });
  for (const ch of ['sms', 'email']) {
    const list = made.filter(x => x.ch === ch).map(x => ({ k: x.k, cpn: x.cpn, offer })); if (!list.length) continue;
    const id = Date.now().toString(36) + ch[0];
    const body = ch === 'sms' ? 'Happy birthday, {name}! Enjoy {offer} at {store} this month. Code {code}, valid until {expires}. In store only.' : 'Happy birthday, {name}!\n\nTo celebrate, here\'s {offer} on a visit to {store} this month.\n\nSee you soon!';
    await tx(async q => { const d = (await getDoc(q, 'pos_mkt')) || {}; d.camps = d.camps || {}; d.camps[id] = { at: Date.now(), by: 'Birthday rewards', ch, name: 'Birthday rewards', subj: 'Happy birthday from {store}', body, list }; await putDoc(q, 'pos_mkt', d); });
    await runCampaign(id);
  }
}
setInterval(() => forEachBiz(() => bdayJob().catch(e => console.error('birthday', e.message))), 30 * 6e4).unref();

async function runCampaign(id) { // sends one campaign in the background, one message at a time
  if (mktBusy.has(biz())) return; mktBusy.add(biz());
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
        const unsub = base() + '/u?t=' + mtok('u', r.k) + bq('&'), text = fill(camp.body);
        err = await emailSend(c.em, fill(camp.subj || 'A thank-you from ' + cfg.name), text + '\n\n' + (r.cpn ? 'Your code: ' + r.cpn + (vars.expires ? ' (use by ' + vars.expires + ')' : '') + '\nShow this at the counter. In-store only.\n\n' : '') + 'Unsubscribe: ' + unsub + '\n' + cfg.name + '\n' + cfg.addr,
          '<div style="font:15px/1.5 system-ui,sans-serif;max-width:520px"><p>' + esch(text).replace(/\n/g, '<br>') + '</p>' + (r.cpn ? '<p style="border:2px dashed #FF5A1F;border-radius:10px;padding:12px;text-align:center">Your code<br><b style="font-size:22px;letter-spacing:.06em">' + esch(r.cpn) + '</b>' + (vars.expires ? '<br><span style="color:#777">Use by ' + esch(vars.expires) + ' · in-store only</span>' : '') + '</p>' : '') + '<p style="color:#888;font-size:12px">' + esch(cfg.name) + '<br>' + esch(cfg.addr) + '<br><a href="' + unsub + '">Unsubscribe</a></p></div>', unsub);
        if (!err) h.push({ t: Date.now(), ch: 'email', c: id });
      }
      if (err) { res.fail++; note(err.slice(0, 80)); } else res.sent++;
      await new Promise(ok => setTimeout(ok, 250));
    }
    await tx(async qq => { const d = (await getDoc(qq, 'pos_mkt')) || {}; d.hist = { ...(d.hist || {}), ...hist }; d.camps = d.camps || {}; d.camps[id] = { ...(d.camps[id] || camp), ...res, done: Date.now(), list: undefined, n: (camp.list || []).length }; await putDoc(qq, 'pos_mkt', d); });
  } catch (e) { console.error('campaign', e); } finally { mktBusy.delete(biz()); }
}
function page(title, body) {
  return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' + esch(title) + '</title><style>body{margin:0;font:16px/1.5 system-ui,sans-serif;background:#f6f3ef;color:#222}main table{display:block;max-width:100%;overflow-x:auto}main{max-width:460px;margin:0 auto;padding:28px 18px}h1{font-size:24px;margin:0 0 6px}.c{background:#fff;border-radius:16px;padding:20px;box-shadow:0 1px 4px rgba(0,0,0,.08);display:flex;flex-direction:column;gap:10px}label{font-size:14px;color:#555}input{font:inherit;padding:10px 12px;border:1px solid #ccc;border-radius:10px}.ck{display:flex;gap:10px;align-items:flex-start;font-size:13px;color:#444}.ck input{margin-top:3px}button{font:inherit;font-weight:700;background:#FF5A1F;color:#fff;border:0;border-radius:12px;padding:12px}small{color:#777}.logo{color:#FF5A1F;font-weight:800;letter-spacing:.04em}</style></head><body><main><div class="logo">BILL BEX</div>' + body + '</main></body></html>';
}
async function mktPublic(req, res, url) { // pages customers open: join, confirm email, unsubscribe, text terms
  const q = (s, a) => pool.query(s, a), cfg = await mktCfg(q), H = { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' };
  if (url.pathname === '/join') {
    return send(res, 200, page('Join ' + cfg.name, `<h1>Join ${esch(cfg.name)} rewards</h1><p>Earn points on every visit and get offers. You must be 21 or older.</p>
<form class="c" method="post" action="/join${bq()}"><label>Name<br><input name="nm" maxlength="60" required style="width:100%;box-sizing:border-box"></label>
<label>Mobile number<br><input name="ph" type="tel" inputmode="tel" required style="width:100%;box-sizing:border-box"></label>
<label>Email (optional)<br><input name="em" type="email" style="width:100%;box-sizing:border-box"></label>
<label>Date of birth<br><input name="dob" type="date" required style="width:100%;box-sizing:border-box"></label>
<label class="ck"><input type="checkbox" name="sms" value="1"><span>Text me offers. By checking this box I agree to receive recurring automated marketing text messages from ${esch(cfg.name)} at the number above. Consent is not a condition of purchase. Up to ${cfg.cap} msgs/month. Msg &amp; data rates may apply. Reply HELP for help, STOP to cancel. <a href="/sms-terms${bq()}">Terms</a></span></label>
<label class="ck"><input type="checkbox" name="eml" value="1"><span>Email me offers. Unsubscribe any time.</span></label>
${(await loyCtx(q)).ref.on ? '<label>Referred by a member? Their mobile number (optional)<br><input name="rf" type="tel" style="width:100%;box-sizing:border-box"></label>' : ''}<input name="hp" style="display:none" tabindex="-1" autocomplete="off"><button>Join</button><small>We'll text or email you to confirm. Already a member? <a href="/me${bq()}">See your rewards</a>.</small></form>`), H);
  }
  if (url.pathname === '/r') { // review link opened: count it, then go to the store's Google review page
    const id = muntok(url.searchParams.get('t'), 'r'); if (!id) return send(res, 400, page('Link not valid', '<h1>This link is not valid</h1>'), H);
    let to = '';
    await tx(async qq => { const d = (await getDoc(qq, 'pos_mkt')) || {}, e = (d.revlog || []).find(x => x.id === id); if (!e) return; const R = revCfg((await getDoc(qq, 'pos_g')) || {}); to = R.links[e.loc] || ''; if (!e.clk) { e.clk = Date.now(); await putDoc(qq, 'pos_mkt', d); } });
    if (!okLink(to)) return send(res, 404, page('Link expired', '<h1>This link has expired</h1>'), H);
    return send(res, 302, '', { Location: to, 'Cache-Control': 'no-store' });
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
    if (!c.mc) c.mc = Array.from(crypto.randomBytes(8), b => 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'[b % 32]).join('');
    const rf = e164(f.rf); if (rf && rf !== ph && !c.ref && !(Number(c.visits) > 0)) { for (const [rk, rc] of Object.entries(d.cust)) if (rk !== key && isObj(rc) && (rc.ph === rf || e164(decodeURIComponent(rk)) === rf)) { c.ref = decodeURIComponent(rk); break; } }
    if (f.sms) c.sms = { ...(isObj(c.sms) ? c.sms : {}), rq: now, how: 'join page', ip }; if (f.eml && em) c.eml = { ...(isObj(c.eml) ? c.eml : {}), rq: now, how: 'join page', ip };
    await putDoc(q, 'pos_cust', d); });
  const r = await sendOptins(key);
  return send(res, 200, page('Almost done', `<h1>Thanks, ${esch(nm.split(' ')[0])}!</h1><p>You're a ${esch(cfg.name)} rewards member. Give your mobile number at the counter to earn points.</p>${f.sms ? '<p><b>Check your texts</b> and reply YES to get offers by text.</p>' : ''}${f.eml && em ? '<p><b>Check your email</b> and tap the confirm button.</p>' : ''}${r.error ? '<p>' + esch(r.error) + '</p>' : ''}`), H);
}
// Twilio calls this when a customer texts back (YES, STOP, HELP...). Set it as the number's "A message comes in" webhook.
async function mktTwilio(req, res) {
  const raw = await new Promise((ok, bad) => { let n = 0; const ch = []; req.on('data', c => { n += c.length; if (n > 65536) { req.destroy(); bad(new Error('big')) } else ch.push(c) }); req.on('end', () => ok(Buffer.concat(ch).toString())); req.on('error', bad); });
  const p = Object.fromEntries(new URLSearchParams(raw)), tk = (await twCreds()).tk || '';
  const want = crypto.createHmac('sha1', tk).update(base() + '/api/twilio/in' + bq() + Object.keys(p).sort().map(k => k + p[k]).join('')).digest('base64'), got = String(req.headers['x-twilio-signature'] || '');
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
  if (word === 'JOIN') { // couldn't join by text: no birthday on file (offers are 21+ only) or not a member yet
    const c = key && ((await getDoc((s, a) => pool.query(s, a), 'pos_cust')) || {}).cust[key];
    if (isObj(c) && ageOf(c.dob) >= 0 && ageOf(c.dob) < 21) return twiml(cfg.name + ': Sorry, our offers are only for customers 21 and over.');
    return twiml(cfg.name + ': To get offers and your birthday reward, sign up here (21+): ' + base() + '/join' + bq());
  }
  if (['POINTS', 'POINT', 'BALANCE', 'BAL', 'REWARDS', 'REWARD'].includes(word)) return twiml(await ptsReply(key, from, cfg));
  return twiml('');
}
// ---- loyalty as the tills see it: points expiry, member levels, punch cards (used by POINTS, the member page, automatic messages) ----
async function loyCtx(q) {
  const g = (await getDoc(q, 'pos_g')) || {}, L = isObj(g.loy) ? g.loy : {};
  return { g, L, need: Number(L.need) || 100, val: Number(L.val) || 5, months: L.exp == null ? 12 : Number(L.exp) || 0, since: Number(L.since) || Date.parse('2026-12-11T08:00:00Z'),
    tiers: (Array.isArray(L.tiers) ? L.tiers : []).filter(t => isObj(t) && t.n && t.min > 0).sort((a, b) => a.min - b.min),
    pcs: (Array.isArray(L.pc) ? L.pc : []).filter(x => isObj(x) && x.id && x.n && Number(x.need) > 1),
    ref: { on: 0, give: 100, get: 50, min: 5, ...(isObj(L.ref) ? L.ref : {}) }, tby: L.tby === 'year' ? 'year' : 'life' };
}
function loyOf(X, c) {
  let expAt = 0; if (X.months && c.last) { const d = new Date(Math.max(Number(c.last), X.since)); d.setMonth(d.getMonth() + X.months); expAt = d.getTime(); }
  const pts = expAt && Date.now() > expAt ? 0 : Math.max(0, Math.round(Number(c.pts) || 0)), yr = new Date().getFullYear(), ys = y => Number(isObj(c.ys) ? c.ys[y] : 0) || 0;
  const spent = X.tby === 'year' ? ys(yr) : Number(c.spent) || 0, keep = X.tby === 'year' ? Math.max(ys(yr), ys(yr - 1)) : spent; // a level reached last year is kept all this year
  let tier = null; X.tiers.forEach(t => { if (keep >= t.min - .004) tier = t; });
  const next = X.tiers.find(t => t.min > ((tier && tier.min) || 0) && spent < t.min - .004) || null, saved = Number(isObj(c.sv) ? c.sv[yr] : 0) || 0; const keepTo = tier ? (ys(yr) >= tier.min - .004 ? yr + 1 : yr) : 0;
  const pc = X.pcs.map(x => ({ id: x.id, n: String(x.n), need: Number(x.need), have: Math.max(0, Math.floor(Number(isObj(c.pc) ? c.pc[x.id] : 0) || 0)) }));
  return { pts, expAt, spent, tier, next, pc, saved, yr, keepTo, byYear: X.tby === 'year' };
}
const loyMoney = v => '$' + (Math.round(v * 100) / 100).toFixed(2).replace(/\.00$/, '');
const offerTxt = (t, v) => t === 'pts' ? v + ' bonus points' : t === '%' ? v + '% off' : loyMoney(v) + ' off';
const cpnCode = (cp, pre) => { let code; do code = pre + Array.from(crypto.randomBytes(6), x => 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'[x % 32]).join(''); while (cp[code]); return code; };
const keyRaw = k => { try { return decodeURIComponent(k); } catch (e) { return k; } };
const storeDay = (tz, plus) => { const p = ymOf(tz, new Date(Date.now() + (plus || 0) * 864e5)); return p ? p.year + '-' + p.month + '-' + p.day : ''; };

// Automatic messages (S.loy.am): welcome, we miss you, almost there, new level. Daytime only, only to customers who agreed,
// each at most once per occasion (cust.am records when), within the monthly limit (runCampaign checks consent, limit and quiet hours).
async function autoJob() {
  const q = (s, a) => pool.query(s, a), X = await loyCtx(q), A = isObj(X.L.am) ? X.L.am : {}, on = k => isObj(A[k]) && !!A[k].on;
  if (!['wel', 'wb', 'near', 'tier'].some(on)) return;
  const cfg = await mktCfg(q), hr = Number(new Intl.DateTimeFormat('en-US', { timeZone: cfg.tz, hour: 'numeric', hourCycle: 'h23' }).format(new Date()));
  if (hr < 10 || hr >= 18) return;
  const md = (await getDoc(q, 'pos_mkt')) || {};
  for (const [id, c] of Object.entries(md.camps || {})) if (isObj(c) && !c.done && c.by === 'Automatic messages' && Date.now() - (c.at || 0) < 3 * 864e5) await runCampaign(id);
  const now = Date.now(), groups = new Map(), wbDays = Math.min(180, Math.max(7, Number((A.wb || {}).days) || 30));
  await tx(async q => {
    const d = (await getDoc(q, 'pos_cust')) || {}, cp = (await getDoc(q, 'pos_cpn')) || {}; d.cust = isObj(d.cust) ? d.cust : {}; cp.c = isObj(cp.c) ? cp.c : {};
    let n = 0, cpnMade = false;
    for (const [k, c] of Object.entries(d.cust)) {
      if (!isObj(c) || ageOf(c.dob) < 21) continue;
      const ch = consentOn(c.sms) && c.ph ? 'sms' : consentOn(c.eml) && c.em ? 'email' : ''; if (!ch) continue;
      const am = c.am = isObj(c.am) ? c.am : {}, lo = loyOf(X, c), last = Number(c.last) || 0;
      const consAt = Math.max(consentOn(c.sms) ? Number(c.sms.at) || 0 : 0, consentOn(c.eml) ? Number(c.eml.at) || 0 : 0);
      const rank = n => X.tiers.findIndex(t => t.n === n);
      let kind = '';
      if (on('wel') && !am.wel && consAt && now - consAt < 3 * 864e5) kind = 'wel';
      else if (on('wb') && last && (Number(c.visits) || 0) > 0 && now - last > wbDays * 864e5 && now - last < 365 * 864e5 && !(Number(am.wb) >= last)) kind = 'wb';
      else if (on('tier') && lo.tier && am.tier !== lo.tier.n && rank(lo.tier.n) > rank(am.tier) && last && now - last < 7 * 864e5) kind = 'tier';
      else if (on('near') && last && now - last < 30 * 864e5 && !(Number(am.near) >= last) && ((lo.pts < X.need && lo.pts >= X.need - 20) || lo.pc.some(p => p.have === p.need - 1))) kind = 'near';
      if (!kind) continue;
      if (kind === 'wel') am.wel = now; else if (kind === 'wb') am.wb = now; else if (kind === 'tier') am.tier = lo.tier.n; else am.near = now;
      const o = kind === 'wel' ? A.wel : kind === 'wb' ? A.wb : null; let code = '', ot = '';
      if (o && ['pts', '$', '%'].includes(o.t) && Number(o.v) > 0) {
        code = cpnCode(cp.c, kind === 'wel' ? 'WL' : 'WB'); ot = offerTxt(o.t, Number(o.v)); cpnMade = true;
        cp.c[code] = { k: keyRaw(k), t: o.t, v: Number(o.v), min: 0, exp: storeDay(cfg.tz, kind === 'wb' ? 14 : 30), at: now, camp: '', seg: kind === 'wel' ? 'Welcome' : 'We miss you', auto: kind };
      }
      let body, subj, name;
      if (kind === 'wel') { name = 'Welcome'; subj = 'Welcome to {store} rewards'; body = 'Welcome to {store} rewards, {name}! ' + (code ? "Here's {offer} on your next visit. Code {code}, valid until {expires}." : 'Give your number at the counter to earn points.'); }
      else if (kind === 'wb') { name = 'We miss you'; subj = 'We miss you at {store}'; body = '{name}, we miss you at {store}! ' + (code ? "Here's {offer} on your next visit. Code {code}, valid until {expires}." : 'Come and see us soon.'); }
      else if (kind === 'tier') { name = 'New level'; subj = "You're a " + lo.tier.n + ' member'; body = "Congrats {name}, you're now a " + lo.tier.n + ' member at {store}!' + (Number(lo.tier.x) > 1 ? ' You earn ' + lo.tier.x + 'x points' + (Number(lo.tier.pct) > 0 ? ' and get ' + lo.tier.pct + '% off.' : '.') : Number(lo.tier.pct) > 0 ? ' You get ' + lo.tier.pct + '% off.' : ''); + (lo.tier.pk ? ' Your perk: ' + lo.tier.pk + '.' : ''); }
      else { name = 'Almost there'; subj = 'Almost there at {store}'; const p = lo.pc.find(p => p.have === p.need - 1);
        body = p ? '{name}, one more on your ' + p.n + ' and the next one is free at {store}!' : '{name}, you\'re only ' + (X.need - lo.pts) + ' points from ' + loyMoney(X.val) + ' off at {store}!'; }
      const gk = ch + '|' + name + '|' + body, gr = groups.get(gk) || { ch, name, subj, body, list: [] };
      gr.list.push({ k, cpn: code, offer: ot }); groups.set(gk, gr);
      if (++n >= 300) break;
    }
    if (n) { await putDoc(q, 'pos_cust', d); if (cpnMade) await putDoc(q, 'pos_cpn', cp); }
  });
  for (const gr of groups.values()) {
    const id = Date.now().toString(36) + Math.random().toString(36).slice(2, 5);
    await tx(async q => { const d = (await getDoc(q, 'pos_mkt')) || {}; d.camps = d.camps || {}; d.camps[id] = { at: Date.now(), by: 'Automatic messages', ch: gr.ch, name: gr.name, subj: gr.subj, body: gr.body, list: gr.list }; await putDoc(q, 'pos_mkt', d); });
    await runCampaign(id);
  }
}
setInterval(() => forEachBiz(() => autoJob().catch(e => console.error('automatic messages', e.message))), 30 * 6e4).unref();

// ---- Code 128 (set B) as an SVG, for the member card barcode ----
const C128S = '212222 222122 222221 121223 121322 131222 122213 122312 132212 221213 221312 231212 112232 122132 122231 113222 123122 123221 223211 221132 221231 213212 223112 312131 311222 321122 321221 312212 322112 322211 212123 212321 232121 111323 131123 131321 112313 132113 132311 211313 231113 231311 112133 112331 132131 113123 113321 133121 313121 211331 231131 213113 213311 213131 311123 311321 331121 312113 312311 332111 314111 221411 431111 111224 111422 121124 121421 141122 141221 112214 112412 122114 122411 142112 142211 241211 221114 413111 241112 134111 111242 121142 121241 114212 124112 124211 411212 421112 421211 212141 214121 412121 111143 111341 131141 114113 114311 411113 411311 113141 114131 311141 411131 211412 211214 211232 2331112'.split(' ');
function c128svg(t) {
  const v = [...String(t)].map(c => c.charCodeAt(0) - 32); let ck = 104; v.forEach((x, i) => ck += x * (i + 1));
  const m = [104, ...v, ck % 103, 106].map(i => C128S[i]).join('').split('').map(Number), q = 10, W = m.reduce((a, b) => a + b, 0) + 2 * q; let x = q, r = '';
  m.forEach((w, i) => { if (!(i & 1)) r += `<rect x="${x}" y="0" width="${w}" height="50"/>`; x += w; });
  return `<svg viewBox="0 0 ${W} 50" width="100%" height="90" preserveAspectRatio="none" style="background:#fff;max-width:420px" role="img" aria-label="Member card barcode">${r}</svg>`;
}

// ---- Member page (/me): sign in with a 6-digit code sent by text or email; see points, rewards, punch cards, card, history ----
const meCodes = new Map(), meHits = new Map();
setInterval(() => { const t = Date.now(); for (const [k, v] of meCodes) if (v.exp < t) meCodes.delete(k); for (const [k, v] of meHits) if (!v.some(x => t - x < 36e5)) meHits.delete(k); }, 6e4).unref();
const meHit = (k, max) => { const t = Date.now(), h = (meHits.get(k) || []).filter(x => t - x < 36e5); h.push(t); meHits.set(k, h); return h.length > max; };
async function meFind(id) {
  const ph = /@/.test(id) ? null : e164(id); if (ph) return { key: await custByPhone(ph), ch: 'sms', to: ph };
  const em = String(id || '').trim().toLowerCase(); if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(em)) return {};
  const d = (await getDoc((s, a) => pool.query(s, a), 'pos_cust')) || {}; for (const [k, c] of Object.entries(d.cust || {})) if (isObj(c) && String(c.em || '').toLowerCase() === em) return { key: k, ch: 'email', to: em };
  return {};
}
// Member card on the phone: /card?t=<token> shows the member's card barcode and points, with no sign-in, so it can be added to the
// Home Screen (or Google Wallet) and opened at the counter. The token holds only the member card code, signed.
const cardLink = mc => base() + '/card?t=' + mtok('card', mc) + bq('&');
function gwalletLink(cfg, c, link) { // "Add to Google Wallet": a signed save link, when GOOGLE_WALLET_ISSUER_ID, _SA_EMAIL and _SA_KEY are set
  const iss = process.env.GOOGLE_WALLET_ISSUER_ID, em = process.env.GOOGLE_WALLET_SA_EMAIL, key = String(process.env.GOOGLE_WALLET_SA_KEY || '').replace(/\\n/g, '\n');
  if (!iss || !em || !/PRIVATE KEY/.test(key)) return '';
  const id = x => String(x).replace(/[^A-Za-z0-9._-]/g, '_'), cls = iss + '.billbex_' + id(biz()), b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
  const payload = { iss: em, aud: 'google', typ: 'savetowallet', iat: Math.floor(Date.now() / 1000), origins: [base()], payload: {
    loyaltyClasses: [{ id: cls, issuerName: String(cfg.name).slice(0, 60), programName: String(cfg.name).slice(0, 40) + ' rewards', programLogo: { sourceUri: { uri: base() + '/icons/icon-512.png' } }, reviewStatus: 'UNDER_REVIEW', hexBackgroundColor: '#ff5a1f' }],
    loyaltyObjects: [{ id: iss + '.' + id(biz() + '_' + c.mc), classId: cls, state: 'ACTIVE', accountId: 'BBM' + c.mc, accountName: String(c.nm || 'Member').slice(0, 40), barcode: { type: 'CODE_128', value: 'BBM' + c.mc, alternateText: 'BBM' + c.mc }, linksModuleData: { uris: [{ uri: link, description: 'Points and rewards' }] } }] } };
  try { const h = b64({ alg: 'RS256', typ: 'JWT' }) + '.' + b64(payload); return 'https://pay.google.com/gp/v/save/' + h + '.' + crypto.sign('RSA-SHA256', Buffer.from(h), key).toString('base64url'); } catch (e) { console.error('google wallet', e.message); return ''; }
}
async function cardPage(req, res, url) {
  const q = (s, a) => pool.query(s, a), cfg = await mktCfg(q), t = url.searchParams.get('t') || '', mc = muntok(t, 'card'), H = { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' };
  if (!mc || !/^[A-Z0-9]{6,12}$/.test(mc)) return send(res, 404, page('Member card', '<h1>Card not found</h1><p>Ask at the counter for a new card link.</p>'), H);
  const all = ((await getDoc(q, 'pos_cust')) || {}).cust || {}, key = Object.keys(all).find(k => isObj(all[k]) && all[k].mc === mc), c = key ? all[key] : null;
  if (!c) return send(res, 404, page('Member card', '<h1>Card not found</h1><p>Ask at the counter for a new card link.</p>'), H);
  const link = cardLink(mc), X = await loyCtx(q), lo = loyOf(X, c);
  if (url.pathname === '/card/manifest') return send(res, 200, JSON.stringify({ name: cfg.name + ' card', short_name: String(cfg.name).slice(0, 12) + ' card', start_url: link, scope: '/card', display: 'standalone', background_color: '#f6f3ef', theme_color: '#FF5A1F', icons: [{ src: '/icons/icon-192.png', sizes: '192x192', type: 'image/png' }, { src: '/icons/icon-512.png', sizes: '512x512', type: 'image/png' }] }), { 'Content-Type': 'application/manifest+json', 'Cache-Control': 'no-store' });
  const gw = gwalletLink(cfg, c, link);
  const html = page(cfg.name + ' card', `<h1>${esch(cfg.name)}</h1><p>${c.nm ? esch(String(c.nm).split(' ')[0]) + "'s member card" : 'Member card'}</p>
    <div class="c" style="align-items:center;text-align:center"><small>Show this at the counter to be scanned</small>${c128svg('BBM' + mc)}<div style="letter-spacing:.15em;font-weight:700">BBM${esch(mc)}</div></div>
    <div class="c" style="margin-top:12px;flex-direction:row;justify-content:space-around;text-align:center"><div><div style="font-size:30px;font-weight:800">${lo.pts}</div><small>points</small></div>${lo.tier ? '<div><div style="font-size:22px;font-weight:800">★ ' + esch(lo.tier.n) + '</div><small>member level</small></div>' : ''}</div>
    ${gw ? `<a href="${esch(gw)}" style="display:block;margin-top:12px;text-align:center;background:#000;color:#fff;border-radius:12px;padding:12px;font-weight:700;text-decoration:none">Add to Google Wallet</a>` : ''}
    <div class="c" style="margin-top:12px"><b>Keep it on your phone</b><small><b>iPhone:</b> tap Share ⬆︎ in Safari, then Add to Home Screen.<br><b>Android:</b> tap the ⋮ menu in Chrome, then Add to Home screen.</small><small>It opens straight to this card, with your points up to date.</small></div>
    <p style="margin-top:14px"><a href="/me${bq()}" style="color:#FF5A1F">See rewards, visits and your details</a></p>`)
    .replace('<title>', '<link rel="manifest" href="/card/manifest?t=' + encodeURIComponent(t) + bq('&') + '"><meta name="apple-mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-title" content="' + esch(String(cfg.name).slice(0, 12)) + ' card"><link rel="apple-touch-icon" href="/icons/icon-192.png"><title>');
  return send(res, 200, html, H);
}
async function mePage(req, res, url) {
  const q = (s, a) => pool.query(s, a), cfg = await mktCfg(q), H = { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }, me = '/me' + bq(), ck = 'bbm_' + biz();
  const cookies = Object.fromEntries(String(req.headers.cookie || '').split(';').map(x => x.trim().split('=')).filter(x => x[0]).map(([a, ...b]) => [a, b.join('=')]));
  let key = cookies[ck] ? muntok(decodeURIComponent(cookies[ck]), 'me') : null;
  const go = (extra) => { res.writeHead(303, { Location: me, ...(extra || {}) }); res.end(); };
  const loginForm = msg => page('Your rewards', `<h1>${esch(cfg.name)} rewards</h1>${msg ? '<p>' + msg + '</p>' : '<p>See your points, rewards and member card.</p>'}<form class="c" method="post" action="${me}"><input type="hidden" name="a" value="code"><label>Your mobile number or email<br><input name="id" required autocomplete="username" style="width:100%;box-sizing:border-box"></label><button>Send me a code</button></form><p><small>Not a member yet? <a href="/join${bq()}">Join here</a>.</small></p>`);
  if (req.method === 'POST') {
    const raw = await new Promise((ok, bad) => { let n = 0; const ch = []; req.on('data', c => { n += c.length; if (n > 8192) { req.destroy(); bad(new Error('big')) } else ch.push(c) }); req.on('end', () => ok(Buffer.concat(ch).toString())); req.on('error', bad); });
    const f = Object.fromEntries(new URLSearchParams(raw)), ip = ipOf(req);
    if (f.a === 'code') {
      const id = String(f.id || '').trim().slice(0, 120);
      if (meHit('ip|' + ip, 10) || meHit('id|' + biz() + '|' + id.toLowerCase(), 3)) return send(res, 429, page('Try later', '<h1>Please try again in a little while</h1>'), H);
      const r = await meFind(id);
      if (r.key) {
        const code = String(crypto.randomInt(100000, 1000000)); meCodes.set(biz() + '|' + id.toLowerCase(), { code, key: r.key, exp: Date.now() + 6e5, tries: 0 });
        const msg = cfg.name + ': your code to see your rewards is ' + code + '. It expires in 10 minutes.';
        if (r.ch === 'sms') await smsSend(r.to, msg); else await emailSend(r.to, 'Your ' + cfg.name + ' code', msg);
      }
      return send(res, 200, page('Enter your code', `<h1>Check your ${/@/.test(id) ? 'email' : 'texts'}</h1><p>If you're a member, we sent a 6-digit code. It expires in 10 minutes.</p><form class="c" method="post" action="${me}"><input type="hidden" name="a" value="verify"><input type="hidden" name="id" value="${esch(id)}"><label>Code<br><input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required style="width:100%;box-sizing:border-box"></label><button>See my rewards</button></form><p><small><a href="${me}">Start again</a></small></p>`), H);
    }
    if (f.a === 'verify') {
      const id = String(f.id || '').trim().toLowerCase(), e = meCodes.get(biz() + '|' + id);
      if (!e || e.exp < Date.now() || ++e.tries > 5 || String(f.code || '').trim() !== e.code) return send(res, 400, loginForm('That code did not work. Ask for a new one.'), H);
      meCodes.delete(biz() + '|' + id);
      return go({ 'Set-Cookie': `${ck}=${encodeURIComponent(mtok('me', e.key))}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${30 * 86400}` });
    }
    if (f.a === 'out') return go({ 'Set-Cookie': `${ck}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0` });
    if (f.a === 'save' && key) {
      let ask = false;
      await custEdit(key, x => {
        const nm = String(f.nm || '').trim().slice(0, 60), em = String(f.em || '').trim().slice(0, 120);
        if (nm) x.nm = nm; if (!em || /^[^\s@<>]{1,64}@[^\s@<>]{1,190}\.[a-z]{2,}$/i.test(em)) x.em = em;
        if (!x.dob && /^(19|20)\d\d-\d\d-\d\d$/.test(f.dob || '')) x.dob = f.dob;
        const adult = ageOf(x.dob) >= 21;
        if (f.eo && adult && x.em && !consentOn(x.eml)) x.eml = { ...(isObj(x.eml) ? x.eml : {}), on: 1, at: Date.now(), ev: 'Ticked on the member page', ip }; else if (!f.eo && consentOn(x.eml)) x.eml = { ...x.eml, off: Date.now(), ev: 'Unticked on the member page' };
        if (f.so && adult && !consentOn(x.sms)) { x.sms = { ...(isObj(x.sms) ? x.sms : {}), rq: Date.now(), how: 'member page', ip }; ask = true; } else if (!f.so && consentOn(x.sms)) x.sms = { ...x.sms, off: Date.now(), ev: 'Unticked on the member page' };
      });
      if (ask) await sendOptins(key);
      return go();
    }
  }
  if (!key) return send(res, 200, loginForm(''), H);
  const X = await loyCtx(q); let c = (((await getDoc(q, 'pos_cust')) || {}).cust || {})[key];
  if (!isObj(c)) return go({ 'Set-Cookie': `${ck}=; Path=/; Max-Age=0` });
  if (!c.mc) c = await custEdit(key, x => { if (!x.mc) x.mc = Array.from(crypto.randomBytes(8), b => 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'[b % 32]).join(''); }) || c;
  const lo = loyOf(X, c), raw = keyRaw(key), tk = storeDay(cfg.tz), digits = x => String(x || '').replace(/\D/g, '').slice(-10);
  const cps = Object.entries(((await getDoc(q, 'pos_cpn')) || {}).c || {}).filter(([k, x]) => isObj(x) && !x.used && !(x.exp && x.exp < tk) && digits(x.k) === digits(raw));
  const months = []; for (let i = 0; i < 3; i++) { const p = ymOf(cfg.tz, new Date(Date.now() - i * 31 * 864e5)); if (p) months.push(p.year + '-' + p.month); }
  const rows = (await q(`SELECT id,data FROM pos_docs WHERE id LIKE ANY($1)`, [months.map(m => 'pos\\_S\\_%\\_' + m + '-__')])).rows, hist = [];
  for (const r of rows) for (const s of Object.values(isObj(r.data && r.data.sales) ? r.data.sales : {})) if (isObj(s) && digits(s.cust) === digits(raw)) hist.push(s);
  hist.sort((a, b) => b.at - a.at);
  const locN = id => ((X.g.locs || []).find(l => l.id === id) || {}).name || '', fd = t => new Date(t).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric', timeZone: cfg.tz });
  const card = (h, b) => `<div class="c" style="margin-top:12px"><b>${h}</b>${b}</div>`;
  const body = `<h1>Hi${c.nm ? ', ' + esch(String(c.nm).split(' ')[0]) : ''}!</h1><p>${esch(cfg.name)} rewards</p>`
    + card('Points', `<div style="font-size:34px;font-weight:800">${lo.pts}</div><div>${lo.pts >= X.need ? 'Enough for ' + loyMoney(X.val) + ' off. Ask at the counter.' : (X.need - lo.pts) + ' more for ' + loyMoney(X.val) + ' off.'}</div>${lo.expAt && lo.pts ? '<small>Points expire ' + fd(lo.expAt) + '. Every purchase moves this date.</small>' : ''}`)
    + (lo.tier || lo.next ? card('Member level', `${lo.tier ? '<div style="font-size:26px;font-weight:800">★ ' + esch(lo.tier.n) + '</div><div>' + [Number(lo.tier.x) > 1 ? lo.tier.x + 'x points' : '', Number(lo.tier.pct) > 0 ? lo.tier.pct + '% off' : '', lo.tier.pk ? esch(lo.tier.pk) : ''].filter(Boolean).join(' · ') + '</div>' : ''}${lo.next ? `<div style="margin-top:8px;height:10px;border-radius:6px;background:#eee;overflow:hidden"><div style="height:100%;width:${Math.min(100, Math.round(lo.spent / lo.next.min * 100))}%;background:#FF5A1F"></div></div><small>Spend ${loyMoney(lo.next.min - lo.spent)} more${lo.byYear ? ' this year' : ''} to reach ${esch(lo.next.n)}.</small>` : ''}${lo.byYear && lo.tier ? '<br><small>You keep ' + esch(lo.tier.n) + ' until the end of ' + lo.keepTo + '.</small>' : ''}`) : '')
    + (lo.saved > .004 ? card('Your savings', `<div style="font-size:30px;font-weight:800">${loyMoney(lo.saved)}</div><div>saved as a member in ${lo.yr}</div>`) : '')
    + (lo.pc.length ? card('Punch cards', lo.pc.map(p => `<div>${esch(p.n)}: <b>${Math.min(p.have, p.need)} of ${p.need}</b>${p.have >= p.need ? ' · your next one is free!' : ''}</div><div style="display:flex;gap:4px;flex-wrap:wrap">${Array.from({ length: p.need }, (_, i) => `<span style="width:22px;height:22px;border-radius:50%;border:2px solid #FF5A1F;background:${i < p.have ? '#FF5A1F' : '#fff'}"></span>`).join('')}</div>`).join('')) : '')
    + (cps.length ? card('Your rewards', cps.map(([code, x]) => `<div>${x.bd ? '🎂 ' : '🎟 '}<b>${esch(offerTxt(x.t, x.v))}</b>${x.min ? ' when you spend ' + loyMoney(x.min) : ''}${x.exp ? ' · until ' + fd(x.exp + 'T12:00:00') : ''}<br><small>Code ${esch(code)}. Applied automatically when you give your number.</small></div>`).join('')) : '')
    + card('Member card', `<small>Show this at the counter to be scanned.</small>${c128svg('BBM' + c.mc)}<div style="text-align:center;letter-spacing:.15em">BBM${esch(c.mc)}</div><a href="${esch(cardLink(c.mc))}" style="display:block;text-align:center;background:#FF5A1F;color:#fff;border-radius:12px;padding:12px;font-weight:700;text-decoration:none">📱 Save the card on your phone</a>`)
    + (X.ref.on ? card('Invite friends', `<div>When a friend joins, they give your mobile number. After their first purchase of ${loyMoney(Number(X.ref.min) || 0)} or more, you get <b>${Number(X.ref.give) || 0} points</b> and they get <b>${Number(X.ref.get) || 0}</b>.</div>${c.refN ? '<small>You\'ve referred ' + c.refN + ' friend' + (c.refN > 1 ? 's' : '') + '. Thank you!</small>' : ''}`) : '')
    + card('Recent visits', hist.length ? '<table style="width:100%;font-size:14px;border-collapse:collapse">' + hist.slice(0, 10).map(s => `<tr><td style="padding:4px 0">${fd(s.at)}${locN(s.loc) && (X.g.locs || []).length > 1 ? '<br><small>' + esch(locN(s.loc)) + '</small>' : ''}</td><td style="text-align:right">${loyMoney(Number(s.total) || 0)}${s.refunded ? ' <small>refunded</small>' : ''}</td><td style="text-align:right">${s.ptsE ? '+' + s.ptsE + ' pts' : ''}</td></tr>`).join('') + '</table>' : '<small>No visits in the last 3 months.</small>')
    + `<form class="c" method="post" action="${me}" style="margin-top:12px"><b>Your details</b><input type="hidden" name="a" value="save">
      <label>Name<br><input name="nm" value="${esch(c.nm || '')}" maxlength="60" style="width:100%;box-sizing:border-box"></label>
      <label>Email<br><input name="em" type="email" value="${esch(c.em || '')}" style="width:100%;box-sizing:border-box"></label>
      ${c.dob ? '' : '<label>Birthday (for your birthday reward)<br><input name="dob" type="date" style="width:100%;box-sizing:border-box"></label>'}
      ${ageOf(c.dob) >= 21 ? `<div class="ck"><input type="checkbox" name="eo" ${consentOn(c.eml) ? 'checked' : ''}><span>Email me offers and my birthday reward. Unsubscribe any time.</span></div>
      <div class="ck"><input type="checkbox" name="so" ${consentOn(c.sms) ? 'checked' : ''}><span>Text me offers and my birthday reward. I agree to receive recurring automated marketing texts from ${esch(cfg.name)} at ${esch(c.ph || raw)}. Consent is not a condition of purchase. Up to ${cfg.cap} msgs/month. Msg &amp; data rates may apply. Reply HELP for help, STOP to cancel.</span></div>` : '<small>Offers by text or email are for members 21 and over with a birthday on file.</small>'}
      <button>Save</button></form>
    <form method="post" action="${me}" style="margin-top:12px;text-align:center"><input type="hidden" name="a" value="out"><button style="background:#fff;color:#FF5A1F;border:1px solid #FF5A1F">Sign out</button></form>`;
  return send(res, 200, page('Your rewards', body), H);
}

// The reply to POINTS: the member's balance, expiry, tier and rewards. Sent only to the phone that asked.
// Members not yet signed up for texts get one optional line inviting them to reply JOIN (never required to see points).
async function ptsReply(key, from, cfg) {
  const q = (s, a) => pool.query(s, a), nm = cfg.name, link = base() + '/me' + bq();
  if (!key) return nm + ": We couldn't find rewards for this number. Ask us at the counter to join, or sign up here: " + base() + '/join' + bq();
  const X = await loyCtx(q), c = (((await getDoc(q, 'pos_cust')) || {}).cust || {})[key] || {}, cps = ((await getDoc(q, 'pos_cpn')) || {}).c || {}, lo = loyOf(X, c);
  const tk = storeDay(cfg.tz), digits = x => String(x || '').replace(/\D/g, '').slice(-10), raw = keyRaw(key);
  const mine = Object.values(cps).filter(x => isObj(x) && !x.used && !(x.exp && x.exp < tk) && digits(x.k) && digits(x.k) === digits(raw)), bd = mine.some(x => x.bd);
  const fmt = t => new Date(t).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric', timeZone: cfg.tz });
  let m = nm + ': ' + (c.nm ? String(c.nm).split(' ')[0] + ', you' : 'You') + ' have ' + lo.pts + ' point' + (lo.pts === 1 ? '' : 's') + (lo.pts >= X.need ? ' - enough for ' + loyMoney(X.val) + ' off!' : ' (' + (X.need - lo.pts) + ' more for ' + loyMoney(X.val) + ' off).');
  if (lo.tier) m += ' ' + lo.tier.n + ' member.';
  if (lo.expAt && lo.pts) m += ' Points expire ' + fmt(lo.expAt) + '.';
  lo.pc.forEach(p => { m += ' ' + p.n + ': ' + Math.min(p.have, p.need) + '/' + p.need + (p.have >= p.need ? ', next one free!' : '.'); });
  if (bd) m += ' Your birthday reward is waiting this month!'; else if (mine.length) m += ' You have ' + mine.length + ' reward' + (mine.length > 1 ? 's' : '') + ' to use in store.';
  m += ' More: ' + link;
  if (!consentOn(c.sms) && !(isObj(c.sms) && c.sms.off) && ageOf(c.dob) >= 21) {
    await custEdit(key, x => { x.sms = { ...(isObj(x.sms) ? x.sms : {}), rq: x.sms && x.sms.rq || Date.now(), via: 'POINTS reply' }; x.ph = x.ph || from; });
    m += ' Want ' + (bd ? 'offers' : 'your birthday reward & offers') + ' by text? Reply JOIN (up to ' + cfg.cap + ' msgs/mo, msg & data rates may apply, not required to buy).';
  }
  return m;
}

// =====================================================================================================
// Businesses (multi-tenant). Every business has its own database schema (t_<id>) with the same tables
// as the original business, which stays in the public schema (id 'main'). Each request runs inside the
// business it belongs to (found from the till's device token, or ?b= on public pages), and every query is
// pointed at that business's tables, so one business can never read or write another's data.
// Global tables (bb_*) hold businesses, linked tills, link codes and billing.
// =====================================================================================================
async function initGlobal() {
  await rawPool.query(`CREATE TABLE IF NOT EXISTS bb_biz (id text PRIMARY KEY, name text NOT NULL, owner text, email text, created bigint NOT NULL, status text NOT NULL,
    trial_end bigint, stores integer NOT NULL DEFAULT 1, dps integer NOT NULL DEFAULT 3, cus text, sub text, paid_until bigint, sec text, note text)`);
  await rawPool.query(`ALTER TABLE bb_biz ADD COLUMN IF NOT EXISTS tills integer`); // tills paid for (billing is per till)
  await rawPool.query(`CREATE TABLE IF NOT EXISTS bb_dev (id text PRIMARY KEY, biz text NOT NULL, loc text NOT NULL, name text, created bigint NOT NULL, seen bigint, ip text)`);
  await rawPool.query(`ALTER TABLE bb_dev ADD COLUMN IF NOT EXISTS hw text`); // this till's card terminal and receipt printer settings (JSON)
  await rawPool.query(`ALTER TABLE bb_dev ADD COLUMN IF NOT EXISTS ua text`); // which browser and computer or phone it is
  await rawPool.query(`CREATE TABLE IF NOT EXISTS bb_code (code text PRIMARY KEY, biz text NOT NULL, loc text NOT NULL, exp bigint NOT NULL, by text)`);
  await rawPool.query(`CREATE TABLE IF NOT EXISTS bb_ai (biz text NOT NULL, ym text NOT NULL, n integer NOT NULL DEFAULT 0, tin bigint NOT NULL DEFAULT 0, tout bigint NOT NULL DEFAULT 0, usd double precision NOT NULL DEFAULT 0, PRIMARY KEY (biz, ym))`);
  await rawPool.query(`CREATE TABLE IF NOT EXISTS bb_ai_set (biz text PRIMARY KEY, cap double precision, mail boolean)`);
  await rawPool.query(`ALTER TABLE bb_ai_set ADD COLUMN IF NOT EXISTS weekly boolean`);
  await rawPool.query(`ALTER TABLE bb_ai_set ADD COLUMN IF NOT EXISTS alerts boolean`);
  await rawPool.query(`CREATE TABLE IF NOT EXISTS bb_ai_alert (biz text NOT NULL, day text NOT NULL, loc text NOT NULL, kind text NOT NULL, at bigint, PRIMARY KEY (biz, day, loc, kind))`);
  await rawPool.query(`CREATE TABLE IF NOT EXISTS bb_ai_brief (biz text NOT NULL, day text NOT NULL, text text NOT NULL, at bigint NOT NULL, mailed bigint, PRIMARY KEY (biz, day))`);
  await rawPool.query(`DELETE FROM bb_code WHERE exp < $1`, [Date.now()]);
}
const bizCache = new Map();
const tillCount = async b => Number((await rawPool.query('SELECT count(*) AS n FROM bb_dev WHERE biz=$1', [b])).rows[0].n);
const tillFull = n => 'Your plan has ' + n + ' till' + (n === 1 ? '' : 's') + ', and all of them are linked. Add a till in Settings › Account & Security › Billing, or remove an old one first.';
async function bizRow(id, fresh) {
  if (id === LEGACY) return { id: LEGACY, name: 'Bill Bex', status: 'active', stores: 999, dps: 999, tills: 999, legacy: 1 };
  const c = bizCache.get(id); if (!fresh && c && Date.now() - c.at < 15000) return c.row;
  const r = (await rawPool.query('SELECT * FROM bb_biz WHERE id=$1', [id])).rows[0] || null;
  if (r) bizCache.set(id, { at: Date.now(), row: r }); else bizCache.delete(id); return r;
}
const TRIAL_STORES = 3, GRACE = 7 * 864e5, TRIAL_TILLS = Math.max(1, parseInt(process.env.TRIAL_TILLS) || 3), MAX_STORES = 100;
// Billing is per till: the Stripe subscription quantity is the number of tills paid for. Stores are free; every till counts.
// What a business may do right now: lock = can't record sales or change data (they can still sign in, export and pay).
function bizState(r) {
  if (!r) return { lock: 'unknown' };
  if (r.legacy) return { status: 'active', stores: 999, dps: 999, tills: 999 };
  const tills = r.sub ? Math.max(1, Number(r.tills) || Number(r.stores) || 1) : Math.max(Number(r.tills) || 0, TRIAL_TILLS);
  const now = Date.now(), st = { status: r.status, stores: MAX_STORES, dps: tills, tills, trialEnd: r.trial_end ? Number(r.trial_end) : null, paidUntil: r.paid_until ? Number(r.paid_until) : null };
  if (r.status === 'suspended') st.lock = 'suspended';
  else if (r.status === 'trial' && now > Number(r.trial_end || 0)) st.lock = 'trial-ended';
  else if (['canceled', 'unpaid', 'incomplete_expired'].includes(r.status)) st.lock = 'canceled';
  else if (r.status === 'past_due' && now > Number(r.paid_until || 0) + GRACE) st.lock = 'past-due';
  return st;
}
const seenAt = new Map();
async function tenantRun(req, res, next) {
  let b = LEGACY, dev = null, bad = '', lost = '';
  try {
    const dt = String(req.headers['x-bb-dev'] || '');
    if (/^[a-f0-9]{64}$/.test(dt)) {
      const r = (await rawPool.query('SELECT id,biz,loc,name,hw FROM bb_dev WHERE id=$1', [tokHash(dt)])).rows[0];
      if (r && (r.biz === LEGACY || await bizRow(r.biz))) {
        dev = r; b = r.biz;
        if (Date.now() - (seenAt.get(r.id) || 0) > 6e4) { seenAt.set(r.id, Date.now()); rawPool.query('UPDATE bb_dev SET seen=$2, ip=$3 WHERE id=$1', [r.id, Date.now(), ipOf(req)]).catch(() => {}); }
      } else { lost = tokHash(dt).slice(0, 16); if (process.env.LEGACY_OPEN === '0') bad = 'unlinked'; }
      // a till whose link is gone, where the main business is open to any browser: carry on as a browser with no link, instead of locking it out
    } else {
      const q = new URL(req.url, 'http://x').searchParams.get('b') || '';
      if (q && q !== LEGACY) { if (/^[a-z0-9]{6,12}$/.test(q) && await bizRow(q)) b = q; else bad = 'unknown'; }
    }
  } catch (e) { console.error('tenant', e.message); }
  return bctx.run({ b, dev, bad, lost }, () => next(req, res));
}
async function forEachBiz(fn) { // background jobs: run once for every business
  const one = b => new Promise(ok => bctx.run({ b }, () => ok(fn()))).catch(e => console.error('job', b, e && e.message)); // fn may return a promise, a value or nothing
  await one(LEGACY);
  try { for (const r of (await rawPool.query(`SELECT id FROM bb_biz WHERE status NOT IN ('canceled','suspended')`)).rows) await one(r.id); } catch (e) { console.error('job list', e.message); }
}
// Card terminal (PAX) and receipt printer settings of one till, kept so an admin can see and change them
// for every store from the back office, and a till gets them back if its browser data is cleared.
const HW_MODES = ['tcp', 'http', 'httppost', 'ssl', 'https', 'httpspost'];
function hwClean(h) {
  if (!isObj(h)) return null;
  const str = (v, n) => String(v ?? '').trim().slice(0, n), num = (v, d, lo, hi) => { const x = parseInt(v, 10); return x >= lo && x <= hi ? x : d; };
  const host = v => { const x = str(v, 100); return /^[A-Za-z0-9.-]*$/.test(x) ? x : ''; }, out = {};
  if (isObj(h.pax)) { const p = h.pax; out.pax = { on: p.on ? 1 : 0, ip: host(p.ip), port: num(p.port, 10009, 1, 65535), mode: HW_MODES.includes(p.mode) ? p.mode : 'http' }; }
  if (isObj(h.prn)) {
    const p = h.prn;
    out.prn = { on: p.on ? 1 : 0, name: str(p.name, 120), w: p.w == 32 ? 32 : 48, auto: p.auto ? 1 : 0, drawer: p.drawer ? 1 : 0, cx: ['win', 'ip', 'cloud'].includes(p.cx) ? p.cx : 'win',
      lang: ['escpos', 'star', 'starg', 'img'].includes(p.lang) ? p.lang : 'escpos', ip: host(p.ip), port: num(p.port, 9100, 1, 65535), pin: p.pin == 5 ? 5 : 2, cid: str(p.cid, 80) };
  }
  out.at = Date.now();
  return out;
}
function hwRead(t) { try { const h = JSON.parse(t || 'null'); return isObj(h) ? h : null; } catch (e) { return null; } }
// what kind of device a browser is, from its user agent: for names like "Till (Windows)" and the Devices list
const devKind = ua => { ua = String(ua || ''); return /iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) ? 'iPad' : /Android/.test(ua) ? (/Mobile/.test(ua) ? 'Android phone' : 'Android tablet') : /Windows/.test(ua) ? 'Windows' : /Macintosh/.test(ua) ? 'Mac' : /CrOS/.test(ua) ? 'Chromebook' : /Linux/.test(ua) ? 'Linux' : ''; };
async function newDevice(b, loc, name, req) {
  const token = crypto.randomBytes(32).toString('hex'), ua = String((req && req.headers['user-agent']) || '').slice(0, 200);
  await rawPool.query('INSERT INTO bb_dev (id,biz,loc,name,created,seen,ip,ua) VALUES ($1,$2,$3,$4,$5,$5,$6,$7)', [tokHash(token), b, loc, String(name || 'Till').slice(0, 40), Date.now(), req ? ipOf(req) : null, ua]);
  return token;
}
// Tills whose link is gone: noted once every 6 hours per till, so Settings › Locations & Devices › Tills can show it and admins get an alert
const lostSeen = new Map();
async function locsOf() { const g = (await getDoc((s, a) => pool.query(s, a), 'pos_g')) || {}; return Array.isArray(g.locs) ? g.locs : []; }
// Twilio account for this business: the original business uses Render's settings, others their own (saved sealed).
async function twCreds() {
  if (biz() === LEGACY) return { sid: process.env.TWILIO_SID, tk: process.env.TWILIO_TOKEN, from: process.env.TWILIO_FROM };
  const r = await bizRow(biz()), s = r && r.sec ? unseal(r.sec) || {} : {};
  return { sid: s.tw_sid, tk: s.tw_tok, from: s.tw_from };
}
// ---------- Stripe (subscriptions: one price per till per month; quantity = tills) ----------
// Render > Environment: STRIPE_SECRET (sk_test_... or sk_live_...), STRIPE_PRICE (price_... monthly, per till),
// STRIPE_WEBHOOK_SECRET (whsec_...). Webhook URL: https://<your site>/api/stripe/hook
const stripeOn = () => !!(process.env.STRIPE_SECRET && process.env.STRIPE_PRICE);
async function stripe(method, path, form) {
  const r = await fetch('https://api.stripe.com/v1' + path, { method, headers: { Authorization: 'Bearer ' + process.env.STRIPE_SECRET, 'Content-Type': 'application/x-www-form-urlencoded' }, body: form ? new URLSearchParams(form) : undefined });
  const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error((j.error && j.error.message) || 'Stripe ' + r.status); return j;
}
async function stripeSync(sub) { // copy a Stripe subscription onto the business
  const id = (sub.metadata && sub.metadata.biz) || null; if (!id) return;
  const qty = (sub.items && sub.items.data && sub.items.data[0] && sub.items.data[0].quantity) || 1;
  const st = { active: 'active', trialing: 'active', past_due: 'past_due', unpaid: 'unpaid', canceled: 'canceled', incomplete: 'trial', incomplete_expired: 'canceled', paused: 'suspended' }[sub.status] || sub.status;
  await rawPool.query('UPDATE bb_biz SET status=$2, tills=$3, sub=$4, cus=COALESCE($5,cus), paid_until=$6 WHERE id=$1', [id, st, qty, sub.status === 'canceled' ? null : sub.id, sub.customer || null, (sub.current_period_end || (sub.items && sub.items.data && sub.items.data[0] && sub.items.data[0].current_period_end) || 0) * 1000]);
  bizCache.delete(id);
}
async function stripeHook(req, res) {
  const raw = await new Promise((ok, bad) => { let n = 0; const ch = []; req.on('data', c => { n += c.length; if (n > 1e6) { req.destroy(); bad(new Error('big')) } else ch.push(c) }); req.on('end', () => ok(Buffer.concat(ch))); req.on('error', bad); });
  const sec = process.env.STRIPE_WEBHOOK_SECRET || '', sig = String(req.headers['stripe-signature'] || ''), parts = Object.fromEntries(sig.split(',').map(x => x.split('=')).filter(x => x.length === 2).map(([k, v]) => [k.trim(), v]));
  const want = crypto.createHmac('sha256', sec).update(parts.t + '.' + raw.toString('utf8')).digest('hex'), v1 = sig.split(',').filter(x => x.startsWith('v1=')).map(x => x.slice(3));
  if (!sec || !parts.t || Math.abs(Date.now() / 1000 - Number(parts.t)) > 600 || !v1.some(v => v.length === want.length && crypto.timingSafeEqual(Buffer.from(v), Buffer.from(want)))) return send(res, 400, 'Bad signature');
  const ev = JSON.parse(raw.toString('utf8')), o = ev.data && ev.data.object || {};
  try {
    if (ev.type === 'checkout.session.completed' && o.subscription) { const sub = await stripe('GET', '/subscriptions/' + o.subscription); if (!sub.metadata || !sub.metadata.biz) sub.metadata = { biz: o.client_reference_id }; await stripeSync(sub); }
    else if (/^customer\.subscription\./.test(ev.type)) await stripeSync(o);
    else if (ev.type === 'invoice.payment_failed' && o.subscription) { const sub = await stripe('GET', '/subscriptions/' + o.subscription); await stripeSync(sub); }
  } catch (e) { console.error('stripe hook', e.message); return send(res, 500, 'Error'); }
  return send(res, 200, { ok: true });
}
// ---------- public pages: sign up a new business ----------
const signHits = new Map();
function bizPage(title, body) { return page(title, body).replace('<main>', '<main style="max-width:520px">'); }
const BB_LOGO = '<svg viewBox="0 0 64 64" aria-hidden="true"><rect width="64" height="64" rx="16" fill="#FF5A1F"/><path d="M20 15h14.5a9 9 0 0 1 6.3 15.5A10 10 0 0 1 36 49H20Z" fill="none" stroke="#fff" stroke-width="7" stroke-linejoin="round"/></svg>';
function signShell(title, body, wide) { // the trial sign-up pages, in the website's look
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esch(title)} · Bill Bex</title><meta name="theme-color" content="#0B2545"><link rel="icon" href="/icons/icon-192.png">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Archivo:wdth,wght@62..125,400..900&display=swap" rel="stylesheet">
<style>:root{--cooler:#0B2545;--tag:#FFD60A;--bex:#FF5A1F;--ink:#121826;--ink2:#4B5567;--line:#D9DFE8}*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:var(--cooler);color:var(--ink);font:400 17px/1.55 'Archivo',system-ui,sans-serif;-webkit-font-smoothing:antialiased;display:flex;flex-direction:column}
:focus-visible{outline:3px solid var(--bex);outline-offset:3px;border-radius:6px}
header{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:20px 28px;color:#fff}
header a{color:#fff;text-decoration:none}.brand{display:flex;align-items:center;gap:10px;font:800 22px/1 'Archivo',sans-serif;font-stretch:85%}.brand svg{width:34px;height:34px}
header .lg{font-weight:600;font-size:15px;border:2px solid #fff;border-radius:10px;padding:9px 16px}header .lg:hover{background:#fff;color:var(--cooler)}
main{flex:1;display:flex;align-items:flex-start;justify-content:center;padding:24px 20px 64px}
.card{background:#fff;border-radius:16px;width:100%;max-width:${typeof wide === 'number' ? wide : wide ? 980 : 520}px;padding:34px 34px 30px;box-shadow:0 40px 80px -40px rgba(0,0,0,.6);border-top:10px solid var(--tag)}
h1{margin:0 0 10px;font-weight:850;font-stretch:68%;font-size:clamp(40px,6vw,56px);line-height:.95}
p{margin:0 0 14px;color:var(--ink2)}a{color:var(--ink)}
form{display:flex;flex-direction:column;gap:16px;margin-top:22px}
label{display:flex;flex-direction:column;gap:6px;font-weight:600;font-size:15px}
input{font:400 17px/1.3 'Archivo',sans-serif;padding:13px 14px;border:1.5px solid var(--line);border-radius:10px;width:100%;color:var(--ink)}input:focus{border-color:var(--ink);outline:none}
.ck{flex-direction:row;align-items:flex-start;gap:10px;font-weight:400;color:var(--ink2)}.ck input{width:20px;height:20px;margin-top:2px;flex:none}
.btn{display:inline-flex;align-items:center;justify-content:center;font:700 17px/1 'Archivo',sans-serif;padding:17px 26px;border-radius:12px;border:2px solid transparent;cursor:pointer;text-decoration:none;background:var(--bex);color:#fff}.btn:hover{background:#E24510}
.btn.line{background:#fff;color:var(--ink);border-color:var(--ink)}.btn.line:hover{background:var(--ink);color:#fff}
small{color:var(--ink2);font-size:14px}.perks{display:flex;flex-wrap:wrap;gap:8px;margin:4px 0 0;padding:0;list-style:none}.perks li{background:#FFF6C2;border-radius:6px;padding:5px 10px;font-size:14px;font-weight:600}
.vid{position:relative;border-radius:12px;overflow:hidden;background:#000;aspect-ratio:16/9;margin:18px 0}.vid video{width:100%;height:100%;display:block}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:center}</style></head>
<body><header><a class="brand" href="/">${BB_LOGO}Bill Bex</a><a class="lg" href="/pos">Login</a></header><main><div class="card">${body}</div></main></body></html>`;
}
// ---------- Terms of service and privacy policy (linked from the sign-up form and the website) ----------
// Contact address: SUPPORT_EMAIL, else the address in MAIL_FROM or RECEIPT_FROM.
const LEGAL_DATE = 'December 12, 2026';
function legalContact() {
  const raw = process.env.SUPPORT_EMAIL || process.env.MAIL_FROM || process.env.RECEIPT_FROM || '';
  const m = /[^\s<>"]+@[^\s<>"]+\.[a-z]{2,}/i.exec(raw); return m ? m[0] : '';
}
function legalMail() { const e = legalContact(); return e ? `<a href="mailto:${esch(e)}">${esch(e)}</a>` : 'the contact details in your Bill Bex account'; }
const legalCss = `<style>.doc h1{margin-bottom:6px}.doc h2{font-size:22px;margin:28px 0 8px;font-weight:800}.doc p,.doc li{color:#2a3140;line-height:1.6}.doc ul{padding-left:22px;margin:0 0 14px}.doc li{margin-bottom:6px}.doc .upd{color:#4B5567;font-size:15px;margin-bottom:22px}.doc nav{display:flex;gap:16px;flex-wrap:wrap;margin-top:28px;padding-top:18px;border-top:1px solid #D9DFE8;font-weight:600}</style>`;

function termsPage() {
  const price = process.env.PRICE_TEXT || 'the monthly price per till shown when you subscribe';
  return signShell('Terms of service', `${legalCss}<div class="doc"><h1>Terms of service</h1><p class="upd">Last updated ${LEGAL_DATE}</p>
<p>These terms are an agreement between you, the business using Bill Bex, and Bill Bex LLC, a Washington limited liability company ("Bill Bex", "we", "us"). They cover the Bill Bex point of sale software, its website, member pages and related services (the "Service"). By creating an account or using the Service, you agree to these terms. If you're agreeing for a company, you confirm you're allowed to bind that company.</p>

<h2>1. Your account</h2>
<ul><li>You must be at least 18 and give accurate details when you sign up.</li>
<li>You're responsible for everything done under your account, including by your employees. Keep owner PINs, passwords and device link codes private, and remove staff who no longer work for you.</li>
<li>Tell us straight away if you think someone has got into your account without permission.</li></ul>

<h2>2. Free trial</h2>
<p>New businesses get a free trial of 14 days, for up to ${TRIAL_TILLS} tills, with no card needed. At the end of the trial, the Service stops taking sales until you subscribe. Your data is kept so you can carry on where you left off.</p>

<h2>3. Subscription and payment</h2>
<ul><li>After the trial, the Service costs ${esch(price)}. Payments are taken by our payment processor, Stripe, and renew each month until you cancel.</li>
<li>The number of stores you're billed for is the number of locations in your account. Adding or removing a store changes your next bill.</li>
<li>Prices don't include taxes, which are added where the law requires.</li>
<li>If a payment fails, we'll try again. After a grace period of 7 days, the Service stops taking sales until the payment goes through.</li>
<li>We may change prices with at least 30 days' notice by email. The new price applies from your next billing period after that notice.</li>
<li>Payments are not refundable, except where the law requires a refund.</li></ul>

<h2>4. Cancelling</h2>
<p>You can cancel at any time. Your subscription stays active until the end of the period you've paid for. Before you cancel, you can download a full backup of your data from Bill Bex. See our <a href="/privacy">privacy policy</a> for how long we keep data after you cancel.</p>

<h2>5. Your data</h2>
<ul><li>Your business data, such as items, prices, sales, staff and customer records, belongs to you. We use it only to run, support, secure and improve the Service, and as our privacy policy describes.</li>
<li>You give us permission to store, copy and process your data for those purposes.</li>
<li>Keep your own copies of important records. Bill Bex lets you download backups and reports at any time.</li></ul>

<h2>6. Your customers and the law</h2>
<p>You're responsible for how you use Bill Bex with your own customers and staff, and for following the laws that apply to your business. That includes:</p>
<ul><li><b>Age-restricted products.</b> Bill Bex can help with ID checks, but you and your staff are responsible for checking age and following the rules on selling tobacco, vapor products, alcohol and other restricted items, including any rules on discounts, coupons and free items.</li>
<li><b>Text and email marketing.</b> You must have your customers' consent before sending them marketing texts or emails, honour STOP and unsubscribe requests, and follow laws such as the Telephone Consumer Protection Act and CAN-SPAM. Bill Bex records consent and handles STOP, but the messages are sent on your behalf and in your name.</li>
<li><b>Taxes.</b> You're responsible for setting the right tax rates and for filing and paying your taxes. Bill Bex's reports help, but you should check them.</li>
<li><b>Customer privacy.</b> You must tell your customers how you use their information and have a lawful reason to collect it.</li></ul>

<h2>7. Payments, hardware and other services</h2>
<ul><li>Card payments are processed by your own payment processor and card terminal, under your agreement with them. Bill Bex isn't a payment processor and isn't responsible for their service, fees or payouts.</li>
<li>If you connect other services, such as QuickBooks, Xero or WooCommerce, their own terms apply to them. You can disconnect them at any time.</li>
<li>We aren't responsible for printers, scanners, terminals or other hardware, or for your internet connection.</li></ul>

<h2>8. AI features</h2>
<p>Some features use artificial intelligence, provided by Anthropic, to write summaries and answer questions about your business. AI answers can be wrong, so check anything important before you act on it. Bill Bex only acts when a person presses a button.</p>

<h2>9. Acceptable use</h2>
<p>Don't use the Service to break the law, to sell products you're not licensed to sell, to send messages people haven't agreed to receive, to try to get into other businesses' accounts, to interfere with the Service, or to copy or resell it.</p>

<h2>10. Availability and changes</h2>
<p>We work to keep Bill Bex running, and the register keeps working for a while when the internet drops. We can't promise the Service will never be interrupted or have errors. We may change or improve features. If we make a change that significantly reduces what the Service does, we'll tell you in advance.</p>

<h2>11. Suspension and ending these terms</h2>
<p>We may suspend or close an account that breaks these terms, puts others at risk, or isn't paid. Where we reasonably can, we'll warn you first and give you a chance to download your data.</p>

<h2>12. No warranties</h2>
<p>The Service is provided "as is" and "as available". To the extent the law allows, we disclaim all warranties, express or implied, including warranties of merchantability, fitness for a particular purpose and non-infringement.</p>

<h2>13. Limit of liability</h2>
<p>To the extent the law allows, Bill Bex LLC won't be liable for lost profits, lost sales, lost data or any indirect, special or consequential damages. Our total liability for any claim about the Service is limited to the amount you paid us in the 12 months before the claim.</p>

<h2>14. Indemnity</h2>
<p>You agree to defend and cover Bill Bex LLC against claims that arise from your business, your products, your messages to customers, or your breaking these terms or the law.</p>

<h2>15. Governing law</h2>
<p>These terms are governed by the laws of the State of Washington, without regard to its conflict-of-law rules. Any dispute will be handled in the state or federal courts located in Washington, and both parties agree to those courts' jurisdiction.</p>

<h2>16. Changes to these terms</h2>
<p>We may update these terms. If a change is significant, we'll tell you by email or in Bill Bex at least 30 days before it takes effect. If you keep using the Service after that, you accept the new terms.</p>

<h2>17. Contact</h2>
<p>Questions about these terms: ${legalMail()}.</p>
<nav><a href="/privacy">Privacy policy</a><a href="/sms-terms">Text message terms</a><a href="/signup">Start free trial</a><a href="/">Bill Bex home</a></nav></div>`, 760);
}

function privacyPage() {
  return signShell('Privacy policy', `${legalCss}<div class="doc"><h1>Privacy policy</h1><p class="upd">Last updated ${LEGAL_DATE}</p>
<p>This policy explains how Bill Bex LLC ("Bill Bex", "we", "us") handles personal information. It covers two groups of people:</p>
<ul><li><b>Businesses</b> that use Bill Bex, and their owners and staff.</li>
<li><b>Shoppers</b> at those businesses, for example members of a store's rewards club.</li></ul>
<p>When a store uses Bill Bex to keep records about its shoppers, the store decides what to collect and how to use it, and we process that information for the store. If you're a shopper with a question about your information, you can contact the store directly, or contact us and we'll pass your request on.</p>

<h2>1. What we collect</h2>
<p><b>About businesses and their staff</b></p>
<ul><li>Account details: business name, store names and addresses, the owner's name and email.</li>
<li>Staff names, roles, permissions, time-clock records and sign-in PINs. PINs are stored scrambled (hashed), not as plain numbers.</li>
<li>Business records: items, prices, stock, suppliers, purchase orders, sales, refunds and reports.</li>
<li>Billing details. These are handled by Stripe; we don't receive or store full card numbers.</li></ul>
<p><b>About shoppers, when a store collects them</b></p>
<ul><li>Phone number, and if given, name, email and birthday.</li>
<li>Purchase history at that store, rewards points, member level, punch cards and savings.</li>
<li>Whether they've agreed to receive texts or emails from the store, and when.</li>
<li><b>ID checks:</b> when a store scans an ID for an age-restricted sale, Bill Bex keeps only the customer's age and the time of the check. It doesn't keep the name, address, ID number or a picture of the ID.</li>
<li><b>Card payments:</b> the card terminal and the store's payment processor handle the card. Bill Bex keeps only the last 4 digits, the card type and the approval details.</li></ul>
<p><b>Collected automatically</b></p>
<ul><li>Basic technical information, such as IP address and browser type, used for security and to keep the Service running.</li>
<li>A sign-in cookie on the member page, so shoppers can see their rewards without signing in every time. Bill Bex devices also store data in the browser so the register keeps working offline. We don't use advertising cookies or sell browsing data.</li></ul>

<h2>2. How we use it</h2>
<ul><li>To run the Service: ringing up sales, keeping stock, rewards, receipts, reports and purchase orders.</li>
<li>To send receipts, rewards updates and the store's offers, only to shoppers who agreed to receive them.</li>
<li>To bill businesses, provide support, keep accounts secure and prevent fraud.</li>
<li>To improve Bill Bex, using information about how features are used.</li>
<li>To meet legal obligations.</li></ul>
<p>We don't sell personal information, and we don't use shoppers' information to advertise to them for anyone other than the store they shopped at.</p>

<h2>3. Who we share it with</h2>
<p>We share information only with service providers that help us run Bill Bex, and only what they need:</p>
<ul><li><b>Render</b>, which hosts Bill Bex and its database.</li>
<li><b>Twilio</b>, which sends and receives text messages.</li>
<li><b>Resend</b>, which sends emails.</li>
<li><b>Stripe</b>, which handles subscription payments.</li>
<li><b>Anthropic</b>, which provides the AI features. The AI receives business summaries, such as sales totals and stock levels. It doesn't receive shoppers' phone numbers, emails, ID details or card data.</li>
<li><b>Google Fonts</b>, which supplies the typefaces on our website.</li></ul>
<p>If a store connects QuickBooks, Xero or WooCommerce, Bill Bex sends that service the information needed for the connection, under the store's own account with them.</p>
<p>We may also share information if the law requires it, to protect people's safety or our rights, or as part of a sale or merger of our business, in which case this policy continues to apply.</p>

<h2>4. Text messages and emails</h2>
<p>Stores send marketing texts and emails only to shoppers who agreed to receive them. Reply STOP to any text, or use the unsubscribe link in any email, to stop. Reply HELP for help. Message and data rates may apply. We don't share phone numbers or consent records with anyone for their own marketing. See the <a href="/sms-terms">text message terms</a>.</p>

<h2>5. How long we keep it</h2>
<ul><li>We keep business data while the account is open, including after a trial ends, so the business can pick up where it left off.</li>
<li>If a business cancels, or asks us to delete its account, we delete its data within 90 days, except records we must keep by law, such as billing records.</li>
<li>A shopper's record stays with the store while its account is open. A store or shopper can ask us to delete a shopper's record, and we'll do it within 30 days.</li></ul>

<h2>6. Security</h2>
<p>Information is sent over encrypted connections (HTTPS). PINs are hashed, connection keys for other services stay on our servers and are never sent to devices, and staff only see what their role allows. No system is perfectly secure, but we work to protect your information and will tell affected businesses about a breach as the law requires.</p>

<h2>7. Your choices and rights</h2>
<ul><li>Shoppers can see and update their details, and turn texts and emails on or off, on the store's member page.</li>
<li>Anyone can ask to see, correct or delete their personal information by contacting the store, or us at ${legalMail()}. We'll answer within 30 days. Depending on where you live, you may have further rights under your state's law, and we'll honour them.</li>
<li>Businesses can download all their data at any time.</li></ul>

<h2>8. Children</h2>
<p>Bill Bex isn't for children, and we don't knowingly collect information from anyone under 13. If you think a child's information has been collected, contact us and we'll delete it.</p>

<h2>9. Changes</h2>
<p>We may update this policy. If a change is significant, we'll tell businesses by email or in Bill Bex before it takes effect, and update the date at the top.</p>

<h2>10. Contact</h2>
<p>Bill Bex LLC, Washington, USA. Privacy questions: ${legalMail()}.</p>
<nav><a href="/terms">Terms of service</a><a href="/sms-terms">Text message terms</a><a href="/signup">Start free trial</a><a href="/">Bill Bex home</a></nav></div>`, 760);
}

async function signupPage(req, res, url) {
  const H = { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' };
  if (req.method === 'GET') return send(res, 200, signShell('Start your free trial', `<h1>Start your free trial</h1><p>14 days free, no card needed. Then ${esch(process.env.PRICE_TEXT || 'a monthly price per till')}.</p>
<ul class="perks"><li>Every feature</li><li>Up to ${TRIAL_TILLS} tills, any number of stores</li><li>Cancel any time</li></ul>
<form method="post" action="/signup" id="f"><label>Business name<input name="biz" maxlength="60" required autocomplete="organization"></label>
<label>First store name<input name="store" maxlength="40" placeholder="e.g. Main Street" required></label>
<label>Your name<input name="nm" maxlength="40" required autocomplete="name"></label>
<label>Email, for your account and billing<input name="em" type="email" required autocomplete="email"></label>
<label class="ck"><input type="checkbox" name="ok" value="1" required><span>I agree to the <a href="/terms">terms of service</a> and <a href="/privacy">privacy policy</a>.</span></label>
<input name="hp" style="display:none" tabindex="-1" autocomplete="off"><button class="btn">Start my free trial</button><small>Next you'll watch a short tour, then choose your owner PIN. This device becomes your first till.</small></form>
<p style="font-size:14px;margin-top:22px">Already use Bill Bex? <a href="/pos">Login</a>, or <a href="/pos#link">link this device as a till</a> with a code from Settings &gt; Devices.</p>`), H);
  const raw = await new Promise((ok, bad) => { let n = 0; const ch = []; req.on('data', c => { n += c.length; if (n > 8192) { req.destroy(); bad(new Error('big')) } else ch.push(c) }); req.on('end', () => ok(Buffer.concat(ch).toString())); req.on('error', bad); });
  const f = Object.fromEntries(new URLSearchParams(raw)), ip = ipOf(req), t = Date.now(), hh = (signHits.get(ip) || []).filter(x => t - x < 36e5); hh.push(t); signHits.set(ip, hh);
  if (hh.length > 4 || f.hp) return send(res, 429, signShell('Try later', '<h1>Too many sign-ups from here</h1><p>Wait an hour, then try again.</p>'), H);
  const name = String(f.biz || '').trim().slice(0, 60), store = String(f.store || '').trim().slice(0, 40) || 'Main store', nm = String(f.nm || '').trim().slice(0, 40), em = String(f.em || '').trim().toLowerCase().slice(0, 120);
  if (!name || !nm || !okEmail(em) || !f.ok) return send(res, 400, signShell('Check your details', '<h1>Some details are missing</h1><p>Fill in every field with a valid email, and tick the terms box.</p><a class="btn line" href="/signup">Back to the form</a>'), H);
  let id; do { id = crypto.randomBytes(6).toString('base64').toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 8); } while (id.length < 8 || await bizRow(id, 1));
  await rawPool.query(`CREATE SCHEMA t_${id}`);
  await bctx.run({ b: id }, async () => {
    await initDb();
    await putDoc((s, a) => pool.query(s, a), 'pos_g', { locs: [{ id: 'main', name: store }], users: [], staff: [], products: [], sup: {}, taxRate: 0, held: [], exp: [], biz: name, rcpt: { name } });
  });
  await rawPool.query('INSERT INTO bb_biz (id,name,owner,email,created,status,trial_end,stores,dps) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)', [id, name, nm, em, t, 'trial', t + 14 * 864e5, 1, 3]);
  bizCache.delete(id);
  const dev = await newDevice(id, 'main', 'First till', req);
  await bctx.run({ b: id }, () => audit('signup', nm, ip, name));
  return send(res, 200, signShell('Welcome', `<h1>Welcome to Bill Bex, ${esch(nm.split(' ')[0])}.</h1><p>${esch(name)} is ready, and your 14-day trial has started. Here's a 3-minute tour of what Bill Bex does.</p>
<div class="vid"><video id="tour" src="/site/intro.mp4" poster="/site/intro.jpg" controls playsinline preload="metadata"></video></div>
<div class="row"><a class="btn" href="/pos" id="go">Open my till</a><small>Skip the tour any time. Next you'll choose your owner PIN.</small></div>
<script>try{localStorage.setItem('bb-dev','${dev}');localStorage.setItem('bb-biz','${id}');localStorage.setItem('bb-owner',${JSON.stringify(nm).replace(/</g,'\\u003c')});localStorage.setItem('bb-email',${JSON.stringify(em).replace(/</g,'\\u003c')})}catch(e){}
const v=document.getElementById('tour');v.play().catch(()=>{});v.addEventListener('ended',()=>location.replace('/pos'));</script>`, true), H);
}
// ---------- platform console (for you, the owner of Bill Bex) ----------
// Render > Environment: PLATFORM_USER and PLATFORM_PASS. Open https://<your site>/platform
function platformAuth(req) {
  const u = process.env.PLATFORM_USER, p = process.env.PLATFORM_PASS; if (!u || !p || p.length < 12) return false;
  const m = /^Basic (.+)$/.exec(req.headers.authorization || ''); if (!m) return false;
  const [a, b] = Buffer.from(m[1], 'base64').toString().split(':'), ok = (x, y) => x && x.length === y.length && crypto.timingSafeEqual(Buffer.from(x), Buffer.from(y));
  return ok(a, u) && ok(b || '', p);
}
async function platform(req, res, url) {
  if (!platformAuth(req)) { res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="Bill Bex platform"', 'Content-Type': 'text/plain' }); return res.end(process.env.PLATFORM_PASS ? 'Sign in' : 'Set PLATFORM_USER and PLATFORM_PASS (12+ characters) in Render first.'); }
  if (req.method === 'POST') {
    const raw = await new Promise(ok => { const ch = []; req.on('data', c => ch.push(c)); req.on('end', () => ok(Buffer.concat(ch).toString())); });
    const f = Object.fromEntries(new URLSearchParams(raw)), id = String(f.id || '');
    if (f.act === 'trial') await rawPool.query(`UPDATE bb_biz SET trial_end=GREATEST(trial_end,$2)+$3, status=CASE WHEN status='trial' OR sub IS NULL THEN 'trial' ELSE status END WHERE id=$1`, [id, Date.now(), 14 * 864e5]);
    if (f.act === 'suspend') await rawPool.query(`UPDATE bb_biz SET status='suspended' WHERE id=$1`, [id]);
    if (f.act === 'resume') await rawPool.query(`UPDATE bb_biz SET status=CASE WHEN sub IS NOT NULL THEN 'active' ELSE 'trial' END WHERE id=$1`, [id]);
    if (f.act === 'dps') await rawPool.query(`UPDATE bb_biz SET tills=$2 WHERE id=$1`, [id, Math.min(500, Math.max(1, parseInt(f.v) || TRIAL_TILLS))]); // tills allowed (paid ones come from Stripe)
    if (f.act === 'stores' && !(await bizRow(id, 1) || {}).sub) await rawPool.query(`UPDATE bb_biz SET stores=$2 WHERE id=$1`, [id, Math.min(100, Math.max(1, parseInt(f.v) || 1))]);
    if (f.act === 'unlink') await rawPool.query(`DELETE FROM bb_dev WHERE id=$1`, [String(f.dev || '')]);
    if (f.act === 'backup') { backup.runNow(rawPool, { sendMail }).catch(() => {}); res.writeHead(303, { Location: '/platform' }); return res.end(); }
    bizCache.delete(id); res.writeHead(303, { Location: '/platform' + (f.back ? '?id=' + encodeURIComponent(id) : '') }); return res.end();
  }
  const rows = (await rawPool.query('SELECT * FROM bb_biz ORDER BY created DESC')).rows, devs = (await rawPool.query('SELECT id,biz,loc,name,seen,ip,created FROM bb_dev')).rows, now = Date.now();
  const net = ip => String(ip || '').split('.').slice(0, 3).join('.') || String(ip || '').split(':').slice(0, 3).join(':');
  const H = { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }, price = parseFloat(process.env.PRICE_PER_TILL || process.env.PRICE_PER_STORE || '0') || 0;
  const one = url.searchParams.get('id'), btn = (id, act, label, extra) => `<form method="post" style="display:inline"><input type="hidden" name="id" value="${esch(id)}"><input type="hidden" name="act" value="${act}">${extra || ''}<input type="hidden" name="back" value="${one ? 1 : ''}"><button style="padding:4px 8px;font-size:12px">${label}</button></form>`;
  const card = r => {
    const st = bizState(r), d = devs.filter(x => x.biz === r.id), recent = d.filter(x => now - Number(x.seen || 0) < 7 * 864e5), byLoc = {};
    recent.forEach(x => { (byLoc[x.loc] = byLoc[x.loc] || new Set()).add(net(x.ip)); });
    const shared = Object.entries(byLoc).filter(([l, s]) => s.size > 1);
    return `<tr><td><a href="/platform?id=${esch(r.id)}"><b>${esch(r.name)}</b></a><br><small>${esch(r.owner || '')} · ${esch(r.email || '')}</small></td><td>${esch(r.status)}${st.lock ? ' <b style="color:#c00">(' + st.lock + ')</b>' : ''}${r.status === 'trial' ? '<br><small>trial ends ' + new Date(Number(r.trial_end)).toLocaleDateString() + '</small>' : ''}</td>
      <td>${new Set(d.map(x => x.loc)).size}</td><td>${d.length} of ${bizState(r).tills} <small>${r.sub ? 'paid' : 'trial'}</small>${shared.length ? '<br><b style="color:#c60">⚠ ' + shared.length + ' store(s) used from more than one network this week</b>' : ''}</td><td>${new Date(Number(r.created)).toLocaleDateString()}</td>
      <td>${btn(r.id, 'trial', '+14 days trial')} ${r.status === 'suspended' ? btn(r.id, 'resume', 'Resume') : btn(r.id, 'suspend', 'Suspend')} ${btn(r.id, 'dps', 'Set tills', '<input name="v" size="2" value="' + bizState(r).tills + '">')}</td></tr>`;
  };
  if (one) {
    const r = rows.find(x => x.id === one); if (!r) return send(res, 404, 'Not found');
    const d = devs.filter(x => x.biz === one).sort((a, b) => Number(b.seen || 0) - Number(a.seen || 0));
    return send(res, 200, bizPage(r.name, `<p><a href="/platform">← All businesses</a></p><h1>${esch(r.name)}</h1><table style="width:100%;font-size:14px">${card(r)}</table><h2>Tills</h2><table style="width:100%;font-size:14px"><tr><th align=left>Till</th><th align=left>Store</th><th align=left>Last seen</th><th align=left>Network</th><th></th></tr>${d.map(x => `<tr><td>${esch(x.name || '')}</td><td>${esch(x.loc)}</td><td>${x.seen ? new Date(Number(x.seen)).toLocaleString() : '–'}</td><td>${esch(x.ip || '')}</td><td>${btn(one, 'unlink', 'Unlink', '<input type="hidden" name="dev" value="' + esch(x.id) + '">')}</td></tr>`).join('')}</table>`).replace('max-width:520px', 'max-width:1000px'), H);
  }
  const act = rows.filter(r => r.status === 'active'), mrr = act.reduce((a, r) => a + (Number(r.tills) || Number(r.stores) || 1) * price, 0);
  const bk = await backup.status(rawPool), when = t => t ? new Date(Number(t)).toLocaleString('en-US', { timeZone: process.env.BACKUP_TZ || 'America/Los_Angeles' }) : '';
  const bkHtml = `<div style="padding:12px 14px;border:1px solid #ddd;border-radius:10px;margin:0 0 16px;font-size:14px"><b>Backups</b> · ${!bk.on ? `<span style="color:#c00">off: set ${esch(bk.missing)} in Render › Environment</span>`
    : bk.busy ? 'backing up now… (refresh in a minute)' : bk.lastOk ? `last saved ${esch(when(bk.lastOk.at))}, ${(Number(bk.lastOk.bytes) / 1048576).toFixed(1)} MB · kept ${bk.keep} days` : 'on, no backup yet'}
    ${bk.last && !bk.last.ok ? `<br><span style="color:#c00">Last try failed ${esch(when(bk.last.at))}: ${esch(bk.last.err || '')}</span>` : ''}
    ${bk.on && !bk.busy ? `<form method="post" style="display:inline;margin-left:8px"><input type="hidden" name="act" value="backup"><button>Back up now</button></form>` : ''}</div>`;
  return send(res, 200, bizPage('Bill Bex platform', `${bkHtml}<h1>Businesses</h1><p>${rows.length} businesses · ${act.length} paying · ${rows.filter(r => r.status === 'trial').length} on trial${price ? ' · about $' + mrr.toFixed(0) + '/month' : ''}</p>
<table style="width:100%;font-size:14px;border-collapse:collapse" border="0" cellpadding="6"><tr><th align=left>Business</th><th align=left>Status</th><th align=left>Stores</th><th align=left>Tills</th><th align=left>Joined</th><th></th></tr>${rows.map(card).join('')}</table>`).replace('max-width:520px', 'max-width:1100px'), H);
}


// ---------- AI assistant ----------
// Bill Bex asks Anthropic's API (key in the ANTHROPIC_API_KEY environment variable, never sent to browsers).
// Rules: the AI only reads summaries that Bill Bex prepares (no card data, PINs, ID details, phone numbers or emails)
// and only answers or suggests. Anything it suggests is done by a person pressing a normal Bill Bex button.
// Spending: each business has a monthly cap (estimated from token use, kept in bb_ai). Set a hard limit in the
// Anthropic console as well. Other businesses on this server can use AI only when AI_ALL=1.
const AI_MODEL = process.env.AI_MODEL || 'claude-sonnet-5-5';
const AI_PRICE = { in: +process.env.AI_PRICE_IN || 3, out: +process.env.AI_PRICE_OUT || 15 }; // US$ per million tokens, for the estimate
const AIA = require('./ai_auth')(); // Render OIDC first, ANTHROPIC_API_KEY as the fallback (see ai_auth.js)
const aiKey = () => AIA.ready();
const aiAllowed = () => !!aiKey() && (biz() === LEGACY || process.env.AI_ALL === '1');
async function aiSettings() {
  const r = (await rawPool.query('SELECT cap,mail,weekly,alerts FROM bb_ai_set WHERE biz=$1', [biz()])).rows[0] || {};
  return { cap: Math.min(+process.env.AI_CAP_MAX || 500, Math.max(1, +r.cap || 20)), mail: !!r.mail, weekly: !!r.weekly, alerts: !!r.alerts };
}
const aiYm = () => new Date().toISOString().slice(0, 7);
async function aiUsage() { const r = (await rawPool.query('SELECT n,tin,tout,usd FROM bb_ai WHERE biz=$1 AND ym=$2', [biz(), aiYm()])).rows[0]; return r ? { n: +r.n, tin: +r.tin, tout: +r.tout, usd: +r.usd } : { n: 0, tin: 0, tout: 0, usd: 0 }; }
// Last safety net before anything goes to the AI: remove emails, phone numbers and long card-like digit runs.
const aiScrub = t => String(t).replace(/[\w.+-]+@[\w-]+\.[\w.-]+/g, '[email removed]').replace(/\b(?:\d[ -]?){13,19}\b/g, '[number removed]').replace(/(?:\+?1[ .-]?)?\(?\b\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}\b/g, '[phone removed]');
const AI_STYLE = 'Write for a busy shop owner who is not technical. Plain, short sentences. Use only the numbers in the data; never invent figures, products or people. If the data is too thin to say something, say so. Money in US dollars. Format: short lines, "- " for bullet points, **bold** for the key number or name, no tables, no headings with #. Keep it under 250 words unless asked for more. You can only suggest: the owner decides and acts in Bill Bex.';
async function aiAsk(system, content, max = 1200, raw = false) {
  if (!aiKey()) throw new Error('AI is not set up yet. Set up Render OIDC for Anthropic, or add ANTHROPIC_API_KEY in Render (Environment).');
  if (!aiAllowed()) throw new Error('AI is not available for this business yet.');
  const C = await aiSettings(), u = await aiUsage();
  if (u.usd >= C.cap) throw new Error('This month\'s AI limit ($' + C.cap + ') is used up. Raise it in Assistant > Settings.');
  const ac = new AbortController(), t = setTimeout(() => ac.abort(), 90000);
  let r, j, how = 'key';
  const body = JSON.stringify({ model: AI_MODEL, max_tokens: max, system: raw ? system : system + '\n\n' + AI_STYLE, messages: [{ role: 'user', content }] });
  try {
    for (let tries = 0; tries < 2; tries++) {
      const a = await AIA.headers(); how = a.mode;
      r = await fetch(AIA.base() + '/v1/messages', { method: 'POST', signal: ac.signal, headers: { 'content-type': 'application/json', 'anthropic-version': '2023-06-01', ...a.h }, body });
      j = await r.json().catch(() => null);
      if (r.status === 401 && how === 'oidc' && !tries) { AIA.drop(); continue; } // the access token ran out early: swap once more
      break;
    }
  } catch (e) { throw new Error(e.name === 'AbortError' ? 'The AI took too long to answer. Try again.' : /Render|Anthropic refused|not set up/.test(e.message) ? e.message : 'Could not reach the AI service. Try again.'); }
  finally { clearTimeout(t); }
  if (!r.ok || !j) { console.error('ai', r.status, j && j.error); throw new Error(r.status === 401 ? (how === 'oidc' ? 'Anthropic did not accept the Render sign-in. Check the federation rule in the Claude Console.' : 'The AI key in Render is not valid.') : r.status === 429 ? 'The AI service is busy or your Anthropic limit is reached. Try again later.' : 'The AI service had a problem (' + r.status + '). Try again.'); }
  const ti = +((j.usage || {}).input_tokens) || 0, to = +((j.usage || {}).output_tokens) || 0, usd = (ti * AI_PRICE.in + to * AI_PRICE.out) / 1e6;
  await rawPool.query(`INSERT INTO bb_ai (biz,ym,n,tin,tout,usd) VALUES ($1,$2,1,$3,$4,$5) ON CONFLICT (biz,ym) DO UPDATE SET n=bb_ai.n+1, tin=bb_ai.tin+$3, tout=bb_ai.tout+$4, usd=bb_ai.usd+$5`, [biz(), aiYm(), ti, to, usd]);
  return (Array.isArray(j.content) ? j.content : []).filter(b => b && b.type === 'text').map(b => b.text).join('\n').trim();
}
// What each Assistant card asks. The browser prepares the numbers (it already has them for the Insights page).
const AI_KINDS = {
  reorder: 'You help a shop owner decide what to reorder. The data lists items running low at one store with daily sales, stock on hand, days of stock left, suggested quantity and supplier. Say which to order first and why, group by supplier, and point out anything odd (e.g. a big suggested quantity for a slow item). Mention that "Create draft orders" makes the purchase orders for review.',
  dead: 'You help a shop owner with slow and dead stock. The data lists items with stock but no sales recently at this store, the money tied up, and how the same items sell at the owner\'s other stores. Suggest what to move to another store, what to discount, and what to stop reordering. Be specific with item names.',
  money: 'You help a shop owner spot possible cash problems or theft. The data has, per employee, refunds, returns, discounts, no-sale drawer openings and drawer count differences for recent days. Point out patterns worth a closer look, and say clearly that these are things to check, not proof of wrongdoing. If nothing stands out, say so.',
  margin: 'You help a shop owner with prices and profit. The data lists items sold below cost or with thin margins, category margins this month vs last month, and high-demand items. Suggest price checks and changes, and explain the profit effect simply.',
  staff: 'You help a shop owner plan staffing. The data has average sales and orders by weekday and hour for one store, and which hours had only one cashier. Point out the busiest and quietest times and suggest when to add or cut staff. Keep it practical.',
  promo: 'You help a shop owner with promotion ideas. The data has items often bought together, slow hours, slow items with stock, and the promotions already running. Suggest 3 to 5 specific promotions (bundle, buy X get Y, happy hour, clearance) with item names and a simple reason. Mention they can be set up in Settings > Promotions.',
  winback: 'You write marketing messages for a shop. The data has the business name, how many customers have not visited in a while, and loyalty details. Write two drafts: a text message (under 160 characters, includes "Reply STOP to opt out") and a short email (subject line and 3 to 5 sentences). Friendly, no pressure, no made-up discounts unless the data gives one; if none, use a placeholder like [your offer]. Then one line on who to send it to.',
  id: 'You help a shop owner check age-verification habits. The data has, per employee and store, how many sales needed an ID check, how many had the ID scanned and how many did not. Point out who and where checks are being skipped, and suggest a simple fix. Do not give legal advice.',
  ask: 'You answer a shop owner\'s question about their business using only the data provided (sales by store, day, item, category, employee and hour, stock and customers counts). If the data cannot answer it, say what is missing.',
};
const AI_HELP = `You help employees and owners use Bill Bex, a point of sale. Answer how-to questions in a few numbered steps using these menu names. If you are not sure, say so and suggest asking an admin. Never ask for or repeat passwords, PINs or card numbers.
Bill Bex basics: Sell screen (scan or tap items, Pay, Cash/Card/Split/EBT; More menu has Reprint receipt, returns, cash in/out, no sale). Card payments go to the PAX card terminal if set up (Settings > Card terminal); if the terminal can't be reached the cashier can Try again or record a payment put through on the terminal. Returns: find the sale (Reports or More > returns), choose items, refund cash/card/store credit. Age-restricted items need the customer's ID scanned at payment. Receive: receive a delivery, scan items, add invoice photos; employees' deliveries wait for admin approval. Count: count stock. Inventory: items, stock, prices per store. Orders: purchase orders to suppliers. Daily / Drawer: end of day; employees enter counted cash only, then sign. Time: clock in and out. Settings (admins): store, staff and access, tax, receipt printer, card terminal, devices (tills), promotions, loyalty, end-of-day approval. Assistant (admins): AI summaries and suggestions.`;
// Morning summary: built on the server from the saved sales, so it can also be emailed before anyone opens Bill Bex.
async function aiBriefData() {
  const q = (s, a) => pool.query(s, a), g = (await getDoc(q, 'pos_g')) || {}, cfg = await mktCfg(q), p = ymOf(cfg.tz);
  const today = p ? p.year + '-' + p.month + '-' + p.day : new Date().toISOString().slice(0, 10);
  const day = n => new Date(Date.parse(today + 'T12:00:00Z') - n * 864e5).toISOString().slice(0, 10);
  const y = day(1), wk = day(8), R1 = await rangeReport(y, y, null), R0 = await rangeReport(wk, wk, null), R7 = await rangeReport(day(7), y, null);
  const tot = (L, k) => { const d = L.days[k] || {}; return { orders: d.orders || 0, net: r2s((d.gross || 0) - (d.disc || 0) - (d.refNet || 0)), cash: r2s(d.cash || 0), card: r2s(d.card || 0), refunds: r2s(d.refunds || 0) }; };
  const stores = R1.locs.map((L, i) => ({ store: L.name, yesterday: tot(L, y), sameDayLastWeek: tot(R0.locs[i] || { days: {} }, wk),
    last7days: { orders: Object.values((R7.locs[i] || {}).days || {}).reduce((a, d) => a + d.orders, 0), net: r2s(Object.values((R7.locs[i] || {}).days || {}).reduce((a, d) => a + d.gross - d.disc - d.refNet, 0)) },
    topItemsYesterday: Object.entries(L.items).sort((a, b) => b[1].r - a[1].r).slice(0, 5).map(([n, o]) => ({ item: n, qty: o.q, sales: r2s(o.r) })) }));
  const { out } = await lowList();
  const waiting = { stockOrderRequests: Object.keys(isObj(g.orq) ? g.orq : {}).length, transferRequests: Object.keys(isObj(g.xfq) ? g.xfq : {}).length, deliveriesToApprove: Object.keys(isObj(g.rcvq) ? g.rcvq : {}).length, stockCountsToApprove: Object.keys(isObj(g.cntq) ? g.cntq : {}).length };
  return { business: cfg.name, date: y, weekday: new Date(y + 'T12:00:00Z').toLocaleDateString('en-US', { weekday: 'long', timeZone: 'UTC' }), stores, lowStock: { count: out.length, items: out.slice(0, 15).map(x => ({ store: x.loc, item: x.name, left: x.n })) }, waitingForAdmin: waiting, today };
}
const AI_BRIEF = 'Write a morning summary for the owner about yesterday. Start with one line on how yesterday went across all stores compared with the same day last week. Then one short line per store. Then what needs attention today: low stock (name the most important items) and anything waiting for admin approval. End with one practical suggestion. Under 180 words.';
async function aiBrief(force, peek) {
  const D = await aiBriefData(), have = (await rawPool.query('SELECT text,at FROM bb_ai_brief WHERE biz=$1 AND day=$2', [biz(), D.today])).rows[0];
  if (have && !force) return { text: have.text, at: +have.at, day: D.date };
  if (peek) return { none: 1 }; // only show a summary already written today: opening Insights never costs AI money
  const text = await aiAsk(AI_BRIEF, 'Data:\n' + JSON.stringify(D), 700);
  await rawPool.query(`INSERT INTO bb_ai_brief (biz,day,text,at) VALUES ($1,$2,$3,$4) ON CONFLICT (biz,day) DO UPDATE SET text=$3, at=$4`, [biz(), D.today, text, Date.now()]);
  return { text, at: Date.now(), day: D.date };
}
const mdHtml = t => escH(t).replace(/\*\*(.+?)\*\*/g, '<b>$1</b>').split('\n').map(l => /^\s*[-•]\s+/.test(l) ? '<li>' + l.replace(/^\s*[-•]\s+/, '') + '</li>' : l ? '<p style="margin:6px 0">' + l + '</p>' : '').join('').replace(/(<li>.*?<\/li>)+/g, m => '<ul style="margin:4px 0 8px;padding-left:20px">' + m + '</ul>');
async function aiBriefJob() {
  if (!aiAllowed() || !mailOn()) return;
  const C = await aiSettings(); if (!C.mail) return;
  const q = (s, a) => pool.query(s, a), cfg = await mktCfg(q), p = ymOf(cfg.tz); if (!p || +p.hour < 7) return;
  const today = p.year + '-' + p.month + '-' + p.day, sent = (await rawPool.query('SELECT mailed FROM bb_ai_brief WHERE biz=$1 AND day=$2', [biz(), today])).rows[0];
  if (sent && sent.mailed) return;
  const g = (await getDoc(q, 'pos_g')) || {}, to = rptCfg(g).to; if (!to.length) return;
  const B = await aiBrief(false), subject = 'Morning summary - ' + cfg.name;
  const html = '<div style="font:15px/1.5 system-ui,sans-serif;max-width:600px;color:#111"><div style="height:6px;background:#FF5A1F;border-radius:3px"></div><h2 style="margin:14px 0 2px">Good morning</h2><div style="color:#666;margin-bottom:10px">' + escH(cfg.name) + ' · ' + escH(B.day) + '</div>' + mdHtml(B.text) + '<p style="color:#888;font-size:13px;margin-top:18px">Written by AI from your Bill Bex sales. Check the numbers in Bill Bex before acting. <a href="' + APP_URL + '/pos">Open Bill Bex</a></p></div>';
  for (const e of to) await emailSend(e, subject, B.text + '\n\nOpen Bill Bex: ' + APP_URL + '/pos', html);
  await rawPool.query('UPDATE bb_ai_brief SET mailed=$3 WHERE biz=$1 AND day=$2', [biz(), today, Date.now()]);
}
setInterval(() => forEachBiz(() => aiBriefJob().catch(e => console.error('ai brief', e.message))), 30 * 6e4).unref();
// ---- More assistants (same rules: summaries in, suggestions out, a person decides) ----
Object.assign(AI_KINDS, {
  holiday: 'You help a shop owner get ready for upcoming holidays and events. The data lists the next events and, for each, how items sold around the same event last year compared with a normal week, plus today\'s stock and current daily sales. Say which events matter, which items to stock up on and roughly how many, and when to order. If there is no sales history from last year, say so and give general advice only.',
  balance: 'You help a shop owner with several stores move stock to where it sells. The data lists suggested moves (item, from store, to store, quantity) with each store\'s stock and 30-day sales. Explain the plan simply, say which moves matter most, and flag any move that looks risky. Mention that "Send moves for approval" creates transfer requests to approve in Inventory.',
  supplier: 'You help a shop owner watch supplier prices. The data lists cost changes from deliveries received, grouped by supplier, with the shelf price and margin now. Say which suppliers raised prices the most, which items now have thin margins, and suggest shelf price updates or talking to the supplier.',
  shrink: 'You help a shop owner find stock loss (shrinkage). The data compares stock counts with what Bill Bex expected, by store, category, item and counting employee (numbered, not named). Point out where stock is going missing, what it costs, and practical steps (count more often, move items behind the counter, check receiving). Say clearly these are patterns to check, not proof of theft.',
  pnl: 'You explain profit to a shop owner simply. The data has, per store for the last 30 days, net sales, cost of goods, gross profit, staff hours, and the business expenses recorded in Bill Bex. Give a plain profit-and-loss picture, compare stores, and say where the money goes. Mention that expenses not entered in Bill Bex are not included.',
  eod: 'You help an owner understand one day\'s cash drawer at one store before approving the Z report. The data has expected and counted cash per employee (numbered), cash refunds and returns, cash in and out, no-sale drawer openings and card totals. Explain likely reasons for any difference and what to check. Do not accuse anyone.',
  cleanup: 'You help tidy up a shop\'s item list. The data lists possible duplicates, items missing a cost or category, category names that differ only slightly, and items with no barcode. Say what to fix first and why it matters (reports, reorders, profit). Keep it short and practical.',
  weekly: 'Write a weekly owner report. Start with one line on how last week went across all stores compared with the week before. Then per store: net sales and change, best items, items that dropped, and staff hours vs sales. End with three specific things to do this week. Under 300 words.',
});
// Assistants that answer with data for Bill Bex to show or fill in (the person still confirms)
const AI_JSON = {
  sched: { max: 2500, sys: 'You draft a weekly staff schedule for a shop. Use the busy hours, the opening hours seen in sales, the employees (numbered, not named) with their usual hours, and last week\'s shifts. Cover busy times with more people and keep each person near their usual weekly hours. Reply with JSON only: {"shifts":[{"employee":"Employee 1","day":"Mon","start":"09:00","end":"17:00"}],"notes":"one or two sentences"}. Days Mon to Sun, 24-hour times.' },
  search: { max: 400, sys: 'Turn a shop owner\'s request into item-list filters. Reply with JSON only, using any of: {"text": string (words in the item name), "category": string, "supplier": string, "minPrice": number, "maxPrice": number, "minStock": number, "maxStock": number, "noSalesDays": number (no sales in this many days), "minMarginPct": number, "maxMarginPct": number, "sort": "stock"|"price"|"sales"|"name"}. Leave out anything not asked for. Use the category and supplier names given when they match.' },
  desc: { max: 3500, sys: 'You write short online product descriptions for a retail shop\'s web store. For each item write 2 to 3 plain sentences: what it is, flavour or size or strength if the name shows it, and who it is for. No health or safety claims, no claims about quitting smoking, nothing aimed at under-21s, no made-up details beyond the name, category and price. Reply with JSON only: {"items":[{"id": number, "desc": string}]}.' },
};
async function aiJson(kind, data, q) {
  const J = AI_JSON[kind], t = await aiAsk(J.sys, aiScrub((q ? 'Request: ' + q + '\n\n' : '') + 'Data:\n' + JSON.stringify(data)), J.max, true);
  try { const j = JSON.parse((t.match(/\{[\s\S]*\}/) || ['null'])[0]); if (isObj(j)) return j; } catch (e) {}
  throw new Error('The AI answer could not be read. Try again.');
}
// Weekly owner report: last Monday-Sunday vs the week before, built on the server so it can be emailed on Monday.
async function aiWeekData() {
  const q = (s, a) => pool.query(s, a), cfg = await mktCfg(q), p = ymOf(cfg.tz), today = p ? p.year + '-' + p.month + '-' + p.day : new Date().toISOString().slice(0, 10);
  const dt = Date.parse(today + 'T12:00:00Z'), dow = (new Date(dt).getUTCDay() + 6) % 7, d = n => new Date(dt - n * 864e5).toISOString().slice(0, 10);
  const a = d(dow + 7), b = d(dow + 1), a0 = d(dow + 14), b0 = d(dow + 8), W = await rangeReport(a, b, null), W0 = await rangeReport(a0, b0, null);
  const sum = L => { const v = Object.values((L || {}).days || {}); return { orders: v.reduce((x, y) => x + y.orders, 0), net: r2s(v.reduce((x, y) => x + y.gross - y.disc - y.refNet, 0)) }; };
  const hrs = {}; for (const r of (await q(`SELECT id,data FROM pos_docs WHERE id LIKE ANY($1)`, [[...Array(7)].map((_, i) => 'pos\\_T\\_' + d(dow + 1 + i))])).rows)
    for (const s of Object.values(isObj(r.data && r.data.sh) ? r.data.sh : {})) if (isObj(s) && s.in && s.out) hrs[s.loc || 'main'] = (hrs[s.loc || 'main'] || 0) + Math.max(0, (s.out - s.in) / 36e5 - (+s.bm || 0) / 60);
  const stores = W.locs.map((L, i) => { const P0 = (W0.locs[i] || { items: {} }).items, it = Object.entries(L.items);
    return { store: L.name, lastWeek: sum(L), weekBefore: sum(W0.locs[i]), staffHours: Math.round(hrs[L.id] || 0), bestItems: it.sort((x, y) => y[1].r - x[1].r).slice(0, 6).map(([n, o]) => ({ item: n, qty: o.q, sales: r2s(o.r) })),
      biggestDrops: Object.entries(P0).map(([n, o]) => ({ item: n, before: r2s(o.r), now: r2s((L.items[n] || { r: 0 }).r) })).filter(x => x.before > 0).sort((x, y) => (x.now - x.before) - (y.now - y.before)).slice(0, 5) }; });
  return { business: cfg.name, week: a + ' to ' + b, stores, lowStockItems: (await lowList()).out.length, key: 'W' + a };
}
async function aiWeekly(force) {
  const D = await aiWeekData(), have = (await rawPool.query('SELECT text,at FROM bb_ai_brief WHERE biz=$1 AND day=$2', [biz(), D.key])).rows[0];
  if (have && !force) return { text: have.text, at: +have.at, week: D.week };
  const text = await aiAsk(AI_KINDS.weekly, 'Data:\n' + JSON.stringify(D), 900);
  await rawPool.query(`INSERT INTO bb_ai_brief (biz,day,text,at) VALUES ($1,$2,$3,$4) ON CONFLICT (biz,day) DO UPDATE SET text=$3, at=$4`, [biz(), D.key, text, Date.now()]);
  return { text, at: Date.now(), week: D.week };
}
async function aiWeeklyJob() {
  if (!aiAllowed() || !mailOn()) return;
  const C = await aiSettings(); if (!C.weekly) return;
  const q = (s, a) => pool.query(s, a), cfg = await mktCfg(q), p = ymOf(cfg.tz); if (!p || +p.hour < 7) return;
  if (new Date(Date.parse(p.year + '-' + p.month + '-' + p.day + 'T12:00:00Z')).getUTCDay() !== 1) return; // Mondays
  const D = await aiWeekData(), row = (await rawPool.query('SELECT mailed FROM bb_ai_brief WHERE biz=$1 AND day=$2', [biz(), D.key])).rows[0]; if (row && row.mailed) return;
  const to = rptCfg((await getDoc(q, 'pos_g')) || {}).to; if (!to.length) return;
  const B = await aiWeekly(false), html = '<div style="font:15px/1.5 system-ui,sans-serif;max-width:600px;color:#111"><div style="height:6px;background:#FF5A1F;border-radius:3px"></div><h2 style="margin:14px 0 2px">Your week</h2><div style="color:#666;margin-bottom:10px">' + escH(cfg.name) + ' · ' + escH(B.week) + '</div>' + mdHtml(B.text) + '<p style="color:#888;font-size:13px;margin-top:18px">Written by AI from your Bill Bex sales. Check the numbers in Bill Bex before acting. <a href="' + APP_URL + '/pos">Open Bill Bex</a></p></div>';
  for (const e of to) await emailSend(e, 'Weekly report - ' + cfg.name, B.text + '\n\nOpen Bill Bex: ' + APP_URL + '/pos', html);
  await rawPool.query('UPDATE bb_ai_brief SET mailed=$3 WHERE biz=$1 AND day=$2', [biz(), D.key, Date.now()]);
}
setInterval(() => forEachBiz(() => aiWeeklyJob().catch(e => console.error('ai weekly', e.message))), 30 * 6e4).unref();
// Live alerts during the day (rules only, no AI cost): a store far below a normal day by this time, or no card
// sales when there usually are some (card terminal problem?). One email per store, kind and day.
async function aiAlertJob() {
  if (!mailOn()) return;
  const C = await aiSettings(); if (!C.alerts) return;
  const q = (s, a) => pool.query(s, a), cfg = await mktCfg(q), p = ymOf(cfg.tz); if (!p || +p.hour < 11 || +p.hour >= 20) return;
  const today = p.year + '-' + p.month + '-' + p.day, dt = Date.parse(today + 'T12:00:00Z'), past = [7, 14, 21, 28].map(n => new Date(dt - n * 864e5).toISOString().slice(0, 10));
  const mins = t => { const x = ymOf(cfg.tz, new Date(t)); return x ? +x.hour * 60 + (+new Intl.DateTimeFormat('en-US', { timeZone: cfg.tz, minute: 'numeric' }).format(new Date(t))) : 0; }, now = +p.hour * 60 + (+new Intl.DateTimeFormat('en-US', { timeZone: cfg.tz, minute: 'numeric' }).format(new Date()));
  const g = (await getDoc(q, 'pos_g')) || {}, to = rptCfg(g).to; if (!to.length) return;
  const pay = (s, m) => Array.isArray(s.pays) ? s.pays.filter(x => isObj(x) && x.m === m).reduce((a, x) => a + (+x.a || 0), 0) : s.method === m ? (+s.total || 0) : 0;
  for (const l of (Array.isArray(g.locs) ? g.locs : [])) {
    const tot = async k => { const d = await getDoc(q, 'pos_S_' + l.id + '_' + k); const o = { net: 0, n: 0, card: 0 }; for (const s of Object.values(isObj(d && d.sales) ? d.sales : {})) if (isObj(s) && !s.refunded && mins(s.at) <= now) { o.n++; o.net += (+s.sub || 0) - (+s.d || 0); o.card += pay(s, 'card'); } return o; };
    const T = await tot(today), B = await Promise.all(past.map(tot)), base = { net: B.reduce((a, x) => a + x.net, 0) / 4, n: B.reduce((a, x) => a + x.n, 0) / 4, card: B.reduce((a, x) => a + x.card, 0) / 4 };
    const al = [];
    if (base.net >= 100 && base.n >= 5 && T.net < base.net * 0.5) al.push(['slow', 'Sales at ' + l.name + ' are ' + Math.round((1 - T.net / base.net) * 100) + '% below a normal ' + new Date(dt).toLocaleDateString('en-US', { weekday: 'long', timeZone: 'UTC' }) + ' by this time ($' + T.net.toFixed(2) + ' vs about $' + base.net.toFixed(2) + '). Is the store open and are the tills and card terminal working?']);
    if (base.net > 0 && base.card / base.net >= 0.3 && T.n >= 5 && T.card === 0) al.push(['card', 'No card sales at ' + l.name + ' today after ' + T.n + ' orders. Usually about ' + Math.round(base.card / base.net * 100) + '% of sales are on card. Check the card terminal and the Bill Bex Bridge.']);
    for (const [kind, msg] of al) {
      const r = await rawPool.query('INSERT INTO bb_ai_alert (biz,day,loc,kind,at) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING', [biz(), today, l.id, kind, Date.now()]); if (!r.rowCount) continue;
      for (const e of to) await emailSend(e, 'Bill Bex alert: ' + l.name, msg + '\n\nOpen Bill Bex: ' + APP_URL + '/pos', '<div style="font:15px/1.5 system-ui,sans-serif;max-width:600px"><p><b>' + escH(l.name) + '</b></p><p>' + escH(msg) + '</p><p><a href="' + APP_URL + '/pos">Open Bill Bex</a></p></div>');
    }
  }
}
setInterval(() => forEachBiz(() => aiAlertJob().catch(e => console.error('ai alert', e.message))), 20 * 6e4).unref();


// ---------- Low-stock email ----------
// pos_g.lsa = {on, to}. Every hour, per business: items at or below their low-stock level (p.min, default 5) at any store.
// One email a day at most, and only when something new is low. What was last sent is kept in pos_lsx (server only).
async function lowList() {
  const q = (s, a) => pool.query(s, a), g = (await getDoc(q, 'pos_g')) || {}, out = [];
  const ps = (Array.isArray(g.products) ? g.products : []).filter(p => isObj(p) && !p.nt && Number.isInteger(p.id));
  for (const l of (Array.isArray(g.locs) ? g.locs : [])) {
    const d = (await getDoc(q, 'pos_L_' + l.id)) || {}, st = isObj(d.stock) ? d.stock : {};
    for (const p of ps) { const n = Number(st[p.id]) || 0, m = p.min > 0 ? p.min : 5; if (n <= m) out.push({ k: l.id + ':' + p.id, loc: l.name, name: p.name, n, m, sup: p.sup || '' }); }
  }
  return { g, out };
}
function lowMail(g, L) {
  const by = {}; L.forEach(x => (by[x.loc] = by[x.loc] || []).push(x));
  const name = biz() === LEGACY ? 'Bill Bex' : 'your stores';
  const text = Object.entries(by).map(([loc, a]) => loc + '\n' + a.map(x => '  ' + x.name + ': ' + x.n + ' left (low at ' + x.m + ')' + (x.sup ? ' · ' + x.sup : '')).join('\n')).join('\n\n');
  const html = '<div style="font-family:system-ui,sans-serif;font-size:15px;color:#222"><p>These items are running low at ' + escH(name) + ':</p>' + Object.entries(by).map(([loc, a]) => '<h3 style="margin:16px 0 6px">' + escH(loc) + '</h3><table style="border-collapse:collapse">' + a.map(x => '<tr><td style="padding:3px 14px 3px 0">' + escH(x.name) + '</td><td style="padding:3px 14px 3px 0;font-weight:700;color:' + (x.n <= 0 ? '#c62828' : '#222') + '">' + (x.n <= 0 ? 'Sold out' : x.n + ' left') + '</td><td style="color:#777">' + escH(x.sup) + '</td></tr>').join('') + '</table>').join('') + '<p style="margin-top:18px"><a href="' + escH(APP_URL + '/pos') + '">Open Bill Bex</a> to reorder. You can turn these emails off in Inventory › Low-stock email.</p></div>';
  return { subject: L.length + ' item' + (L.length === 1 ? '' : 's') + ' running low', text: 'These items are running low:\n\n' + text + '\n\nOpen Bill Bex to reorder: ' + APP_URL + '/pos', html };
}
async function lowStockJob() {
  if (!mailOn()) return;
  const { g, out } = await lowList(), c = isObj(g.lsa) ? g.lsa : {};
  if (!c.on || !okEmail(c.to)) return;
  const q = (s, a) => pool.query(s, a), was = (await getDoc(q, 'pos_lsx')) || {}, sent = isObj(was.sent) ? was.sent : {}, now = Date.now();
  const fresh = out.filter(x => !sent[x.k]);
  if (fresh.length && now - (was.at || 0) > 20 * 36e5) {
    const m = lowMail(g, out); await sendMail(c.to, m.subject, m.text, m.html);
    await putDoc(q, 'pos_lsx', { at: now, sent: Object.fromEntries(out.map(x => [x.k, now])) });
  } else if (Object.keys(sent).some(k => !out.some(x => x.k === k))) { // items that recovered can alert again later
    await putDoc(q, 'pos_lsx', { at: was.at || 0, sent: Object.fromEntries(out.filter(x => sent[x.k]).map(x => [x.k, sent[x.k]])) });
  }
}
// Google review requests (pos_g.rev settings). The till queues one after a sale (pos_mkt.revq); this job sends the
// due ones by text or email, only to customers who confirmed consent and are 21+, at most once per customer per
// rev.every days, texts only 8am-8pm and within the monthly text limit. Each link goes through /r so opens are counted.
const revCfg = g => { const r = isObj(g.rev) ? g.rev : {}; return { on: !!r.on, ch: ['sms', 'email', 'both'].includes(r.ch) ? r.ch : 'sms', delay: Math.min(48, Math.max(0, +r.delay || 0)), every: Math.min(3650, Math.max(30, +r.every || 180)), links: isObj(r.links) ? r.links : {}, msg: String(r.msg || 'Thanks for visiting {store}! Would you leave us a quick Google review? {link}').slice(0, 300) }; };
const okLink = u => typeof u === 'string' && /^https:\/\/[^\s<>"']+$/i.test(u) && u.length < 400;
let revBusy = new Set();
async function revJob() {
  if (revBusy.has(biz())) return; revBusy.add(biz());
  try {
    const q = (s, a) => pool.query(s, a), md0 = (await getDoc(q, 'pos_mkt')) || {}, now = Date.now();
    const due = (Array.isArray(md0.revq) ? md0.revq : []).filter(x => isObj(x) && x.due <= now);
    if (!due.length) return;
    const g = (await getDoc(q, 'pos_g')) || {}, R = revCfg(g), cfg = await mktCfg(q), cust = ((await getDoc(q, 'pos_cust')) || {}).cust || {};
    const hist = isObj(md0.hist) ? { ...md0.hist } : {}, done = new Set(), asked = {}, log = [];
    for (const x of due) {
      const drop = why => { done.add(x.id); log.push({ id: x.id, at: now, k: x.k, loc: x.loc, ok: 0, why }); };
      if (!R.on) { drop('review requests turned off'); continue; }
      if (now - x.due > 3 * 864e5) { drop('too old'); continue; }
      const c = cust[x.k], link = R.links[x.loc];
      if (!isObj(c) || ageOf(c.dob) < 21) { drop('not 21+ or removed'); continue; }
      if (!okLink(link)) { drop('no review link for the store'); continue; }
      const h = (hist[x.k] = (Array.isArray(hist[x.k]) ? hist[x.k] : []).filter(y => now - y.t < 30 * 864e5));
      const canSms = consentOn(c.sms) && !!c.ph && h.filter(y => y.ch === 'sms').length < cfg.cap, canEml = consentOn(c.eml) && !!c.em && !!cfg.addr && h.filter(y => y.ch === 'email').length < 8;
      const ch = R.ch === 'sms' ? (canSms ? 'sms' : '') : R.ch === 'email' ? (canEml ? 'email' : '') : (canSms ? 'sms' : canEml ? 'email' : '');
      if (!ch) { drop('not subscribed or monthly limit reached'); continue; }
      if (ch === 'sms' && quietNow(cfg.tz)) continue; // stays queued until 8am
      const url = base() + '/r?t=' + mtok('r', x.id) + bq('&');
      const fill = t => String(t).replace(/\{(name|store|link)\}/g, (_, k) => ({ name: c.nm ? String(c.nm).split(' ')[0] : 'Hi', store: cfg.name, link: url }[k]));
      let err = '';
      if (ch === 'sms') {
        const body = cfg.name + ': ' + fill(R.msg).trim() + ' Reply STOP to opt out';
        if (SHAFT.test(body)) { drop('blocked words'); continue; }
        err = await smsSend(c.ph, body);
      } else {
        const unsub = base() + '/u?t=' + mtok('u', x.k) + bq('&'), text = fill(R.msg);
        err = await emailSend(c.em, 'How did we do? - ' + cfg.name, text + '\n\nUnsubscribe: ' + unsub + '\n' + cfg.name + '\n' + cfg.addr,
          '<div style="font:15px/1.5 system-ui,sans-serif;max-width:520px"><p>' + esch(fill(R.msg).replace(url, '')).replace(/\n/g, '<br>') + '</p><p><a href="' + url + '" style="display:inline-block;background:#FF5A1F;color:#fff;text-decoration:none;font-weight:700;padding:12px 20px;border-radius:12px">Leave a Google review</a></p><p style="color:#888;font-size:12px">' + esch(cfg.name) + '<br>' + esch(cfg.addr) + '<br><a href="' + unsub + '">Unsubscribe</a></p></div>', unsub);
      }
      done.add(x.id);
      if (err) log.push({ id: x.id, at: now, k: x.k, loc: x.loc, ch, ok: 0, why: err.slice(0, 80) });
      else { h.push({ t: Date.now(), ch, c: 'rev' }); asked[x.k] = Date.now(); log.push({ id: x.id, at: Date.now(), k: x.k, loc: x.loc, ch, ok: 1 }); }
      await new Promise(ok => setTimeout(ok, 250));
    }
    if (!done.size) return;
    await tx(async qq => {
      const d = (await getDoc(qq, 'pos_mkt')) || {};
      d.revq = (Array.isArray(d.revq) ? d.revq : []).filter(x => !done.has(x.id));
      d.rev = { ...(isObj(d.rev) ? d.rev : {}), ...asked };
      d.hist = { ...(isObj(d.hist) ? d.hist : {}), ...Object.fromEntries(Object.keys(hist).filter(k => due.some(x => x.k === k)).map(k => [k, hist[k]])) };
      d.revlog = [...(Array.isArray(d.revlog) ? d.revlog : []), ...log].slice(-1000);
      await putDoc(qq, 'pos_mkt', d);
    });
  } catch (e) { console.error('reviews', e.message); } finally { revBusy.delete(biz()); }
}
setInterval(() => forEachBiz(revJob), 5 * 6e4).unref();

// ---------------- Monthly sales and tax reports by email (pos_g.rptm) ----------------
// On the chosen day of each month (store time zone, after 7am) the server emails last month's sales report and/or tax
// report to the chosen addresses (default: admins' sign-in emails), with day-by-day CSV files attached.
const ymOf = (tz, d = new Date()) => { try { return new Intl.DateTimeFormat('en-CA', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', hourCycle: 'h23' }).formatToParts(d).reduce((o, p) => (o[p.type] = p.value, o), {}); } catch (e) { return null; } };
const prevYm = ym => { let [y, m] = ym.split('-').map(Number); m--; if (!m) { m = 12; y--; } return y + '-' + String(m).padStart(2, '0'); };
const r2s = n => Math.round(n * 100) / 100;
async function monthReport(ym) { return rangeReport(ym + '-01', ym + '-31', ym); }
async function rangeReport(a, b, ym) { // a, b = YYYY-MM-DD, inclusive
  const q = (s, a) => pool.query(s, a), g = (await getDoc(q, 'pos_g')) || {}, locs = (Array.isArray(g.locs) && g.locs.length ? g.locs : [{ id: 'main', name: 'Main store' }]).filter(isObj);
  const nextYm = m => { let [y, mm] = m.split('-').map(Number); mm++; if (mm > 12) { mm = 1; y++; } return y + '-' + String(mm).padStart(2, '0'); };
  const months = []; for (let m = prevYm(prevYm(a.slice(0, 7))); m <= b.slice(0, 7) && months.length < 40; m = nextYm(m)) months.push(m); // 2 months before, for refunds of earlier sales
  const all = (await q(`SELECT id,data FROM pos_docs WHERE id LIKE ANY($1)`, [months.map(m => 'pos\\_S\\_%\\_' + m + '-__')])).rows;
  const inR = k => k >= a && k <= b;
  const dk = (t, tz) => { const p = ymOf(tz, new Date(t)); return p ? p.year + '-' + p.month + '-' + p.day : new Date(t).toISOString().slice(0, 10); }, tz = (await mktCfg(q)).tz;
  const pay = (s, m) => Array.isArray(s.pays) ? s.pays.filter(p => isObj(p) && p.m === m).reduce((a, p) => a + (+p.a || 0), 0) : s.method === m ? (+s.total || 0) - (+s.ebt || 0) : 0;
  const out = locs.map(l => ({ id: l.id, name: String(l.name || l.id), rate: l.tax ?? g.taxRate ?? 0, days: {}, items: {} }));
  const gcsOf = s => (Array.isArray(s.lines) ? s.lines : []).reduce((a, l) => a + (isObj(l) && l.gc ? (+l.price || 0) * (+l.qty || 0) : 0), 0); // gift cards sold: owed, not sales
  const day = (L, k) => L.days[k] = L.days[k] || { gcs: 0, orders: 0, gross: 0, disc: 0, tax: 0, taxable: 0, refunds: 0, refNet: 0, refTax: 0, refTaxable: 0, cash: 0, card: 0, ebt: 0, tips: 0, other: 0, refCash: 0, refCard: 0, refEbt: 0, refOther: 0 };
  for (const r of all) {
    const m = /^pos_S_(.+)_(\d{4}-\d{2}-\d{2})$/.exec(r.id); if (!m) continue; const L = out.find(x => x.id === m[1]); if (!L) continue;
    for (const s of Object.values(isObj(r.data && r.data.sales) ? r.data.sales : {})) {
      if (!isObj(s)) continue;
      const gcs = gcsOf(s), snet = (+s.sub || 0) - gcs - (+s.d || 0), share = s.tb != null && snet > 0 ? Math.min(1, +s.tb / snet) : 1;
      if (inR(m[2])) { const d = day(L, m[2]), net = snet;
        d.orders++; d.gross += (+s.sub || 0) - gcs; d.gcs += gcs; d.disc += +s.d || 0; d.tax += +s.tax || 0; d.taxable += s.tb != null ? +s.tb : net; d.ebt += +s.ebt || 0; d.tips += +s.tip || 0;
        const ca = pay(s, 'cash'), cd = pay(s, 'card'); d.cash += ca; d.card += cd; d.other += Math.max(0, (+s.total || 0) - (+s.ebt || 0) - ca - cd);
        if (!s.refunded) (Array.isArray(s.lines) ? s.lines : []).forEach(l => { if (!isObj(l) || l.gc) return; const o = L.items[l.name] = L.items[l.name] || { q: 0, r: 0 }; o.q += +l.qty || 0; o.r += (+l.qty || 0) * (+l.price || 0); }); }
      if (s.refunded) { const k = dk(s.refAt || s.at, tz); if (inR(k)) { const d = day(L, k); d.refunds += +s.total || 0; d.refNet += snet; d.gcs -= gcs; d.refTax += +s.tax || 0; d.refTaxable += s.tb != null ? +s.tb : snet; d.tips -= +s.tip || 0; const rc = pay(s, 'cash'), rd = pay(s, 'card'); d.refCash += rc; d.refCard += rd; d.refEbt += +s.ebt || 0; d.refOther += Math.max(0, (+s.total || 0) - (+s.ebt || 0) - rc - rd); } }
      (Array.isArray(s.returns) ? s.returns : []).forEach(x => { if (!isObj(x)) return; const k = dk(x.at, tz); if (!inR(k)) return; const d = day(L, k); d.refunds += +x.amt || 0; d.refNet += (+x.amt || 0) - (+x.tax || 0); d.refTax += +x.tax || 0; d.refTaxable += ((+x.amt || 0) - (+x.tax || 0)) * share; if (x.m === 'cash') d.refCash += +x.amt || 0; else if (x.m === 'card') d.refCard += +x.amt || 0; else d.refOther += +x.amt || 0; });
    }
  }
  return { ym, a, b, locs: out };
}
function reportMail(R, cfgName, kinds) {
  const money = n => (n < 0 ? '-$' : '$') + Math.abs(n).toFixed(2), sum = (L, f) => Object.values(L.days).reduce((a, d) => a + d[f], 0);
  const fd = k => new Date(k + 'T12:00:00Z').toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric', timeZone: 'UTC' });
  const mn = R.ym ? new Date(R.ym + '-15T12:00:00Z').toLocaleString('en-US', { month: 'long', year: 'numeric', timeZone: 'UTC' }) : (R.a === R.b ? fd(R.a) : fd(R.a) + ' to ' + fd(R.b)), tag = R.ym || (R.a === R.b ? R.a : R.a + '_to_' + R.b), multi = R.locs.length > 1;
  const all = { name: 'All stores', days: {}, items: {} }; R.locs.forEach(L => { for (const [k, d] of Object.entries(L.days)) { const t = all.days[k] = all.days[k] || {}; for (const f in d) t[f] = (t[f] || 0) + d[f]; } for (const [n, o] of Object.entries(L.items)) { const t = all.items[n] = all.items[n] || { q: 0, r: 0 }; t.q += o.q; t.r += o.r; } });
  const td = 'style="padding:6px 10px;border-bottom:1px solid #eee"', tdr = 'style="padding:6px 10px;border-bottom:1px solid #eee;text-align:right"', tbl = (h, rows) => `<table style="border-collapse:collapse;width:100%;font-size:14px;margin:6px 0 18px"><tr>${h.map((x, i) => `<th style="text-align:${i ? 'right' : 'left'};padding:6px 10px;background:#f3f0ec;font-size:12px">${x}</th>`).join('')}</tr>${rows.map(r => `<tr>${r.map((x, i) => `<td ${i ? tdr : td}>${x}</td>`).join('')}</tr>`).join('')}</table>`;
  const block = L => { const S = f => sum(L, f), net = S('gross') - S('disc') - S('refNet'); let h = `<h3 style="margin:18px 0 4px">${esch(L.name)}${L.rate != null && kinds.tax ? ' <span style="color:#888;font-weight:400;font-size:13px">tax rate ' + L.rate + '%</span>' : ''}</h3>`;
    if (kinds.sales) { h += tbl(['Sales', ''], [['Orders', S('orders')], ['Gross sales', money(S('gross'))], ['Discounts', money(-S('disc'))], ['Refunds and returns', money(-S('refNet'))], ['<b>Net sales</b>', '<b>' + money(net) + '</b>'], ['Sales tax collected (net)', money(S('tax') - S('refTax'))], ['Cash (after refunds)', money(S('cash') - S('refCash'))], ['Card (after refunds)', money(S('card') - S('refCard'))], ...(S('ebt') || S('refEbt') ? [['EBT', money(S('ebt') - S('refEbt'))]] : []), ...(Math.abs(S('other') - S('refOther')) > .004 ? [['Gift cards / store credit used', money(S('other') - S('refOther'))]] : []), ...(Math.abs(S('tips')) > .004 ? [['Card tips (not sales)', money(S('tips'))]] : []), ...(Math.abs(S('gcs')) > .004 ? [['Gift cards sold (not sales)', money(S('gcs'))]] : [])]);
      const top = Object.entries(L.items).sort((a, b) => b[1].r - a[1].r).slice(0, 10); if (top.length) h += tbl(['Top items', 'Qty', 'Sales'], top.map(([n, o]) => [esch(n), o.q, money(o.r)])); }
    if (kinds.tax) h += tbl(['Sales tax', ''], [['Taxable sales', money(S('taxable'))], ['Taxable refunds', money(-S('refTaxable'))], ['Net taxable sales', money(S('taxable') - S('refTaxable'))], ['Tax collected', money(S('tax'))], ['Tax refunded', money(-S('refTax'))], ['<b>Net tax due</b>', '<b>' + money(S('tax') - S('refTax')) + '</b>']]);
    return h; };
  const title = (kinds.sales && kinds.tax ? 'Sales and tax report' : kinds.tax ? 'Tax report' : 'Sales report') + ' - ' + mn;
  const html = `<div style="font:15px/1.5 system-ui,sans-serif;max-width:640px;color:#111"><div style="height:6px;background:#FF5A1F;border-radius:3px"></div><h2 style="margin:14px 0 2px">${esch(title)}</h2><div style="color:#666">${esch(cfgName)}${multi ? ' · ' + R.locs.length + ' stores' : ''}</div>${multi ? block(all) : ''}${R.locs.map(block).join('')}<p style="color:#888;font-size:12px">Day-by-day figures are attached as CSV files (open in Excel or Google Sheets). Sent by Bill Bex. Change who gets this in Bill Bex: Reports › Monthly emails.</p></div>`;
  const csv = rows => Buffer.from('﻿' + rows.map(r => r.map(v => /[",\n]/.test(String(v)) ? '"' + String(v).replace(/"/g, '""') + '"' : v).join(',')).join('\r\n')).toString('base64');
  const att = [], dayRows = (f) => R.locs.flatMap(L => Object.entries(L.days).sort().map(([k, d]) => f(L, k, d)));
  if (kinds.sales) att.push({ filename: 'sales-' + tag + '.csv', content: csv([['date', 'store', 'orders', 'gross', 'discounts', 'refunds', 'net_sales', 'tax', 'cash', 'card', 'ebt', 'gift_card_credit', 'tips', 'gift_cards_sold'], ...dayRows((L, k, d) => [k, L.name, d.orders, r2s(d.gross), r2s(d.disc), r2s(d.refNet), r2s(d.gross - d.disc - d.refNet), r2s(d.tax - d.refTax), r2s(d.cash - d.refCash), r2s(d.card - d.refCard), r2s(d.ebt - d.refEbt), r2s(d.other - d.refOther), r2s(d.tips), r2s(d.gcs)])]) });
  if (kinds.tax) att.push({ filename: 'tax-' + tag + '.csv', content: csv([['date', 'store', 'tax_rate', 'taxable_sales', 'taxable_refunds', 'net_taxable', 'tax_collected', 'tax_refunded', 'net_tax_due'], ...dayRows((L, k, d) => [k, L.name, L.rate, r2s(d.taxable), r2s(d.refTaxable), r2s(d.taxable - d.refTaxable), r2s(d.tax), r2s(d.refTax), r2s(d.tax - d.refTax)])]) });
  const text = title + '\n' + cfgName + '\n\nOpen this email in a mail app that shows HTML, or see the attached CSV files.';
  return { subject: title + ' - ' + cfgName, html, text, att };
}
const rptCfg = g => { const r = isObj(g.rptm) ? g.rptm : {}; const admins = (Array.isArray(g.users) ? g.users : []).filter(u => isObj(u) && u.role === 'admin' && u.em).map(u => String(u.em));
  const to = (Array.isArray(r.to) && r.to.length ? r.to : admins).map(String).filter(e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)).slice(0, 10);
  return { on: !!r.on, sales: r.sales !== 0, tax: r.tax !== 0, day: r.day === 'L' ? 'L' : Math.min(31, Math.max(1, parseInt(r.day) || 1)), to }; };
async function rptSend(ym, force, over, range) {
  const q = (s, a) => pool.query(s, a), g0 = (await getDoc(q, 'pos_g')) || {}, g = isObj(over) ? { ...g0, rptm: over } : g0, C = rptCfg(g), cfg = await mktCfg(q);
  if (!C.to.length) return 'No email address to send to';
  if (!C.sales && !C.tax) return 'Choose the sales report, the tax report or both';
  const M = reportMail(range ? await rangeReport(range.a, range.b, null) : await monthReport(ym), cfg.name, { sales: C.sales, tax: C.tax }); let err = '';
  for (const to of C.to) { const e = await emailSend(to, M.subject, M.text, M.html, '', M.att); if (e) err = e; }
  if (!range && (!force || !err)) await tx(async qq => { const d = (await getDoc(qq, 'pos_rptlog')) || {}; d.sent = { ...(isObj(d.sent) ? d.sent : {}), [ym]: { at: Date.now(), to: C.to.length, err } }; await putDoc(qq, 'pos_rptlog', d); });
  return err;
}
async function rptJob() {
  try { const q = (s, a) => pool.query(s, a), g = (await getDoc(q, 'pos_g')) || {}, C = rptCfg(g); if (!C.on) return;
    const p = ymOf((await mktCfg(q)).tz); if (!p) return;
    const last = new Date(Date.UTC(+p.year, +p.month, 0)).getUTCDate(), due = C.day === 'L' ? last : Math.min(C.day, last); // a 31st in a 30-day month goes on the 30th
    if (+p.day < due || +p.hour < 7) return;
    const ym = prevYm(p.year + '-' + p.month), log = (await getDoc(q, 'pos_rptlog')) || {}; if (isObj(log.sent) && log.sent[ym]) return;
    const err = await rptSend(ym); if (err) console.error('monthly report', err);
  } catch (e) { console.error('monthly report', e.message); } }
setInterval(() => forEachBiz(rptJob), 30 * 6e4).unref();

// ---------------- QuickBooks Online / Xero: one journal entry per store per day ----------------
// The owner connects with OAuth (Settings in Reports › Accounting). Tokens stay on the server (pos_acct, never sent to
// the till). Each night the server posts yesterday's totals for each store: money in (cash, card incl. tips, EBT, gift
// card / store credit) against sales, sales tax and tips payable, to the accounts the owner chose (pos_g.acct.map).
// Needs QBO_CLIENT_ID/QBO_CLIENT_SECRET and/or XERO_CLIENT_ID/XERO_CLIENT_SECRET, redirect URL PUBLIC_URL + /acct/cb.
const ACCT = {
  qbo: { id: () => process.env.QBO_CLIENT_ID, sec: () => process.env.QBO_CLIENT_SECRET, auth: 'https://appcenter.intuit.com/connect/oauth2', tok: 'https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer', scope: 'com.intuit.quickbooks.accounting',
    api: () => process.env.QBO_ENV === 'sandbox' ? 'https://sandbox-quickbooks.api.intuit.com' : 'https://quickbooks.api.intuit.com' },
  xero: { id: () => process.env.XERO_CLIENT_ID, sec: () => process.env.XERO_CLIENT_SECRET, auth: 'https://login.xero.com/identity/connect/authorize', tok: 'https://identity.xero.com/connect/token', scope: 'openid profile email accounting.transactions accounting.settings offline_access' }
};
const acctRedirect = () => base() + '/acct/cb';
async function acctTokenReq(sys, form) {
  const A = ACCT[sys], r = await fetch(A.tok, { method: 'POST', headers: { Authorization: 'Basic ' + Buffer.from(A.id() + ':' + A.sec()).toString('base64'), 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' }, body: new URLSearchParams(form).toString() });
  const j = await r.json().catch(() => ({})); if (!r.ok || !j.access_token) throw new Error('The ' + (sys === 'qbo' ? 'QuickBooks' : 'Xero') + ' sign-in was refused (' + (j.error || r.status) + ')'); return j;
}
async function acctAccess() { // a valid access token for the connected system, refreshing it when needed
  const q = (s, a) => pool.query(s, a), d = (await getDoc(q, 'pos_acct')) || {}; if (!d.sys || !d.tok) throw new Error('Not connected');
  if (Date.now() < (d.tok.exp || 0) - 120000) return d;
  const j = await acctTokenReq(d.sys, { grant_type: 'refresh_token', refresh_token: d.tok.refresh });
  return tx(async qq => { const x = (await getDoc(qq, 'pos_acct')) || {}; x.tok = { access: j.access_token, refresh: j.refresh_token || d.tok.refresh, exp: Date.now() + (j.expires_in || 1800) * 1000 }; await putDoc(qq, 'pos_acct', x); return x; });
}
async function acctApi(method, pathq, body) {
  const d = await acctAccess(), h = { Authorization: 'Bearer ' + d.tok.access, Accept: 'application/json', 'Content-Type': 'application/json' };
  const url = d.sys === 'qbo' ? ACCT.qbo.api() + '/v3/company/' + d.realm + pathq + (pathq.includes('?') ? '&' : '?') + 'minorversion=65' : 'https://api.xero.com/api.xro/2.0' + pathq;
  if (d.sys === 'xero') h['Xero-tenant-id'] = d.tenant;
  const r = await fetch(url, { method, headers: h, ...(body ? { body: JSON.stringify(body) } : {}) }), j = await r.json().catch(() => ({}));
  if (!r.ok) { const f = (j.Fault && j.Fault.Error && j.Fault.Error[0]) || (j.Elements && j.Elements[0] && j.Elements[0].ValidationErrors && j.Elements[0].ValidationErrors[0]) || {}; throw new Error((f.Detail || f.Message || j.Message || j.Detail || 'Error ' + r.status).toString().slice(0, 200)); }
  return { d, j };
}
async function acctAccounts() {
  const { d, j } = await acctApi('GET', ACCT_Q_ACCOUNTS());
  if (d.sys === 'qbo') return ((j.QueryResponse || {}).Account || []).filter(a => a.Active !== false).map(a => ({ id: String(a.Id), name: a.FullyQualifiedName || a.Name, type: a.AccountType }));
  return (j.Accounts || []).filter(a => a.Status === 'ACTIVE' && a.Code).map(a => ({ id: String(a.Code), name: a.Code + ' - ' + a.Name, type: a.Type }));
}
function ACCT_Q_ACCOUNTS() { return '/query?query=' + encodeURIComponent('select * from Account maxresults 1000'); }
const ACCT_KEYS = ['sales', 'tax', 'cash', 'card', 'ebt', 'gift', 'tips'];
function acctLines(day, map) { // [{key, amt}] positive = debit, negative = credit; sales balances the entry
  const c = v => r2s(v || 0), L = [['cash', c(day.cash - day.refCash)], ['card', c(day.card - day.refCard + day.tips)], ['ebt', c(day.ebt - day.refEbt)], ['gift', c(day.other - day.refOther - (day.gcs || 0))], ['tax', -c(day.tax - day.refTax)], ['tips', -c(day.tips)]];
  const dr = L.reduce((a, x) => a + x[1], 0); L.push(['sales', -r2s(dr)]);
  return L.filter(x => Math.abs(x[1]) > .004).map(([key, amt]) => { if (!map[key]) throw new Error('Choose an account for ' + key); return { key, amt, acc: map[key] }; });
}
async function acctPost(k, L, store, over) {
  const q = (s, a) => pool.query(s, a), g = (await getDoc(q, 'pos_g')) || {}, map = isObj(over) ? over : isObj(g.acct) && isObj(g.acct.map) ? g.acct.map : {}, lines = acctLines(L.days[k] || {}, map);
  if (!lines.length) return { id: 'nothing' };
  const memo = 'Bill Bex daily sales - ' + store + ' - ' + k, name = { sales: 'Sales', tax: 'Sales tax', cash: 'Cash', card: 'Card payments (incl. tips)', ebt: 'EBT', gift: 'Gift cards / store credit (used minus sold)', tips: 'Card tips payable' };
  const d = (await getDoc(q, 'pos_acct')) || {};
  if (d.sys === 'qbo') { const { j } = await acctApi('POST', '/journalentry', { TxnDate: k, DocNumber: ('BB' + k.replace(/-/g, '') + String(L.id).slice(0, 6)).slice(0, 21), PrivateNote: memo,
      Line: lines.map(x => ({ DetailType: 'JournalEntryLineDetail', Amount: Math.abs(x.amt), Description: name[x.key] + ' - ' + store, JournalEntryLineDetail: { PostingType: x.amt > 0 ? 'Debit' : 'Credit', AccountRef: { value: x.acc } } })) });
    return { id: String((j.JournalEntry || {}).Id || '') }; }
  const { j } = await acctApi('PUT', '/ManualJournals', { ManualJournals: [{ Narration: memo, Date: k, Status: 'POSTED', LineAmountTypes: 'NoTax', JournalLines: lines.map(x => ({ LineAmount: x.amt, AccountCode: x.acc, Description: name[x.key] + ' - ' + store, TaxType: 'NONE' })) }] });
  return { id: String(((j.ManualJournals || [])[0] || {}).ManualJournalID || '') };
}
async function acctJob(force, over) {
  const q = (s, a) => pool.query(s, a), g = (await getDoc(q, 'pos_g')) || {}, C = isObj(over) ? over : isObj(g.acct) ? g.acct : {}, d0 = (await getDoc(q, 'pos_acct')) || {};
  if (!d0.sys || !d0.tok || (!C.on && !force)) return { n: 0 };
  const tz = (await mktCfg(q)).tz, p = ymOf(tz); if (!p) return { n: 0 };
  const today = p.year + '-' + p.month + '-' + p.day, from = /^\d{4}-\d{2}-\d{2}$/.test(C.from || '') ? C.from : today, days = [];
  for (let i = 1; i <= 7; i++) { const t = new Date(Date.parse(today + 'T12:00:00Z') - i * 864e5).toISOString().slice(0, 10); if (t >= from) days.push(t); }
  const posted = isObj(d0.posted) ? d0.posted : {}, cache = {}, done = {}, errs = []; let n = 0;
  for (const k of days.reverse()) { const R = cache[k.slice(0, 7)] = cache[k.slice(0, 7)] || await monthReport(k.slice(0, 7));
    for (const L of R.locs) { const key = k + '|' + L.id; if (posted[key]) continue;
      try { done[key] = { ...(await acctPost(k, L, L.name, isObj(C.map) ? C.map : null)), at: Date.now() }; n++; } catch (e) { errs.push(k + ' ' + L.name + ': ' + e.message); break; } } }
  await tx(async qq => { const x = (await getDoc(qq, 'pos_acct')) || {}; x.posted = { ...(isObj(x.posted) ? x.posted : {}), ...done }; x.last = { at: Date.now(), n, errs: errs.slice(0, 5) }; await putDoc(qq, 'pos_acct', x); });
  return { n, errs };
}
setInterval(() => forEachBiz(() => acctJob().catch(e => console.error('accounting', e.message))), 60 * 6e4).unref();
async function acctCallback(req, res, url) { // OAuth return: state = business.nonce
  const st = String(url.searchParams.get('state') || ''), dot = st.lastIndexOf('.'), b = st.slice(0, dot), nonce = st.slice(dot + 1);
  if (dot < 1 || !/^[A-Za-z0-9_-]{1,60}$/.test(b) || !/^[a-f0-9]{32}$/.test(nonce)) return send(res, 400, 'Bad request');
  if (b !== LEGACY && !(await rawPool.query('SELECT 1 FROM bb_biz WHERE id=$1', [b])).rows[0]) return send(res, 400, 'Bad request');
  return bctx.run({ b }, async () => {
    const q = (s, a) => pool.query(s, a), d = (await getDoc(q, 'pos_acct')) || {}, pend = d.pend || {};
    const back = m => { res.writeHead(302, { Location: '/?acct=' + encodeURIComponent(m) + (b !== LEGACY ? '&b=' + encodeURIComponent(b) : '') }); res.end(); };
    if (!pend.n || pend.n !== nonce || Date.now() - pend.at > 15 * 6e4) return back('expired');
    if (url.searchParams.get('error')) return back('cancelled');
    try {
      const j = await acctTokenReq(pend.sys, { grant_type: 'authorization_code', code: String(url.searchParams.get('code') || ''), redirect_uri: acctRedirect() });
      const x = { sys: pend.sys, tok: { access: j.access_token, refresh: j.refresh_token, exp: Date.now() + (j.expires_in || 1800) * 1000 }, at: Date.now(), by: pend.by, posted: d.sys === pend.sys && isObj(d.posted) ? d.posted : {} };
      if (pend.sys === 'qbo') x.realm = String(url.searchParams.get('realmId') || '');
      else { const r = await fetch('https://api.xero.com/connections', { headers: { Authorization: 'Bearer ' + j.access_token } }), c = await r.json().catch(() => []); if (!Array.isArray(c) || !c[0]) throw new Error('No Xero organisation'); x.tenant = c[0].tenantId; x.org = c[0].tenantName; }
      await tx(async qq => putDoc(qq, 'pos_acct', x));
      return back('ok');
    } catch (e) { console.error('acct connect', e.message); return back('failed'); }
  });
}
// Low-stock emails were replaced by automatic reorder (per-store reorder points add items to draft purchase orders in the app).

const routes = {
  'POST /api/lowstock-test': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    if (!mailOn()) return [400, { error: 'Email is not set up on the server yet (RESEND_API_KEY in Render)' }];
    const { g, out } = await lowList(), c = isObj(g.lsa) ? g.lsa : {};
    if (!okEmail(c.to)) return [400, { error: 'Enter a valid email address' }];
    const m = lowMail(g, out.length ? out : []);
    try { await sendMail(c.to, '[Test] ' + (out.length ? m.subject : 'Nothing is low right now'), out.length ? m.text : 'Your low-stock email works. Nothing is low right now.', out.length ? m.html : '<p>Your low-stock email works. Nothing is low right now.</p>'); } catch (e) { console.error('lowstock test', e.message); return [502, { error: 'The email could not be sent. Check the email settings in Render.' }]; }
    return { ok: true, n: out.length };
  },
  'GET /api/status': async (req) => {
    const st = bctx.getStore() || {};
    if (st.bad === 'unlinked' || st.bad === 'unknown' || (biz() === LEGACY && !st.dev && process.env.LEGACY_OPEN === '0')) return { ok: true, link: 1, signup: 1 };
    if (st.lost && Date.now() - (lostSeen.get(biz() + st.lost) || 0) > 6 * 36e5) { lostSeen.set(biz() + st.lost, Date.now()); audit('till-link-lost', '', ipOf(req), devKind(req.headers['user-agent']) || 'browser').catch(() => {}); }
    const g0 = await getDoc((s, a) => pool.query(s, a), 'pos_g'), us = (g0 && Array.isArray(g0.users)) ? g0.users : [], r = await bizRow(biz());
    return { ok: true, setup: hasAdmin(us), pinOnly: g0 && g0.pinOnly ? 1 : 0, ...(st.lost ? { lost: 1 } : {}), staff: us.filter(u => u.h).map(u => ({ n: u.n, role: u.role, ...(u.role === 'admin' && u.ac ? { em: 1 } : {}) })), mail: mailOn(),
      biz: { id: biz(), name: r ? r.name : '', legacy: biz() === LEGACY ? 1 : 0, ...bizState(r), stripe: stripeOn() ? 1 : 0 }, ai: aiAllowed() ? 1 : 0, dev: st.dev ? { loc: st.dev.loc, name: st.dev.name, hw: hwRead(st.dev.hw) } : null };
  },


  // First run only: create the owner (admin) and upload this device's existing data.
  'POST /api/setup': async (req, b) => {
    const name = String(b.name || '').trim().slice(0, 40);
    if (!name || !okAdminPin(b.pin)) return [400, { error: 'Enter a name and a 6 to 8 digit PIN' }];
    const docs = isObj(b.docs) ? b.docs : {};
    const res = await tx(async q => {
      if (hasAdmin(await users(q))) return null;
      const g0 = biz() !== LEGACY ? await getDoc(q, 'pos_g') : null; // a new business keeps the stores and name from sign-up
      for (const id in docs) if (DOC_ID.test(id) && isObj(docs[id])) await putDoc(q, id, docs[id]);
      const g = (await getDoc(q, 'pos_g')) || {};
      if (g0) { g.locs = g0.locs; g.biz = g0.biz; g.rcpt = { ...(g0.rcpt || {}), ...(g.rcpt || {}), name: (g0.rcpt || {}).name || (g.rcpt || {}).name }; }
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
    return { token: await newSession(res, req, 'setup'), me: { n: res, role: 'admin' } };
  },

  'POST /api/login': async (req, b) => {
    if (b.name == null) return pinLogin(req, b);
    const name = String(b.name || '').slice(0, 60), ip = ipOf(req), now = Date.now();
    const f = ipFails.get(ip) || { n: 0, at: now, until: 0 };
    if (now < f.until) return [429, { error: 'Too many wrong PINs from this device. Try again in ' + Math.ceil((f.until - now) / 6e4) + ' minutes.' }];
    const t = tries.get(name) || { n: 0, locks: 0, until: 0, at: now };
    if (now < t.until) { const w = Math.ceil((t.until - now) / 1000); return [429, { error: 'Too many wrong tries. Wait ' + (w > 90 ? Math.ceil(w / 60) + ' minutes.' : w + ' seconds.') }]; }
    const u = (await users()).find(x => x.n === name && x.h && x.s);
    if (u && u.role === 'admin' && u.ac) return [403, { error: 'Admins sign in with email and password', email: 1 }];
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
    if (!onTill() && await pinOnlyNow()) return [403, { error: PIN_ONLY, till: 1 }];
    tries.delete(name);
    if (!u.h.startsWith('s2$')) await tx(async q => { const g = await getDoc(q, 'pos_g'), x = g && (g.users || []).find(y => y.n === u.n); if (x && pinMatches(x, b.pin)) { x.h = hashPin(b.pin, x.s); x.pl = b.pin.length; await putDoc(q, 'pos_g', g); } });
    await audit('login', u.n, ip);
    return { token: await newSession(u.n, req, 'pin'), me: { n: u.n, role: u.role } };
  },


  // Admin step 1: email + password. Gives a ticket for step 2.
  'POST /api/login-email': async (req, b) => {
    const em = String(b.email || '').trim().toLowerCase().slice(0, 120), ip = ipOf(req), key = 'em:' + em;
    const wait = gateCheck(key, ip); if (wait) return [429, { error: wait }];
    const u = adminByEmail(await users(), em);
    if (!pwMatches(u, String(b.password || '').slice(0, 200)) || !u) { await gateFail(key, ip, 'fail', u ? u.n : '(unknown) ' + em); return [401, { error: 'Wrong email or password' }]; }
    const ticket = crypto.randomBytes(32).toString('hex');
    tickets.set(tokHash(ticket), { n: u.n, exp: Date.now() + 5 * 6e4, tries: 0 });
    return { ticket, name: u.n };
  },
  // Admin step 2: the 6-digit code from the authenticator app, or a backup code.
  'POST /api/login-code': async (req, b) => {
    const ip = ipOf(req), tk = tokHash(String(b.ticket || '')), t = tickets.get(tk);
    if (!t || t.exp < Date.now()) return [401, { error: 'Sign-in timed out. Enter your email and password again.', restart: 1 }];
    const wait = gateCheck('n:' + t.n, ip); if (wait) return [429, { error: wait }];
    const r = await withAdmin(t.n, u => { const k = u.ac && secondStep(u, b.code); return k ? { k } : 'bad'; });
    if (r.err) {
      await gateFail('n:' + t.n, ip, 'fail-code', t.n);
      if (++t.tries >= 5) { tickets.delete(tk); return [401, { error: 'Too many wrong codes. Start again.', restart: 1 }]; }
      return [401, { error: 'That code is not right. Wait for the next code, and check the time on your phone is set automatically.' }];
    }
    tickets.delete(tk); tries.delete('n:' + t.n);
    const us = await users(), u = us.find(x => x.n === t.n);
    await audit('login', u.n, ip, r.k === 'backup' ? 'with a backup code' : 'email + app code');
    return { token: await newSession(u.n, req, 'email'), me: { n: u.n, role: u.role }, backupLeft: (u.bk || []).length };
  },
  // Signed-in admin without email sign-in yet: step 1 of setup. Gives the QR code for the authenticator app.
  'POST /api/account/start': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const em = String(b.email || '').trim().toLowerCase(), pw = String(b.password || '');
    if (!okEmail(em)) return [400, { error: 'Enter a valid email address' }];
    if (!okPassword(pw)) return [400, { error: 'Use a password of at least 10 characters' }];
    if (pw.toLowerCase().includes(em.split('@')[0]) && em.split('@')[0].length > 3) return [400, { error: 'Do not use your email name in the password' }];
    const secret = b32enc(crypto.randomBytes(20));
    const r = await withAdmin(who.n, (u, g) => {
      if (u.ac) return 'Email sign-in is already on. Change it in Settings, Security.';
      if ((g.users || []).some(x => x !== u && x.em === em)) return 'Another person already uses that email';
      const ps = newSalt(); u.pend = seal({ em, ps, ph: hashPw(pw, ps), s: secret, at: Date.now() });
    });
    if (r.err) return [400, { error: r.err }];
    const uri = 'otpauth://totp/Bill%20Bex:' + encodeURIComponent(em) + '?secret=' + secret + '&issuer=' + encodeURIComponent('Bill Bex') + '&algorithm=SHA1&digits=6&period=30';
    return { qr: QR.svg(uri, 200), secret: secret.match(/.{1,4}/g).join(' ') };
  },
  // Setup step 2: prove the app works with one code. Turns email sign-in on and gives backup codes once.
  'POST /api/account/confirm': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const codes = newBackupCodes();
    const r = await withAdmin(who.n, u => {
      const p = unseal(u.pend);
      if (!p || Date.now() - p.at > 30 * 6e4) { delete u.pend; return 'Setup timed out. Start again.'; }
      const step = totpCheck(p.s, b.code); if (!step) return 'That code is not right. Wait for the next code, and check the time on your phone is set automatically.';
      Object.assign(u, { ac: 1, em: p.em, ps: p.ps, ph: p.ph, tk: seal({ s: p.s }), tl: step, bk: codes.map(bkHash) }); delete u.pend;
    });
    if (r.err) return [400, { error: r.err }];
    await pool.query('DELETE FROM pos_sessions WHERE name=$1 AND token<>$2', [who.n, who.token]);
    await audit('account-on', who.n, ipOf(req), 'email sign-in turned on');
    return { codes };
  },
  // Change password (needs the current password and a code).
  'POST /api/account/password': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const ip = ipOf(req), wait = gateCheck('n:' + who.n, ip); if (wait) return [429, { error: wait }];
    if (!okPassword(String(b.password || ''))) return [400, { error: 'Use a new password of at least 10 characters' }];
    const r = await withAdmin(who.n, u => {
      if (!u.ac) return 'Email sign-in is not on';
      if (!pwMatches(u, String(b.current || '')) || !secondStep(u, b.code)) return 'bad';
      u.ps = newSalt(); u.ph = hashPw(b.password, u.ps);
    });
    if (r.err === 'bad') { await gateFail('n:' + who.n, ip, 'fail-code', who.n); return [400, { error: 'Current password or code is not right' }]; }
    if (r.err) return [400, { error: r.err }];
    await pool.query('DELETE FROM pos_sessions WHERE name=$1 AND token<>$2', [who.n, who.token]);
    await audit('password', who.n, ip, 'password changed, other devices signed out');
    return { ok: true };
  },
  // New backup codes (old ones stop working). Needs an app code.
  'POST /api/account/backup': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const ip = ipOf(req), wait = gateCheck('n:' + who.n, ip); if (wait) return [429, { error: wait }];
    const codes = newBackupCodes();
    const r = await withAdmin(who.n, u => { if (!u.ac) return 'Email sign-in is not on'; if (secondStep(u, b.code) !== 'app') return 'bad'; u.bk = codes.map(bkHash); });
    if (r.err === 'bad') { await gateFail('n:' + who.n, ip, 'fail-code', who.n); return [400, { error: 'That code is not right' }]; }
    if (r.err) return [400, { error: r.err }];
    await audit('backup-codes', who.n, ip, 'new backup codes');
    return { codes };
  },
  'GET /api/account': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const u = (await users()).find(x => x.n === who.n) || {};
    return { on: !!u.ac, email: u.ac ? u.em : '', backupLeft: (u.bk || []).length, mail: mailOn() };
  },
  // Forgot password: emails a reset link (30 minutes, one use). Always answers the same, so it can't be used to find emails.
  'POST /api/forgot': async (req, b) => {
    const em = String(b.email || '').trim().toLowerCase().slice(0, 120), ip = ipOf(req), now = Date.now();
    const hit = k => { const h = forgotHits.get(k) || []; const r = h.filter(t => t > now - 36e5); r.push(now); forgotHits.set(k, r); return r.length > 3; };
    const over = hit('e:' + em) | hit('i:' + ip);
    if (!mailOn()) return { ok: true, mail: false };
    const u = okEmail(em) && !over && adminByEmail(await users(), em);
    if (u) {
      const token = crypto.randomBytes(32).toString('hex');
      resets.set(tokHash(token), { n: u.n, exp: now + 30 * 6e4, tries: 0 });
      const link = APP_URL + '/pos#reset=' + token;
      try {
        await sendMail(u.em, 'Reset your Bill Bex password',
          `Hi ${u.n},\n\nSomeone asked to reset the password for your Bill Bex admin sign-in. If it was you, open this link within 30 minutes:\n\n${link}\n\nYou will also need a code from your authenticator app (or a backup code).\n\nIf it was not you, ignore this email. Your password stays the same.`,
          `<p>Hi ${escH(u.n)},</p><p>Someone asked to reset the password for your Bill Bex admin sign-in. If it was you, open this link within 30 minutes:</p><p><a href="${escH(link)}">Reset my password</a></p><p>You will also need a code from your authenticator app (or a backup code).</p><p>If it was not you, ignore this email. Your password stays the same.</p>`);
        await audit('reset-sent', u.n, ip);
      } catch (e) { console.error('reset email', e.message); await audit('mail-error', u.n, ip, e.message); }
    }
    return { ok: true, mail: true };
  },
  // Reset password from the emailed link. Still needs the app code or a backup code.
  'POST /api/reset': async (req, b) => {
    const ip = ipOf(req), k = tokHash(String(b.token || '')), t = resets.get(k);
    if (!t || t.exp < Date.now()) return [400, { error: 'This reset link has expired or was already used. Ask for a new one.' }];
    if (!okPassword(String(b.password || ''))) return [400, { error: 'Use a password of at least 10 characters' }];
    const wait = gateCheck('n:' + t.n, ip); if (wait) return [429, { error: wait }];
    const r = await withAdmin(t.n, u => { if (!u.ac || !secondStep(u, b.code)) return 'bad'; u.ps = newSalt(); u.ph = hashPw(b.password, u.ps); });
    if (r.err) { await gateFail('n:' + t.n, ip, 'fail-code', t.n); if (++t.tries >= 5) resets.delete(k); return [400, { error: 'That code is not right' }]; }
    resets.delete(k);
    await pool.query('DELETE FROM pos_sessions WHERE name=$1', [t.n]);
    await audit('password-reset', t.n, ip, 'by email link, all devices signed out');
    return { ok: true };
  },
  // Admin: sign-in history and security events, newest first.
  'GET /api/audit': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const r = await pool.query('SELECT at,kind,name,ip,info FROM pos_audit ORDER BY at DESC LIMIT 200');
    const s = await pool.query('SELECT token,name,exp,dev,kind,at,ua FROM pos_sessions WHERE exp > $1 ORDER BY at DESC NULLS LAST, exp DESC', [Date.now()]);
    const devs = new Map((await rawPool.query('SELECT id,name,loc FROM bb_dev WHERE biz=$1', [biz()])).rows.map(d => [d.id, d]));
    return { events: r.rows.map(x => ({ ...x, at: Number(x.at) })), sessions: s.rows.map(x => { const d = x.dev ? devs.get(x.dev) : null; return { id: x.token.slice(0, 16), n: x.name, exp: Number(x.exp), at: Number(x.at) || null, kind: x.kind || '', dev: d ? d.name || 'Till' : x.dev ? 'Removed till' : '', loc: d ? d.loc : '', ua: x.ua || '', me: x.token === who.token }; }) };
  },
  // Admin: sign out one device (from Settings › Account & Security › Signed-in devices)
  'POST /api/logout-one': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const id = String(b.id || ''); if (!/^[a-f0-9]{16}$/.test(id)) return [400, { error: 'Unknown device' }];
    const r = await pool.query("DELETE FROM pos_sessions WHERE token LIKE $1 AND token <> $2 RETURNING name", [id + '%', who.token]);
    if (r.rowCount) await audit('logout-one', who.n, ipOf(req), r.rows[0].name + ' signed out');
    return { ok: true, n: r.rowCount };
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
    const since = Math.max(0, parseInt(url.searchParams.get('since')) || 0), days = Math.max(0, Math.min(3650, parseInt(url.searchParams.get('days')) || 0));
    // a till starting up asks for the last N days of sales, counts, shifts and lottery counts only; older days come when a report needs them (GET /api/docs/days)
    const cut = days && !since ? new Date(Date.now() - (days + 1) * 864e5).toISOString().slice(0, 10) : '';
    const r = cut ? await pool.query(`SELECT id,data,seq FROM pos_docs WHERE seq>$1 AND NOT (id ~ '^pos_(S_.+|K|T|Q)_[0-9]{4}-[0-9]{2}-[0-9]{2}$' AND right(id, 10) < $2) ORDER BY seq`, [since, cut])
      : await pool.query('SELECT id,data,seq FROM pos_docs WHERE seq>$1 ORDER BY seq', [since]);
    const g = who.role === 'admin' ? null : await getDoc((s, a) => pool.query(s, a), 'pos_g');
    return { me: { n: who.n, role: who.role }, seq: r.rows.length ? Number(r.rows[r.rows.length - 1].seq) : since, docs: r.rows.map(x => ({ id: x.id, data: docFor(who, x.id, x.data, g) })) };
  },

  // Older days for a report: sales, stock counts, shifts and lottery counts from day 'from' to day 'to'
  'GET /api/docs/days': async (req, b, who, url) => {
    if (!who) return [401, { error: 'Sign in' }];
    const d = x => /^\d{4}-\d{2}-\d{2}$/.test(x || '') ? x : '', from = d(url.searchParams.get('from')), to = d(url.searchParams.get('to'));
    if (!from || !to || to < from) return [400, { error: 'Choose the days' }];
    const r = await pool.query(`SELECT id,data FROM pos_docs WHERE id ~ '^pos_(S_.+|K|T|Q)_[0-9]{4}-[0-9]{2}-[0-9]{2}$' AND right(id, 10) BETWEEN $1 AND $2 ORDER BY id LIMIT 4000`, [from, to]);
    const g = who.role === 'admin' ? null : await getDoc((s, a) => pool.query(s, a), 'pos_g');
    return { docs: r.rows.map(x => ({ id: x.id, data: docFor(who, x.id, x.data, g) })) };
  },
  // One sale by receipt number, from any day (a return on an old receipt)
  'GET /api/sale': async (req, b, who, url) => {
    if (!who) return [401, { error: 'Sign in' }];
    const no = parseInt(url.searchParams.get('no')); if (!(no > 0)) return [400, { error: 'Enter the receipt number' }];
    const r = await pool.query(`SELECT id,data FROM pos_docs WHERE id LIKE 'pos\\_S\\_%' AND jsonb_path_exists(data, '$.sales.* ? (@.no == $n)', jsonb_build_object('n', $1::int)) LIMIT 3`, [no]);
    const g = who.role === 'admin' ? null : await getDoc((s, a) => pool.query(s, a), 'pos_g');
    return { docs: r.rows.map(x => ({ id: x.id, data: docFor(who, x.id, x.data, g) })) };
  },

  // Save changes. ops: [{id, merge:{...deep patch, null deletes}, inc:{stock:{productId:+/-n}}}]
  'POST /api/push': async (req, b, who) => {
    if (!who) return [401, { error: 'Sign in' }];
    // Each save from a till carries an id (bid). A save sent twice (the reply was lost when the internet dropped,
    // or the till sends its offline waiting list again) is applied only once, so stock and points never count twice.
    const bid = typeof b.bid === 'string' && /^[A-Za-z0-9_-]{8,64}$/.test(b.bid) ? b.bid : '';
    if (bid && !pushReady.has(biz())) { await pool.query(PUSH_SQL); pushReady.add(biz()); }
    const bst = bizState(await bizRow(biz()));
    if (bst.lock) return [402, { error: 'Your Bill Bex subscription needs attention: ' + bst.lock, lock: bst.lock }];
    const ops = Array.isArray(b.ops) ? b.ops.slice(0, 500) : [], priceDocs = [], dv = devOf();
    for (const op of ops) {
      if (op && op.id === 'pos_g' && isObj(op.merge) && Array.isArray(op.merge.locs) && op.merge.locs.length > bst.stores) delete op.merge.locs; // more stores than allowed: ignored
      if (op && dv && who.role !== 'admin' && ((String(op.id).startsWith('pos_S_') && !String(op.id).startsWith('pos_S_' + dv.loc + '_')) || (String(op.id).startsWith('pos_L_') && op.id !== 'pos_L_' + dv.loc))) op.id = ''; // employees: their till's store only
    }
    let costs = null, gs;
    // Employees' stock can only go down by what they sold in this same save. Sales are applied first, then
    // stock (pos_L_), and each item's change at a store is kept between -(units sold there) and 0.
    // Every other stock change by an employee (receive, count, transfer, new-item stock) waits for an admin.
    const sold = {}, isL = o => o && String(o.id).startsWith('pos_L_');
    const ordered = [...ops.filter(o => !isL(o)), ...ops.filter(isL)];
    let dup = false;
    if (who.role !== 'admin' && ops.some(o => o && String(o.id).startsWith('pos_S_'))) { who.g = await NOTE.grants(who).catch(() => new Map()); who.gUsed = new Set(); who.back = {}; } // approved returns
    const seq = await tx(async q => {
      if (bid) { const r = await q('INSERT INTO pos_push (bid,at) VALUES ($1,$2) ON CONFLICT (bid) DO NOTHING RETURNING bid', [bid, Date.now()]); if (!r.rows.length) { dup = true; return maxSeq(q); } }
      for (const op of ordered) {
        if (!op || !DOC_ID.test(op.id)) continue;
        if (who.role !== 'admin' && gs === undefined) gs = await getDoc(q, 'pos_g');
        const cur = await getDoc(q, op.id), p = allowed(who, op.id, cur, op, gs);
        if (!p) continue;
        if (op.id.startsWith('pos_T_') && isObj(p.merge.sh)) await keepSigs(q, cur, p.merge.sh, who);
        if (who.role !== 'admin' && op.id.startsWith('pos_S_') && isObj(p.merge.sales)) {
          const loc = op.id.slice(6, -11), m = sold[loc] = sold[loc] || {};
          const kits = new Map(((gs && Array.isArray(gs.products)) ? gs.products : []).filter(x => isObj(x) && Array.isArray(x.kit) && x.kit.length).map(x => [x.id, x.kit]));
          for (const s of Object.values(p.merge.sales)) if (isObj(s) && Array.isArray(s.lines)) s.lines.forEach(l => { const n = Number(l && l.qty); if (isObj(l) && !l.gc && Number.isInteger(l.id) && Number.isFinite(n) && n > 0) {
            const k = kits.get(l.id); // a starter kit lowers the stock of each of its parts
            if (k) k.forEach(c => { if (isObj(c) && Number.isInteger(c.id) && Number.isInteger(c.q) && c.q > 0 && c.q < 1000) m[c.id] = (m[c.id] || 0) + n * c.q; }); else m[l.id] = (m[l.id] || 0) + n; } });
        }
        if (who.role !== 'admin' && op.id.startsWith('pos_L_') && isObj(p.inc.stock)) {
          const m = sold[op.id.slice(6)] || {}, bk = (who.back || {})[op.id.slice(6)] || {}, st = {}; // approved returns may put their items back
          for (const k in p.inc.stock) { const d = Math.max(-(m[k] || 0), Math.min(bk[k] || 0, Number(p.inc.stock[k]) || 0)); if (d) st[k] = d; }
          p.inc = { stock: st };
        }
        if (op.id.startsWith('pos_S_') && isObj(p.merge.sales)) { // new sales keep each item's unit cost at the time of sale, for profit reports
          if (!costs) { const g = (await getDoc(q, 'pos_g')) || {}; costs = new Map((Array.isArray(g.products) ? g.products : []).filter(isObj).map(x => [x.id, Number(x.cost)])); }
          for (const [k, s] of Object.entries(p.merge.sales)) if (isObj(s) && !(cur && isObj(cur.sales) && k in cur.sales) && Array.isArray(s.lines)) s.lines.forEach(l => { if (isObj(l) && !l.gc && Number.isFinite(costs.get(l.id))) l.cost = costs.get(l.id); });
        }
        const t = cur ? clone(cur) : {};
        dmerge(t, p.merge);
        for (const f in p.inc) {
          if (!isObj(p.inc[f])) continue;
          t[f] = isObj(t[f]) ? t[f] : {};
          for (const k in p.inc[f]) {
            if (op.id === 'pos_cust' && f === 'cust' && isObj(p.inc[f][k])) { // a customer's points, spending, visits
              const c = t[f][k] = isObj(t[f][k]) ? t[f][k] : {};
              for (const x of ['pts', 'spent', 'visits', 'hab']) { const d = Number(p.inc[f][k][x]); if (Number.isFinite(d) && d) c[x] = (Number(c[x]) || 0) + d; }
              if ('hab' in c) c.hab = Math.round((Number(c.hab) || 0) * 100) / 100; // what the customer owes on their account
              if (isObj(p.inc[f][k].pc)) { c.pc = isObj(c.pc) ? c.pc : {}; for (const id in p.inc[f][k].pc) { const d = Number(p.inc[f][k].pc[id]); if (Number.isFinite(d) && d) c.pc[id] = Math.max(0, Math.round((Number(c.pc[id]) || 0) + d)); } }
              for (const yf of ['ys', 'sv']) if (isObj(p.inc[f][k][yf])) { c[yf] = isObj(c[yf]) ? c[yf] : {}; for (const y in p.inc[f][k][yf]) { const d = Number(p.inc[f][k][yf][y]); if (/^20\d\d$/.test(y) && Number.isFinite(d) && d) c[yf][y] = Math.max(0, Math.round(((Number(c[yf][y]) || 0) + d) * 100) / 100); } }
              c.pts = Math.max(0, Math.round(Number(c.pts) || 0)); c.spent = Math.max(0, Math.round((Number(c.spent) || 0) * 100) / 100); c.visits = Math.max(0, Number(c.visits) || 0);
              continue;
            }
            const d = Number(p.inc[f][k]); if (Number.isFinite(d) && d) t[f][k] = (Number(t[f][k]) || 0) + d; }
        }
        if (JSON.stringify(t) !== JSON.stringify(cur)) {
          await putDoc(q, op.id, t);
          if ((op.id === 'pos_g' && 'products' in p.merge) || (op.id.startsWith('pos_L_') && 'price' in p.merge)) priceDocs.push(op.id);
        }
      }
      return maxSeq(q);
    });
    if (dup) return { ok: true, seq, dup: true }; // already saved earlier: nothing applied again
    if (who.gUsed && who.gUsed.size) await NOTE.used([...who.gUsed]).catch(() => {});
    wooSoon(); // keep WooCommerce prices and stock up to date after changes
    if (ops.some(o => o && (o.id === 'pos_g' || String(o.id).startsWith('pos_L_')))) SHOP.later(); if (ops.some(o => o && (o.id === 'pos_tasks' || o.id === 'pos_g'))) AUTO.later(); if (ops.some(o => o && o.id === 'pos_g')) { const bz = biz(); clearTimeout(valSoon[bz]); valSoon[bz] = setTimeout(() => forEachBiz(() => biz() === bz ? valSnap().catch(() => {}) : null), 5000); } // first value as soon as the report is turned on // and Shopify, if it's connected
    if (priceDocs.length) eslAfterPush(priceDocs); // and the shelf labels
    return { ok: true, seq };
  },

  // Admin: staff and PINs. body: {op:'add'|'role'|'pin'|'del', n, role, pin}. Every PIN must be different (sign-in is by PIN alone).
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
        if (role === 'admin' ? !okAdminPin(b.pin) : !okNewPin(b.pin)) return role === 'admin' ? 'Admin PINs must be 6 to 8 digits' : 'PIN must be 5 to 8 digits';
        if ((await pinOwners(g.users, b.pin)).length) return PIN_TAKEN;
        const nu = { n, role }; setPin(nu, b.pin); g.users.push(nu);
      } else if (!u) return 'Person not found';
      else if (b.op === 'role') {
        if (u.n === who.n) return 'You cannot change your own role';
        if (u.role === 'admin' && role !== 'admin' && u.h && admins() < 2) return 'Keep at least one admin with a PIN';
        if (role === 'admin' && u.role !== 'admin' && u.h && !(u.pl >= 6)) return 'Give ' + u.n + ' a 6 to 8 digit PIN first, then make them an admin';
        u.role = role;
        if (role !== 'admin') for (const k of ['ac', 'em', 'ps', 'ph', 'tk', 'tl', 'bk', 'pend']) delete u[k];
      } else if (b.op === 'pin') {
        if (u.role === 'admin' ? !okAdminPin(b.pin) : !okNewPin(b.pin)) return u.role === 'admin' ? 'Admin PINs must be 6 to 8 digits' : 'PIN must be 5 to 8 digits';
        if ((await pinOwners(g.users, b.pin, u)).length) return PIN_TAKEN;
        undup(g, u);
        setPin(u, b.pin);
        await q('DELETE FROM pos_sessions WHERE name=$1 AND name<>$2', [u.n, who.n]);
      } else if (b.op === 'signin') { // turn off another admin's email sign-in, so they use their PIN and set it up again
        if (u.n === who.n) return 'Use Settings, Security for your own sign-in';
        if (!u.ac) return u.n + ' does not use email sign-in';
        for (const k of ['ac', 'em', 'ps', 'ph', 'tk', 'tl', 'bk', 'pend']) delete u[k];
        await q('DELETE FROM pos_sessions WHERE name=$1', [u.n]);
      } else if (b.op === 'del') {
        if (u.n === who.n) return 'You cannot remove yourself';
        if (u.role === 'admin' && u.h && admins() < 2) return 'Keep at least one admin with a PIN';
        undup(g, u); g.users = g.users.filter(x => x !== u);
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
  // Customer display slide media: a picture (JPG, PNG, WebP, max 5 MB) or a video (MP4 or WebM, max 25 MB). Admins only.
  'POST /api/media': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    await pool.query(MEDIA_SQL); // businesses made before slides existed get the table on first use
    if (b.del) { if (/^[a-f0-9]{16}$/.test(String(b.del))) await pool.query('DELETE FROM pos_media WHERE id=$1', [String(b.del)]); return { ok: true }; }
    const m = /^data:((image\/(jpeg|png|webp))|(video\/(mp4|webm)));base64,([A-Za-z0-9+/=]+)$/.exec(String(b.data || ''));
    if (!m) return [400, { error: 'Use a JPG, PNG or WebP picture, or an MP4 or WebM video' }];
    const buf = Buffer.from(m[6], 'base64'), vid = !!m[4];
    if (buf.length > (vid ? 25 : 5) * 1024 * 1024) return [413, { error: vid ? 'Video is too large (max 25 MB). Make it shorter or smaller.' : 'Picture is too large (max 5 MB)' }];
    const ok = m[3] === 'jpeg' ? buf[0] === 0xff && buf[1] === 0xd8 : m[3] === 'png' ? buf[0] === 0x89 && buf[1] === 0x50 : m[3] === 'webp' ? buf.subarray(0, 4).toString() === 'RIFF' && buf.subarray(8, 12).toString() === 'WEBP'
      : m[5] === 'mp4' ? buf.subarray(4, 8).toString() === 'ftyp' : buf[0] === 0x1a && buf[1] === 0x45 && buf[2] === 0xdf && buf[3] === 0xa3;
    if (!ok) return [400, { error: 'That file is not a real ' + (vid ? 'video' : 'picture') }];
    const id = crypto.randomBytes(8).toString('hex');
    await pool.query('INSERT INTO pos_media (id,mime,data,at) VALUES ($1,$2,$3,$4)', [id, m[1], buf, Date.now()]);
    return { id, vid };
  },
  // QR code for the rewards sign-up page, shown on the customer display
  'GET /api/joinqr': async (req, b, who) => {
    if (!who) return [401, { error: 'Sign in' }];
    const u = base() + '/join' + bq();
    return { url: u, svg: QR.svg(u, 240) };
  },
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
  // Admin: email a purchase order to the supplier from Bill Bex, with the PDF attached. Replies go to the admin's email.
  'POST /api/po-email': async (req, b, who) => {
    if (!who) return [401, { error: 'Sign in' }];
    if (who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const to = String(b.to || '').trim(), no = String(b.no || '').replace(/[^0-9]/g, '').slice(0, 9), text = String(b.text || '').slice(0, 20000);
    const shop = String(b.shop || '').replace(/[\r\n<>]/g, ' ').trim().slice(0, 80), pdf = String(b.pdf || '');
    if (!/^[^\s@<>,;]{1,64}@[^\s@<>,;]{1,190}\.[a-z]{2,}$/i.test(to)) return [400, { error: 'Check the supplier email address' }];
    if (!no || !text) return [400, { error: 'Nothing to send' }];
    if (pdf && (pdf.length > 4e6 || !/^[A-Za-z0-9+/=]+$/.test(pdf))) return [400, { error: 'The PDF could not be attached' }];
    const key = process.env.RESEND_API_KEY, from = process.env.RECEIPT_FROM || MAIL.from;
    if (!key) return [400, { error: 'Email sending is not set up yet. In Render add RESEND_API_KEY.' }];
    const now = Date.now(); rcptHits = rcptHits.filter(t => now - t < 36e5); if (rcptHits.length >= 300) return [429, { error: 'Too many emails sent this hour' }]; rcptHits.push(now);
    const me = (await users()).find(u => u.n === who.n), reply = me && okEmail(me.em || '') ? me.em : '';
    const html = '<pre style="font:14px/1.5 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap">' + text.replace(/[&<>]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c])) + '</pre>';
    const r = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from, to: [to], subject: 'Purchase order PO-' + no + (shop ? ' from ' + shop : ''), text, html, ...(reply ? { reply_to: reply } : {}), ...(pdf ? { attachments: [{ filename: 'PO-' + no + '.pdf', content: pdf }] } : {}) }) });
    if (!r.ok) { await audit('mail-error', who.n, ipOf(req), 'PO-' + no + ' ' + r.status); return [502, { error: 'The email service refused it (' + r.status + '). Check the supplier email, and that the sending address is verified in Resend.' }]; }
    await audit('po-email', who.n, ipOf(req), 'PO-' + no + ' to ' + to);
    return { ok: true, reply: reply || '' };
  },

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
      const { sid, tk: tok, from } = await twCreds();
      if (!sid || !tok || !from) return [400, { error: biz() === LEGACY ? 'Text receipts are not set up yet. In Render add TWILIO_SID, TWILIO_TOKEN and TWILIO_FROM.' : 'Text receipts are not set up yet: add your Twilio details in Settings > Integrations.' }];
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
  // Accounting connection (admin): start, status, accounts list, post now, disconnect
  // Tobacco scan data: SFTP logins (kept on the server only), test, download and send the weekly file (see scan.js)
  'POST /api/scan': (req, b, who) => SCAN.route(req, b, who),
  // Shopify: items and stock to a Shopify shop (see shopify.js)
  'POST /api/shopify': (req, b, who) => SHOP.route(req, b, who),
  'POST /api/term': (req, b, who) => TERM.route(req, b, who),
  // Phone alerts and asking a manager (see notify.js)
  'POST /api/alerts': (req, b, who) => NOTE.alerts(req, b, who),
  // A member's phone card link, to text or show them (see cardPage)
  'POST /api/cardlink': async (req, b, who) => {
    if (!who) return [401, { error: 'Sign in' }];
    const mc = String(b.mc || '').toUpperCase(); if (!/^[A-Z0-9]{6,12}$/.test(mc)) return [400, { error: 'No member card' }];
    const all = ((await getDoc((s, a) => pool.query(s, a), 'pos_cust')) || {}).cust || {};
    if (!Object.values(all).some(c => isObj(c) && c.mc === mc)) return [200, { error: 'Save the customer first, then try again' }];
    return [200, { url: cardLink(mc) }];
  },
  'POST /api/appr': (req, b, who) => NOTE.appr(req, b, who),
  'POST /api/acct': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin only' }];
    const q = (s, a) => pool.query(s, a), d = (await getDoc(q, 'pos_acct')) || {}, a = String(b.a || '');
    if (a === 'start') { const sys = b.sys === 'xero' ? 'xero' : 'qbo', A = ACCT[sys];
      if (!A.id() || !A.sec()) return [200, { error: (sys === 'qbo' ? 'QuickBooks' : 'Xero') + ' is not set up on the Bill Bex server yet (' + (sys === 'qbo' ? 'QBO' : 'XERO') + '_CLIENT_ID and _CLIENT_SECRET).' }];
      const n = crypto.randomBytes(16).toString('hex');
      await tx(async qq => { const x = (await getDoc(qq, 'pos_acct')) || {}; x.pend = { n, sys, at: Date.now(), by: who.n }; await putDoc(qq, 'pos_acct', x); });
      return [200, { url: A.auth + '?' + new URLSearchParams({ client_id: A.id(), response_type: 'code', scope: A.scope, redirect_uri: acctRedirect(), state: biz() + '.' + n }).toString() }]; }
    if (a === 'status') return [200, { sys: d.tok ? d.sys : null, org: d.org || d.realm || '', at: d.at || 0, last: d.last || null, n: Object.keys(d.posted || {}).length, ready: { qbo: !!(ACCT.qbo.id() && ACCT.qbo.sec()), xero: !!(ACCT.xero.id() && ACCT.xero.sec()) } }];
    if (a === 'accounts') { try { return [200, { accounts: await acctAccounts() }]; } catch (e) { return [200, { error: e.message }]; } }
    if (a === 'post') { try { return [200, await acctJob(true, isObj(b.cfg) ? b.cfg : null)]; } catch (e) { return [200, { error: e.message }]; } }
    if (a === 'off') { await tx(async qq => { const x = (await getDoc(qq, 'pos_acct')) || {}; delete x.tok; delete x.sys; delete x.realm; delete x.tenant; delete x.org; await putDoc(qq, 'pos_acct', x); }); return [200, { ok: 1 }]; }
    return [400, { error: 'Unknown action' }];
  },
  // Monthly report emails: send a month now (admin), e.g. to check it
  'POST /api/reports/send': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin only' }];
    const D = /^\d{4}-\d{2}-\d{2}$/, range = D.test(String(b.a || '')) && D.test(String(b.b || '')) && b.a <= b.b ? { a: b.a, b: b.b } : null;
    if (range && Date.parse(range.b) - Date.parse(range.a) > 400 * 864e5) return [400, { error: 'Choose a period of up to 13 months' }];
    const ym = /^\d{4}-\d{2}$/.test(String(b.ym || '')) ? b.ym : null; if (!ym && !range) return [400, { error: 'Choose a month or dates' }];
    const err = await rptSend(ym, true, isObj(b.cfg) ? b.cfg : null, range); return err ? [200, { error: err }] : [200, { ok: 1 }];
  },
  // Cloud printer: make a private key for this device's printer (admin), and queue a receipt for it (anyone signed in)
  'POST /api/print/new': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin only' }];
    const pk = crypto.randomBytes(18).toString('base64url');
    await tx(async q => { const d = (await getDoc(q, 'pos_prn')) || {}; d.keys = { ...(isObj(d.keys) ? d.keys : {}), [pk]: { at: Date.now(), by: who.n } }; await putDoc(q, 'pos_prn', d); });
    return [200, { pk }];
  },
  'POST /api/print/queue': async (req, b, who) => {
    if (!who) return [401, { error: 'Sign in' }];
    if (!(await prnKeyOk(b.pk))) return [400, { error: 'This cloud printer is not set up. Create its address again in Settings > Receipt printer.' }];
    const png = typeof b.png === 'string' && b.png.length < 3e6 && /^[A-Za-z0-9+/=]+$/.test(b.png) ? b.png : '', xml = typeof b.xml === 'string' && b.xml.length < 2e5 && b.xml.startsWith('<epos-print') ? b.xml : '';
    if (!png && !xml) return [400, { error: 'Nothing to print' }];
    const a = pqList(b.pk); if (a.length >= 30) a.shift();
    a.push({ id: Date.now().toString(36) + crypto.randomBytes(3).toString('hex'), at: Date.now(), png, xml, kick: !!b.kick });
    return [200, { ok: 1, queued: a.length }];
  },
  // After a sale: queue a Google review request (anyone signed in). Consent and age are checked when it is sent.
  'POST /api/review/ask': async (req, b, who) => {
    if (!who) return [401, { error: 'Sign in' }];
    const g = (await getDoc((s, a) => pool.query(s, a), 'pos_g')) || {}, R = revCfg(g), k = String(b.k || '').slice(0, 60), loc = String(b.loc || '').slice(0, 40);
    if (!R.on) return [200, { skip: 'off' }];
    if (!k || !okLink(R.links[loc])) return [200, { skip: 'no link' }];
    let out = { queued: 1 };
    await tx(async q => {
      const d = (await getDoc(q, 'pos_mkt')) || {}, now = Date.now(), last = isObj(d.rev) ? d.rev[k] : 0, qu = Array.isArray(d.revq) ? d.revq : [];
      if (last && now - last < R.every * 864e5) { out = { skip: 'asked recently' }; return; }
      if (qu.some(x => x.k === k) || qu.length >= 2000) { out = { skip: 'already queued' }; return; }
      qu.push({ id: now.toString(36) + crypto.randomBytes(3).toString('hex'), k, loc, no: parseInt(b.no) || 0, at: now, due: now + R.delay * 36e5, by: who.n });
      d.revq = qu; await putDoc(q, 'pos_mkt', d);
    });
    return [200, out];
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

  // Admin: shelf labels. Settings per store; secrets are never returned, only whether they are saved.
  'GET /api/esl': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const g = (await getDoc((s, a) => pool.query(s, a), 'pos_g')) || {}, rows = (await pool.query('SELECT loc,brand,cfg,last FROM pos_esl')).rows;
    const brands = Object.entries(ESL_BRANDS).map(([id, x]) => ({ id, label: x.label, note: x.note, direct: !!x.direct, fields: x.fields.map(f => ({ k: f.k, label: f.label, ph: f.ph || '', secret: !!f.secret })) }));
    const stores = await Promise.all((g.locs || []).map(async l => {
      const r = rows.find(x => x.loc === l.id), cfg = r ? unseal(r.cfg) || {} : {}, br = r && ESL_BRANDS[r.brand], vals = {}, has = {};
      if (br) br.fields.forEach(f => { if (f.secret) has[f.k] = !!cfg[f.k]; else vals[f.k] = cfg[f.k] || ''; });
      const items = await eslItems(l.id);
      return { loc: l.id, name: l.name, brand: r ? r.brand : '', vals, has, last: r ? r.last : null, items: items.length, noBarcode: items.filter(i => i.barcode.startsWith('BB-')).length, busy: eslBusy.has(l.id) };
    }));
    return { brands, stores };
  },
  'POST /api/esl/save': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const loc = String(b.loc || ''), g = (await getDoc((s, a) => pool.query(s, a), 'pos_g')) || {};
    if (!(g.locs || []).some(l => l.id === loc)) return [400, { error: 'Unknown store' }];
    if (!b.brand) { await pool.query('DELETE FROM pos_esl WHERE loc=$1', [loc]); await audit('esl-off', who.n, ipOf(req), loc); return { ok: true }; }
    const br = ESL_BRANDS[b.brand]; if (!br) return [400, { error: 'Unknown label system' }];
    const old = await eslRow(loc), prev = old && old.brand === b.brand ? unseal(old.cfg) || {} : {}, cfg = {}, v = isObj(b.vals) ? b.vals : {};
    for (const f of br.fields) { const x = String(v[f.k] ?? '').trim().slice(0, 500); cfg[f.k] = f.secret && !x ? prev[f.k] || '' : x; }
    for (const k of br.need) if (!cfg[k]) return [400, { error: 'Fill in: ' + br.fields.find(f => f.k === k).label }];
    try { for (const f of br.fields) if (/url|server/.test(f.k) && cfg[f.k]) await safeUrl(cfg[f.k]); } catch (e) { return [400, { error: e.message }]; }
    const same = old && old.brand === b.brand && JSON.stringify(unseal(old.cfg)) === JSON.stringify(cfg);
    await pool.query(`INSERT INTO pos_esl (loc,brand,cfg,sent,last) VALUES ($1,$2,$3,'{}',NULL) ON CONFLICT (loc) DO UPDATE SET brand=EXCLUDED.brand,cfg=EXCLUDED.cfg${same ? '' : ",sent='{}',last=NULL"}`, [loc, b.brand, seal(cfg)]);
    await audit('esl-setup', who.n, ipOf(req), loc + ' → ' + br.label);
    return { ok: true };
  },
  'POST /api/esl/test': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const row = await eslRow(String(b.loc || '')), br = row && ESL_BRANDS[row.brand];
    if (!br || !br.test) return [400, { error: 'Set up a label system for this store first' }];
    try { return { ok: true, msg: await br.test(unseal(row.cfg) || {}) }; } catch (e) { return [400, { error: String(e.message || e).slice(0, 300) }]; }
  },
  'POST /api/esl/sync': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const row = await eslRow(String(b.loc || ''));
    if (!row || !ESL_BRANDS[row.brand] || !ESL_BRANDS[row.brand].push) return [400, { error: 'This store has no automatic label system set up' }];
    const last = await eslSync(String(b.loc), !!b.all);
    if (b.all) await audit('esl-sendall', who.n, ipOf(req), String(b.loc) + ': ' + last.msg);
    return last.ok === false ? [502, { error: last.msg }] : { ok: true, ...last };
  },
  'GET /api/esl/csv': async (req, b, who, url) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const loc = String(url.searchParams.get('loc') || ''), items = await eslItems(loc);
    const rows = [['barcode', 'sku', 'name', 'price', 'category', 'tax_exempt', 'ebt']].concat(items.map(i => [i.barcode, i.sku, i.name, i.price.toFixed(2), i.category, i.taxExempt ? 'yes' : 'no', i.ebt ? 'yes' : 'no']));
    return ['raw', Buffer.from('\ufeff' + rows.map(r => r.map(csvCell).join(',')).join('\r\n'), 'utf8'), 'text/csv; charset=utf-8'];
  },

  // A till joins a business with a one-time code from Settings > Devices
  'POST /api/link': async (req, b) => {
    const code = String(b.code || '').toUpperCase().replace(/[^A-Z0-9]/g, ''), ip = ipOf(req);
    const wait = gateCheck('link:' + ip, ip); if (wait) return [429, { error: wait }];
    const r = (await rawPool.query('SELECT * FROM bb_code WHERE code=$1', [tokHash(code)])).rows[0];
    if (!r || Number(r.exp) < Date.now()) { await gateFail('link:' + ip, ip, 'link-fail', null); return [400, { error: 'That code is not right or has expired. Make a new one in Settings > Devices.' }]; }
    const row = await bizRow(r.biz, 1); if (!row) return [400, { error: 'This business no longer exists' }];
    const st = bizState(row), n = await tillCount(r.biz);
    if (n >= st.tills) return [402, { error: tillFull(n) }];
    await rawPool.query('DELETE FROM bb_code WHERE code=$1', [r.code]);
    const dev = await newDevice(r.biz, r.loc, String(b.name || 'Till ' + (n + 1)), req);
    await bctx.run({ b: r.biz }, () => audit('device-link', r.by, ip, r.loc));
    return { ok: true, dev, biz: r.biz };
  },
  // Admin: the tills linked to this business
  'GET /api/dev': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const rows = (await rawPool.query('SELECT id,loc,name,created,seen,ip,hw,ua FROM bb_dev WHERE biz=$1 ORDER BY created', [biz()])).rows, me = devOf();
    const lost = (await pool.query(`SELECT at,ip,info FROM pos_audit WHERE kind='till-link-lost' AND at > $1 ORDER BY at DESC LIMIT 20`, [Date.now() - 14 * 864e5])).rows.map(x => ({ at: Number(x.at), ip: x.ip, kind: x.info }));
    return { devs: rows.map(r => ({ id: r.id.slice(0, 16), loc: r.loc, name: r.name, created: Number(r.created), seen: Number(r.seen || 0), ip: r.ip, hw: hwRead(r.hw), kind: devKind(r.ua), me: me && me.id === r.id ? 1 : 0 })), lost, thisLinked: me ? 1 : 0, ...bizState(await bizRow(biz())) };
  },
  // ---- AI assistant (see aiAsk) ----
  'GET /api/ai': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    return { ok: true, on: aiAllowed() ? 1 : 0, key: aiKey() ? 1 : 0, auth: AIA.status(), model: AI_MODEL, mailOn: mailOn() ? 1 : 0, ...(await aiSettings()), use: await aiUsage() };
  },
  'POST /api/ai/set': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const cap = Math.min(+process.env.AI_CAP_MAX || 500, Math.max(1, Math.round(+b.cap || 20))), mail = !!b.mail, weekly = !!b.weekly, alerts = !!b.alerts;
    await rawPool.query('INSERT INTO bb_ai_set (biz,cap,mail,weekly,alerts) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (biz) DO UPDATE SET cap=$2, mail=$3, weekly=$4, alerts=$5', [biz(), cap, mail, weekly, alerts]);
    await audit('ai-settings', who.n, ipOf(req), 'cap $' + cap + (mail ? ', morning email' : '') + (weekly ? ', weekly email' : '') + (alerts ? ', alerts' : ''));
    return { ok: true, cap, mail, weekly, alerts };
  },
  'POST /api/ai/brief': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    try { return { ok: true, ...(await aiBrief(!!b.force, !!b.peek && !b.force)) }; } catch (e) { return [400, { error: e.message }]; }
  },
  'POST /api/ai/weekly': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    try { return { ok: true, ...(await aiWeekly(!!b.force)) }; } catch (e) { return [400, { error: e.message }]; }
  },
  'POST /api/ai/json': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const k = String(b.kind || ''); if (!AI_JSON[k]) return [400, { error: 'Unknown question' }];
    if (JSON.stringify(isObj(b.data) ? b.data : {}).length > 200000) return [413, { error: 'Too much data for one question' }];
    try { return { ok: true, json: await aiJson(k, isObj(b.data) ? b.data : {}, String(b.q || '').slice(0, 300)) }; } catch (e) { return [400, { error: e.message }]; }
  },
  'POST /api/ai/ask': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const sys = AI_KINDS[String(b.kind || '')]; if (!sys || b.kind === 'weekly') return [400, { error: 'Unknown question' }];
    const data = JSON.stringify(isObj(b.data) ? b.data : {}); if (data.length > 200000) return [413, { error: 'Too much data for one question. Pick a shorter period.' }];
    const qn = String(b.q || '').slice(0, 500).trim(); if (b.kind === 'ask' && !qn) return [400, { error: 'Type a question' }];
    try { return { ok: true, text: await aiAsk(sys, aiScrub((qn ? 'Question: ' + qn + '\n\n' : '') + 'Data:\n' + data), b.kind === 'winback' ? 900 : 1100) }; } catch (e) { return [400, { error: e.message }]; }
  },
  'POST /api/ai/invoice': async (req, b, who) => {
    if (!who) return [401, { error: 'Sign in' }];
    if (who.role !== 'admin' && !rsHas(await getDoc((s, a) => pool.query(s, a), 'pos_g'), 'rc', who.n)) return [403, { error: 'Not allowed to receive stock' }];
    const pages = (Array.isArray(b.pages) ? b.pages : []).slice(0, 8).map(String).filter(x => /^[A-Za-z0-9+/=]+$/.test(x)), pdf = /^[A-Za-z0-9+/=]+$/.test(String(b.pdf || '')) ? String(b.pdf) : '';
    if (!pages.length && !pdf) return [400, { error: 'Add the invoice pages first' }];
    if (pages.reduce((a, x) => a + x.length, 0) + pdf.length > 26e6) return [413, { error: 'The invoice is too large for AI reading. Use fewer pages.' }];
    const content = [...(pdf ? [{ type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: pdf } }] : pages.map(d => ({ type: 'image', source: { type: 'base64', media_type: 'image/jpeg', data: d } }))),
      { type: 'text', text: 'Read this supplier invoice for a retail store receiving stock. Reply with JSON only, no other text: {"supplier": string, "invoiceNo": string, "lines": [{"name": string, "code": string (UPC/barcode or item code printed on the line, else ""), "qty": number (sellable units received: if the line is in cases or packs and the pack size is printed, multiply, e.g. 2 cases of 12 = 24), "unitCost": number (cost per sellable unit, after any line discount, before tax)}], "notes": string (anything unclear, e.g. a line you could not read or a pack size that was not printed)}. Skip tax, deposit, shipping and fee lines. Do not guess numbers you cannot read; put the line in notes instead.' }];
    let t; try { t = await aiAsk('You read supplier invoices accurately and reply only with the JSON asked for.', content, 4000, true); } catch (e) { return [400, { error: e.message }]; }
    let j = null; try { j = JSON.parse((t.match(/\{[\s\S]*\}/) || ['null'])[0]); } catch (e) {}
    if (!isObj(j) || !Array.isArray(j.lines)) return [400, { error: 'The AI could not read this invoice. Try clearer photos.' }];
    const lines = j.lines.filter(isObj).slice(0, 300).map(l => ({ name: String(l.name || '').slice(0, 120), code: String(l.code || '').replace(/[^\w-]/g, '').slice(0, 40), qty: Math.max(0, Math.min(1e5, Math.round(+l.qty || 0))), cost: Math.max(0, Math.round((+l.unitCost || 0) * 100) / 100) }));
    await audit('ai-invoice', who.n, ipOf(req), lines.length + ' lines');
    return { ok: true, supplier: String(j.supplier || '').slice(0, 80), invoiceNo: String(j.invoiceNo || '').slice(0, 40), notes: String(j.notes || '').slice(0, 600), lines };
  },
  // Quick photo add: read a product photo (name, brand, size, flavour, category, barcode, age-restricted)
  'POST /api/ai/item': async (req, b, who) => {
    if (!who) return [401, { error: 'Sign in' }];
    { const g = (await getDoc((s, a) => pool.query(s, a), 'pos_g')) || {};
      if (!g.qpOn) return [403, { error: 'Quick photo add is off. An admin can turn it on in Settings › Items & Inventory.' }];
      if (who.role !== 'admin' && !(rsHas(g, 'ed', who.n) && rsHas(g, 'qp', who.n))) return [403, { error: 'Quick photo add needs permission from an admin' }]; }
    const img = String(b.img || ''); if (!/^[A-Za-z0-9+/=]{100,}$/.test(img) || img.length > 4e6) return [400, { error: 'Take the photo again' }];
    const content = [{ type: 'image', source: { type: 'base64', media_type: 'image/jpeg', data: img } }, { type: 'text', text: 'This is a photo of one product in a convenience, vape or coffee shop. Read the package. Reply with JSON only: {"name": string (product name as a shopper would say it, without the brand if the brand is separate), "brand": string, "size": string (e.g. "12 oz", "30ml", "20 ct", "" if not shown), "flavor": string ("" if none), "category": string (a short store category such as "Energy drinks", "Snacks", "Vapes", "Coffee"), "barcode": string (only the digits of a UPC/EAN barcode if you can clearly read all of them, else ""), "age": boolean (true for tobacco, nicotine, vape, alcohol or lottery)}' }];
    let t; try { t = await aiAsk('You read product packaging accurately and reply only with the JSON asked for.', content, 600, true); } catch (e) { return [400, { error: e.message }]; }
    let j = null; try { j = JSON.parse((t.match(/\{[\s\S]*\}/) || ['null'])[0]); } catch (e) {}
    if (!isObj(j)) return [400, { error: 'The AI could not read this photo. Try a clearer one.' }];
    const S = (x, n) => String(x || '').replace(/[<>]/g, '').trim().slice(0, n);
    await audit('ai-item', who.n, ipOf(req), S(j.name, 60));
    return { ok: true, item: { name: S(j.name, 80), brand: S(j.brand, 40), size: S(j.size, 20), flavor: S(j.flavor, 30), category: S(j.category, 40), barcode: String(j.barcode || '').replace(/\D/g, '').slice(0, 14), age: j.age === true } };
  },
  // Photo proof for a staff task: saved once, read back by admins (and the person who took it)
  'POST /api/taskimg': async (req, b, who) => {
    if (!who) return [401, { error: 'Sign in' }];
    const m = /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(String(b.data || '')); if (!m) return [400, { error: 'Use a photo' }];
    const buf = Buffer.from(m[1], 'base64'); if (buf.length > 1.5e6) return [413, { error: 'The photo is too large' }];
    if (!(buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff)) return [400, { error: 'That file is not a real photo' }];
    await pool.query('CREATE TABLE IF NOT EXISTS pos_timg (id text PRIMARY KEY, by text, at bigint, data bytea)');
    const id = crypto.randomBytes(10).toString('hex');
    await pool.query('INSERT INTO pos_timg (id,by,at,data) VALUES ($1,$2,$3,$4)', [id, who.n, Date.now(), buf]);
    await pool.query('DELETE FROM pos_timg WHERE at < $1', [Date.now() - 180 * 864e5]); // kept for 6 months
    return { ok: 1, id };
  },
  'GET /api/taskimg': async (req, b, who, url) => {
    if (!who) return [401, { error: 'Sign in' }];
    const id = String(url.searchParams.get('id') || ''); if (!/^[a-f0-9]{20}$/.test(id)) return [404, { error: 'Not found' }];
    await pool.query('CREATE TABLE IF NOT EXISTS pos_timg (id text PRIMARY KEY, by text, at bigint, data bytea)');
    const r = (await pool.query('SELECT by,data FROM pos_timg WHERE id=$1', [id])).rows[0];
    if (!r || (who.role !== 'admin' && r.by !== who.n)) return [404, { error: 'Not found' }];
    return ['raw', r.data, 'image/jpeg'];
  },
  'POST /api/ai/help': async (req, b, who) => {
    if (!who) return [401, { error: 'Sign in' }];
    const qn = String(b.q || '').slice(0, 500).trim(); if (!qn) return [400, { error: 'Type a question' }];
    try { return { ok: true, text: await aiAsk(AI_HELP, 'Signed in as: ' + (who.role === 'admin' ? 'admin' : 'employee') + '\nQuestion: ' + aiScrub(qn), 600) }; } catch (e) { return [400, { error: e.message }]; }
  },
  // Admin on a till: save this till's card terminal and printer settings
  'POST /api/dev/hw': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const d = devOf(); if (!d) return { ok: true, saved: 0 };
    const old = hwRead(d.hw) || {}, h = hwClean({ ...old, ...(isObj(b.hw) ? b.hw : {}) }); if (!h) return [400, { error: 'Nothing to save' }];
    await rawPool.query('UPDATE bb_dev SET hw=$2 WHERE id=$1', [d.id, JSON.stringify(h)]); d.hw = JSON.stringify(h);
    await audit('device-hw', who.n, ipOf(req), d.loc);
    return { ok: true, saved: 1 };
  },
  'POST /api/dev/code': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const loc = String(b.loc || ''); if (!(await locsOf()).some(l => l.id === loc)) return [400, { error: 'Choose a store' }];
    const st = bizState(await bizRow(biz())); if (st.lock) return [402, { error: 'Your subscription needs attention first (Settings > Billing)' }];
    const n = await tillCount(biz());
    if (n >= st.tills) return [402, { error: tillFull(n) }];
    const ABC = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789', code = Array.from(crypto.randomBytes(8), x => ABC[x % 32]).join('');
    await rawPool.query('INSERT INTO bb_code (code,biz,loc,exp,by) VALUES ($1,$2,$3,$4,$5)', [tokHash(code), biz(), loc, Date.now() + 36e5, who.n]);
    await audit('device-code', who.n, ipOf(req), loc);
    return { code: code.slice(0, 4) + '-' + code.slice(4), exp: Date.now() + 36e5 };
  },
  // An admin links the device they are on as a till, without a code (e.g. a till whose link was lost)
  'POST /api/dev/self': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    if (devOf()) return [200, { error: 'This device is already linked' }];
    const loc = String(b.loc || ''); if (!(await locsOf()).some(l => l.id === loc)) return [400, { error: 'Choose a store' }];
    const st = bizState(await bizRow(biz())), n = await tillCount(biz());
    if (n >= st.tills) return [402, { error: tillFull(n) }];
    const dev = await newDevice(biz(), loc, String(b.name || '').trim().slice(0, 40) || 'Till' + (devKind(req.headers['user-agent']) ? ' (' + devKind(req.headers['user-agent']) + ')' : ''), req);
    await pool.query('UPDATE pos_sessions SET dev=$2 WHERE token=$1', [who.token, tokHash(dev)]);
    await audit('device-link', who.n, ipOf(req), loc + ' (this device)');
    return { ok: 1, dev, biz: biz() };
  },
  // Remove tills not used for a number of days (not the one asking), and sign out whoever was on them
  'POST /api/dev/clean': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const days = Math.max(7, Math.min(365, parseInt(b.days) || 30)), me = devOf(), cut = Date.now() - days * 864e5;
    const r = await rawPool.query('DELETE FROM bb_dev WHERE biz=$1 AND COALESCE(seen, created) < $2 AND id <> $3 RETURNING id', [biz(), cut, me ? me.id : '']);
    for (const x of r.rows) await pool.query('DELETE FROM pos_sessions WHERE dev=$1', [x.id]);
    await audit('device-clean', who.n, ipOf(req), r.rowCount + ' not used in ' + days + ' days');
    return { ok: 1, n: r.rowCount };
  },
  'POST /api/dev/edit': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const id = String(b.id || '').replace(/[^a-f0-9]/g, '');
    const r = id.length >= 16 && (await rawPool.query('SELECT id,loc FROM bb_dev WHERE biz=$1 AND id LIKE $2', [biz(), id + '%'])).rows[0];
    if (!r) return [404, { error: 'Till not found' }];
    if (b.remove) { await rawPool.query('DELETE FROM bb_dev WHERE id=$1', [r.id]); await pool.query('DELETE FROM pos_sessions WHERE dev=$1', [r.id]); // whoever was signed in on it is signed out
      await audit('device-remove', who.n, ipOf(req), r.loc); return { ok: true }; }
    if (b.name) await rawPool.query('UPDATE bb_dev SET name=$2 WHERE id=$1', [r.id, String(b.name).slice(0, 40)]);
    if (b.hw) { const h = hwClean(b.hw); if (!h) return [400, { error: 'Nothing to save' }]; await rawPool.query('UPDATE bb_dev SET hw=$2 WHERE id=$1', [r.id, JSON.stringify(h)]); await audit('device-hw', who.n, ipOf(req), r.loc); }
    if (b.loc && b.loc !== r.loc) {
      if (!(await locsOf()).some(l => l.id === b.loc)) return [400, { error: 'Unknown store' }];
      await rawPool.query('UPDATE bb_dev SET loc=$2 WHERE id=$1', [r.id, b.loc]); await audit('device-move', who.n, ipOf(req), r.loc + ' → ' + b.loc);
    }
    return { ok: true };
  },
  // Admin: subscription
  'GET /api/billing': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const r = await bizRow(biz(), 1);
    return { ...bizState(r), legacy: biz() === LEGACY ? 1 : 0, stripe: stripeOn() ? 1 : 0, hasSub: r && r.sub ? 1 : 0, price: process.env.PRICE_TEXT || '', per: Number(process.env.PRICE_PER_TILL || process.env.PRICE_PER_STORE) || 0, locs: (await locsOf()).length, linked: biz() === LEGACY ? 0 : await tillCount(biz()) };
  },
  'POST /api/billing/checkout': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    if (!stripeOn()) return [400, { error: 'Billing is not switched on yet' }];
    const r = await bizRow(biz(), 1); if (!r || biz() === LEGACY) return [400, { error: 'Nothing to pay for this business' }];
    const qty = Math.min(500, Math.max(1, await tillCount(biz()), parseInt(b.n) || 0)), f = { mode: 'subscription', 'line_items[0][price]': process.env.STRIPE_PRICE, 'line_items[0][quantity]': String(qty), client_reference_id: biz(), 'subscription_data[metadata][biz]': biz(), allow_promotion_codes: 'true', success_url: base() + '/pos#billing=ok', cancel_url: base() + '/pos#billing=cancel' };
    if (r.cus) f.customer = r.cus; else if (r.email) f.customer_email = r.email;
    if (r.status === 'trial' && Number(r.trial_end) > Date.now() + 2 * 864e5) f['subscription_data[trial_end]'] = String(Math.floor(Number(r.trial_end) / 1000));
    try { const ss = await stripe('POST', '/checkout/sessions', f); await audit('billing-checkout', who.n, ipOf(req), qty + ' tills'); return { url: ss.url }; } catch (e) { return [502, { error: e.message }]; }
  },
  'POST /api/billing/portal': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const r = await bizRow(biz(), 1); if (!stripeOn() || !r || !r.cus) return [400, { error: 'No billing account yet' }];
    try { const ps = await stripe('POST', '/billing_portal/sessions', { customer: r.cus, return_url: base() + '/pos' }); return { url: ps.url }; } catch (e) { return [502, { error: e.message }]; }
  },
  'POST /api/billing/tills': async (req, b, who) => { // change how many tills are paid for
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    const n = Math.min(500, Math.max(1, parseInt(b.n) || 1)), r = await bizRow(biz(), 1); if (!r || !r.sub || !stripeOn()) return [400, { error: 'Subscribe first (Settings › Account & Security › Billing)' }];
    const have = await tillCount(biz()); if (n < have) return [400, { error: 'Remove a till first: ' + have + ' tills are linked (Settings › Locations & Devices › Tills)' }];
    try { const sub = await stripe('GET', '/subscriptions/' + r.sub), item = sub.items.data[0]; await stripe('POST', '/subscription_items/' + item.id, { quantity: String(n), proration_behavior: 'create_prorations' }); await stripeSync(await stripe('GET', '/subscriptions/' + r.sub)); await audit('billing-tills', who.n, ipOf(req), String(n)); return { ok: 1, tills: n }; } catch (e) { return [502, { error: e.message }]; }
  },
  'POST /api/billing/stores': (req, b, who) => routes['POST /api/billing/tills'](req, b, who), // older tills used this name
  // Admin: this business's own Twilio account for texts
  'GET /api/integrations': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    if (biz() === LEGACY) return { legacy: 1 };
    const r = await bizRow(biz(), 1), s = r && r.sec ? unseal(r.sec) || {} : {};
    return { tw: !!(s.tw_sid && s.tw_tok && s.tw_from), tw_from: s.tw_from || '', hook: base() + '/api/twilio/in' + bq() };
  },
  'POST /api/integrations': async (req, b, who) => {
    if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    if (biz() === LEGACY) return [400, { error: 'This business uses the settings in Render' }];
    const r = await bizRow(biz(), 1), s = r && r.sec ? unseal(r.sec) || {} : {};
    if (b.clear) { delete s.tw_sid; delete s.tw_tok; delete s.tw_from; }
    else { const sid = String(b.sid || '').trim(), tk = String(b.tok || '').trim(), from = e164(b.from);
      if (!/^AC[0-9a-f]{32}$/i.test(sid)) return [400, { error: 'The Account SID starts with AC' }]; if (!from) return [400, { error: 'Enter your Twilio phone number' }];
      if (tk) s.tw_tok = tk; else if (!s.tw_tok) return [400, { error: 'Enter the Auth Token' }]; s.tw_sid = sid; s.tw_from = from; }
    await rawPool.query('UPDATE bb_biz SET sec=$2 WHERE id=$1', [biz(), seal(s)]); bizCache.delete(biz()); await audit('integrations', who.n, ipOf(req), 'twilio');
    return { ok: true };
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
  "img-src 'self' data: blob:", "connect-src 'self' http://127.0.0.1:17890", "frame-src 'self' blob: https://www.youtube-nocookie.com", "media-src 'self' blob: https:", "worker-src 'self'", "manifest-src 'self'", "object-src 'none'", "base-uri 'self'", "form-action 'self'", "frame-ancestors 'none'"].join('; ');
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

const server = http.createServer((req, res) => tenantRun(req, res, handleReq));
async function handleReq(req, res) {
  const url = new URL(req.url, 'http://x');
  secure(res);
  if (url.pathname.startsWith('/img/')) res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin'); // product pictures are shown on your online shop
  try {
    if (req.method === 'GET' && url.pathname === '/') {
      return sendPage(res, SITE);
    }
    if (req.method === 'GET' && (url.pathname === '/pos' || url.pathname === '/pos/' || url.pathname === '/index.html')) {
      return sendPage(res, INDEX);
    }
    const si = req.method === 'GET' && /^\/site\/([a-z0-9-]+)\.webp$/.exec(url.pathname);
    if (si) { // website pictures
      const fp = path.join(__dirname, 'public', 'site', si[1] + '.webp');
      if (!fs.existsSync(fp)) return send(res, 404, 'Not found');
      res.writeHead(200, { 'Content-Type': 'image/webp', 'Cache-Control': 'public, max-age=86400' });
      return res.end(fs.readFileSync(fp));
    }
    if (req.method === 'GET' && url.pathname === '/site/intro.jpg') { res.writeHead(200, { 'Content-Type': 'image/jpeg', 'Cache-Control': 'public, max-age=86400' }); return res.end(fs.readFileSync(path.join(__dirname, 'public', 'site', 'intro.jpg'))); }
    if (req.method === 'GET' && url.pathname === '/site/intro.mp4') { // the tour video shown after signing up
      const fp = path.join(__dirname, 'public', 'site', 'intro.mp4'), size = fs.statSync(fp).size, m = /^bytes=(\d*)-(\d*)$/.exec(String(req.headers.range || ''));
      const base = { 'Content-Type': 'video/mp4', 'Accept-Ranges': 'bytes', 'Cache-Control': 'public, max-age=86400' };
      if (!m) { res.writeHead(200, { ...base, 'Content-Length': size }); return fs.createReadStream(fp).pipe(res); }
      let a = m[1] === '' ? size - parseInt(m[2] || '0') : parseInt(m[1]), b = m[1] !== '' && m[2] !== '' ? parseInt(m[2]) : size - 1; a = Math.max(0, a); b = Math.min(b, size - 1);
      if (!(a <= b)) { res.writeHead(416, { 'Content-Range': 'bytes */' + size }); return res.end(); }
      res.writeHead(206, { ...base, 'Content-Range': `bytes ${a}-${b}/${size}`, 'Content-Length': b - a + 1 }); return fs.createReadStream(fp, { start: a, end: b }).pipe(res);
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
    const md = req.method === 'GET' && /^\/media\/([a-f0-9]{16})$/.exec(url.pathname);
    if (md) { // customer display slide pictures and videos (public, like product pictures; videos support Range for Safari)
      const r = await pool.query('SELECT mime,data FROM pos_media WHERE id=$1', [md[1]]).catch(() => ({ rows: [] }));
      if (!r.rows[0]) return send(res, 404, 'Not found');
      const { mime, data } = r.rows[0], H = { 'Content-Type': mime, 'Cache-Control': 'public, max-age=31536000, immutable', 'Accept-Ranges': 'bytes' };
      const rg = /^bytes=(\d*)-(\d*)$/.exec(String(req.headers.range || ''));
      if (rg && (rg[1] || rg[2])) {
        let a = rg[1] ? +rg[1] : data.length - +rg[2], z = rg[1] && rg[2] ? Math.min(+rg[2], data.length - 1) : data.length - 1;
        if (a < 0) a = 0;
        if (a > z || a >= data.length) { res.writeHead(416, { 'Content-Range': 'bytes */' + data.length }); return res.end(); }
        res.writeHead(206, { ...H, 'Content-Range': `bytes ${a}-${z}/${data.length}`, 'Content-Length': z - a + 1 }); return res.end(data.subarray(a, z + 1));
      }
      res.writeHead(200, { ...H, 'Content-Length': data.length }); return res.end(data);
    }
    const im = req.method === 'GET' && /^\/img\/(\d+)\.jpg$/.exec(url.pathname);
    if (im) { // product pictures are public so online shops can show them
      const r = await pool.query('SELECT mime,data FROM pos_img WHERE id=$1', [parseInt(im[1])]);
      if (!r.rows[0]) return send(res, 404, 'Not found');
      res.writeHead(200, { 'Content-Type': r.rows[0].mime, 'Cache-Control': 'public, max-age=31536000, immutable' });
      return res.end(r.rows[0].data);
    }
    if (req.method === 'GET' && url.pathname === '/terms') return send(res, 200, termsPage(), { 'Content-Type': 'text/html; charset=utf-8' });
    if (req.method === 'GET' && url.pathname === '/privacy') return send(res, 200, privacyPage(), { 'Content-Type': 'text/html; charset=utf-8' });
    if (url.pathname === '/signup') { if (tooMany(req)) return send(res, 429, 'Too many requests'); return signupPage(req, res, url); }
    if (url.pathname === '/platform') return platform(req, res, url);
    if (url.pathname === '/api/stripe/hook' && req.method === 'POST') return stripeHook(req, res);
    { const st = bctx.getStore() || {};
      if (url.pathname.startsWith('/api/') && !['/api/status', '/api/link', '/api/twilio/in'].includes(url.pathname) && (st.bad || (biz() !== LEGACY && !st.dev) || (biz() === LEGACY && !st.dev && process.env.LEGACY_OPEN === '0')))
        return send(res, 401, { error: 'This till is not linked to a business', link: 1 }); }
    if (url.pathname === '/cloudprnt' || url.pathname === '/epson-sdp') return cloudPrint(req, res, url);
    if (url.pathname === '/acct/cb' && req.method === 'GET') return acctCallback(req, res, url);
    if (url.pathname === '/card' || url.pathname === '/card/manifest') { if (tooMany(req)) return send(res, 429, 'Too many requests'); return cardPage(req, res, url); }
    if (['/join', '/c', '/u', '/r', '/sms-terms', '/me'].includes(url.pathname) || url.pathname === '/api/twilio/in') {
      if (tooMany(req)) return send(res, 429, 'Too many requests');
      if (url.pathname === '/api/twilio/in' && req.method === 'POST') return mktTwilio(req, res);
      if (url.pathname === '/join' && req.method === 'POST') return mktJoin(req, res);
      if (url.pathname === '/me') return mePage(req, res, url);
      return mktPublic(req, res, url);
    }
    const h = routes[req.method + ' ' + url.pathname];
    if (!h) return send(res, 404, 'Not found');
    if (tooMany(req)) return send(res, 429, { error: 'Too many requests. Wait a minute and try again.' }, { 'Retry-After': '60' });
    if (url.pathname === '/api/setup' && hasAdmin(await users())) return send(res, 409, { error: 'This POS is already set up. Sign in instead.' });
    const lim = { '/api/media': 36 * 1024 * 1024, '/api/invoice': 28 * 1024 * 1024, '/api/ai/invoice': 28 * 1024 * 1024, '/api/login': 4096, '/api/logout': 4096, '/api/logout-all': 4096, '/api/users': 8192, '/api/login-email': 4096, '/api/login-code': 4096, '/api/forgot': 4096, '/api/reset': 4096, '/api/account/start': 4096, '/api/account/confirm': 4096, '/api/account/password': 4096, '/api/account/backup': 4096 }[url.pathname];
    const body = req.method === 'POST' ? await readBody(req, lim) : {};
    const who = url.pathname === '/api/status' || url.pathname === '/api/setup' || url.pathname === '/api/login' || AUTH_ROUTES.has(url.pathname) ? null : await whoIs(req);
    const out = await h(req, body, who, url);
    if (out && !Array.isArray(out) && out.token && !devOf() && biz() === LEGACY && !(await pinOnlyNow())) { /* the main business links a browser as a till when it first signs in, but not when PINs are limited to tills */ const ls = await locsOf(); out.dev = await newDevice(LEGACY, (ls[0] && ls[0].id) || 'main', 'Till' + (devKind(req.headers['user-agent']) ? ' (' + devKind(req.headers['user-agent']) + ')' : ''), req); out.biz = LEGACY; }
    if (Array.isArray(out) && out[0] === 'raw') { res.writeHead(200, { 'Content-Type': out[2] || 'application/octet-stream', 'Cache-Control': 'private, max-age=3600', 'Content-Security-Policy': "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'", 'Content-Disposition': 'inline' }); return res.end(out[1]); }
    if (Array.isArray(out)) return send(res, out[0], out[1], out[2]);
    return send(res, 200, out);
  } catch (e) {
    console.error(e);
    send(res, e.code === 413 ? 413 : e.code === 400 ? 400 : 500, { error: e.code === 413 ? 'Too much data' : e.code === 400 ? 'Bad request' : 'Server error' });
  }
}

server.requestTimeout = 60000; server.headersTimeout = 20000; // slow or stuck connections are closed
for (const f of [INDEX, SITE]) try { sendPage({ req: { headers: {} }, writeHead() {}, end() {} }, f); } catch (e) {} // warm the page cache
// Stock value history: once a day, each store's stock value at cost, and how much of it is in items that sold in the last 30 days
// (moving) or didn't (not moving). Kept 400 days in pos_valh, so Reports › Stock value can show the change over 8 weeks.
const valSoon = {};
async function valSnap() {
  const q = (s, a) => pool.query(s, a), g = (await getDoc(q, 'pos_g')) || {}, tz = (isObj(g.mkt) && g.mkt.tz) || 'America/Los_Angeles';
  let day; try { day = new Intl.DateTimeFormat('en-CA', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date()); } catch (e) { day = new Date().toISOString().slice(0, 10); }
  if (!g.valOn) return; // the stock value report is off
  const h = (await getDoc(q, 'pos_valh')) || {}, d = isObj(h.d) ? h.d : {}; if (d[day]) return;
  const prods = (Array.isArray(g.products) ? g.products : []).filter(p => isObj(p) && !p.nt), cut = new Date(Date.now() - 31 * 864e5).toISOString().slice(0, 10), out = {};
  for (const l of (Array.isArray(g.locs) ? g.locs : []).filter(isObj)) {
    const L = (await getDoc(q, 'pos_L_' + l.id)) || {}, sold = new Set();
    const r = await q(`SELECT data FROM pos_docs WHERE id LIKE $1 AND right(id, 10) >= $2`, ['pos\\_S\\_' + String(l.id).replace(/[\\_%]/g, '\\$&') + '\\_%', cut]);
    r.rows.forEach(x => Object.values(isObj(x.data && x.data.sales) ? x.data.sales : {}).forEach(sl => (isObj(sl) && Array.isArray(sl.lines) ? sl.lines : []).forEach(li => { if (isObj(li)) sold.add(li.id); })));
    let v = 0, mv = 0, u = 0;
    for (const p of prods) { const st = Number((L.stock || {})[p.id]) || 0; if (st <= 0) continue; const c = st * (Number(p.cost) || 0); v += c; u += st; if (sold.has(p.id)) mv += c; }
    out[l.id] = { v: Math.round(v * 100) / 100, mv: Math.round(mv * 100) / 100, u };
  }
  const keep = Object.keys(d).sort().slice(-399), nd = {}; keep.forEach(k => nd[k] = d[k]); nd[day] = out;
  await putDoc(q, 'pos_valh', { d: nd });
}
setInterval(() => forEachBiz(() => valSnap().catch(e => console.error('stock value', e.message))), 3 * 36e5).unref();
setTimeout(() => forEachBiz(() => valSnap().catch(e => console.error('stock value', e.message))), 60000).unref();
const SHOP = require('./shopify')({ pool, getDoc, seal, unseal, biz, audit, ipOf, publicUrl: PUBLIC_URL, forEachBiz });
const TERM = require('./terminals')({ pool, seal, unseal, biz, audit, ipOf, isObj }); // Dejavoo and Clover card machines through their clouds
const NOTE = require('./notify')({ pool, rawPool, biz, users, audit, ipOf });
const AUTO = require('./auto')({ pool, tx, getDoc, putDoc, dmerge, isObj, forEachBiz, biz, send: (k, m, o) => NOTE.send(k, m, o).catch(() => 0) });
const SCAN = require('./scan')({ pool, getDoc, sendMail, mailOn: () => !!MAIL.key, seal, unseal, privateIp, forEachBiz, audit, ipOf, biz });
initGlobal().then(() => initDb()).then(() => server.listen(PORT, () => { console.log('Till POS on port ' + PORT); backup.start(rawPool, { sendMail }); }))
  .catch(e => { console.error('Database setup failed', e); process.exit(1); });
