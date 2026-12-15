// Tobacco scan data: the weekly file of every tobacco sale, made on the server and sent by SFTP to each
// manufacturer's data processor (for example MSA for Reynolds), so it goes even when no till is open.
//
// Settings live in the shop's pos_g document (g.scan: on, stores, manufacturers, store details).
// The SFTP logins live only on the server, in the pos_scan table, with the password encrypted (seal),
// and are never sent to a browser. pos_scan also keeps a record of every file sent.
//
// The file has one row per sale line, return or refund (the same rows as Reports > Scan data in Bill Bex).
// Weekly sending: from Monday 4 AM (store time) Bill Bex sends last week's file for each store and manufacturer
// that has "send every week" on, once. If sending fails it tries again every half hour and emails the admins once a day.
const crypto = require('crypto');

const MF = ['altria', 'rai', 'itg'];
const MFN = { altria: 'Altria', rai: 'Reynolds', itg: 'ITG Brands', other: 'Other tobacco' };
const UMN = { pack: 'Pack', carton: 'Carton', can: 'Can / tin', each: 'Each' };
const HEAD = ['Outlet Name', 'Manufacturer Account Number', 'Store Address', 'City', 'State', 'ZIP', 'Week Ending Date', 'Transaction Date', 'Transaction Time', 'Transaction ID', 'Line Number', 'Transaction Type', 'UPC', 'Product Description', 'Manufacturer', 'Unit of Measure', 'Quantity', 'Unit Price', 'Extended Price', 'Multi-pack Flag', 'Multi-pack Quantity', 'Multi-pack Discount (store)', 'Manufacturer Discount', 'Manufacturer Promotion Name', 'Manufacturer Buydown', 'Store Discount', 'Loyalty Discount', 'Final Sales Price', 'Loyalty ID', 'Age Verified'];
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const SQL = `CREATE TABLE IF NOT EXISTS pos_scan (k text PRIMARY KEY, v text NOT NULL, at bigint NOT NULL)`;

// dates: YYYY-MM-DD keys; a week starts on Monday
const addDays = (k, n) => new Date(Date.parse(k + 'T12:00:00Z') + n * 864e5).toISOString().slice(0, 10);
const monOf = k => { const d = new Date(k + 'T12:00:00Z').getUTCDay(); return addDays(k, -((d + 6) % 7)); };
function parts(tz, t) { try { return new Intl.DateTimeFormat('en-CA', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }).formatToParts(new Date(t)).reduce((o, p) => (o[p.type] = p.value, o), {}); } catch (e) { return null; } }
const dayOf = (tz, t) => { const p = parts(tz, t); return p ? p.year + '-' + p.month + '-' + p.day : new Date(t).toISOString().slice(0, 10); };
const timeOf = (tz, t) => { const p = parts(tz, t); return p ? p.hour + ':' + p.minute + ':' + p.second : new Date(t).toISOString().slice(11, 19); };
const us = k => { const [y, m, d] = k.split('-'); return m + '/' + d + '/' + y; };

// barcodes: every UPC written the long way (12-digit UPC-A), same as the till
function eToA(e) { // 7 digits (number system + 6) -> 12-digit UPC-A, or ''
  if (!/^[01]\d{6}$/.test(e)) return ''; const n = e[0], d = e.slice(1); let m;
  const x = d[5];
  if ('012'.includes(x)) m = d[0] + d[1] + x + '0000' + d[2] + d[3] + d[4];
  else if (x === '3') m = d[0] + d[1] + d[2] + '00000' + d[3] + d[4];
  else if (x === '4') m = d[0] + d[1] + d[2] + d[3] + '00000' + d[4];
  else m = d[0] + d[1] + d[2] + d[3] + d[4] + '0000' + x;
  const b = n + m; let s = 0; for (let i = 0; i < 11; i++) s += (+b[i]) * (i % 2 ? 1 : 3);
  return b + ((10 - s % 10) % 10);
}
function bcLong(c) {
  c = String(c || '').trim();
  if (/^0\d{12}$/.test(c)) return c.slice(1);
  if (/^[01]\d{7}$/.test(c)) { const x = eToA(c.slice(0, 7)); if (x && x[11] === c[7]) return x; }
  if (/^\d{7}$/.test(c)) { const x = eToA('0' + c.slice(0, 6)); if (x && x[11] === c[6]) return x; }
  return c;
}
const csvs = v => { v = String(v ?? ''); if (/^[=+@\t\r]/.test(v) || /^-[^\d.]/.test(v)) v = "'" + v; return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
const money = v => (Math.round((+v || 0) * 100) / 100).toFixed(2);

// rows for one manufacturer, store and week (wk = the Monday). sales: every sale of that store that could matter.
function rows({ mf, loc, wk, g, sales, cust, tz }) {
  const S = isObj(g.scan) ? g.scan : {}, st = isObj(S.st) && isObj(S.st[loc]) ? S.st[loc] : {}, locs = Array.isArray(g.locs) ? g.locs : [];
  const prod = new Map((Array.isArray(g.products) ? g.products : []).filter(isObj).map(p => [p.id, p]));
  const lname = (locs.find(l => isObj(l) && l.id === loc) || {}).name || loc, a = wk, b = addDays(wk, 6), out = [];
  const mine = l => isObj(l) && !l.gc && (l.mf || (prod.get(l.id) || {}).mf) === mf;
  const add = (s, l, i, q, t, kind, mul) => {
    const p = prod.get(l.id) || {}, sd = isObj(l.sd) ? l.sd : {}, qty = +l.qty || 0, price = +l.price || 0, k = qty ? q / qty : 0, gross = price * q;
    const net = l.n != null ? (+l.n || 0) * k : gross, old = !l.mf && l.n == null, pp = (+sd.pp || 0) * k, pm = (+sd.pm || 0) * k, multi = sd.mq > 1;
    const mp = multi ? pp - pm : 0, rd = old ? 0 : (+sd.rd || 0) * k + (multi ? 0 : pp - pm), ly = (+sd.ly || 0) * k, rest = old ? Math.max(0, gross - net) : 0;
    const cu = s.cust && isObj(cust[s.cust]) ? cust[s.cust] : null;
    out.push([lname, (isObj(st.acct) ? st.acct[mf] : '') || '', st.addr || '', st.city || '', st.state || '', st.zip || '', us(b), us(dayOf(tz, t)), timeOf(tz, t), s.no, i + 1, kind,
      bcLong((Array.isArray(p.bc) ? p.bc : [])[0] || ''), l.name || p.name || '', MFN[mf] || mf, UMN[l.um || p.um] || 'Each',
      mul * q, money(price), money(mul * gross), multi ? 'Y' : 'N', multi ? sd.mq : '', money(mul * mp), money(mul * pm), sd.pn || '', money(mul * (+l.rb || 0) * q),
      money(mul * (rd + rest)), money(mul * ly), money(mul * net), S.loy && cu ? (cu.mc || '') : '', s.idChecked ? 'Y' : 'N']);
  };
  const inW = t => { const k = dayOf(tz, t); return k >= a && k <= b; };
  for (const s of sales.filter(isObj).sort((x, y) => (+x.at || 0) - (+y.at || 0))) { // per sale: its lines, then a refund, then returns (same as the till's report)
    const L = Array.isArray(s.lines) ? s.lines : [];
    if (inW(s.at)) L.forEach((l, i) => { if (mine(l)) add(s, l, i, +l.qty || 0, s.at, 'Sale', 1); });
    if (s.refunded && s.refAt && inW(s.refAt)) L.forEach((l, i) => { if (mine(l)) add(s, l, i, +l.qty || 0, s.refAt, 'Refund', -1); });
    (Array.isArray(s.returns) ? s.returns : []).forEach(r => { if (!isObj(r) || !inW(r.at)) return; (Array.isArray(r.lines) ? r.lines : []).forEach(y => { const i = L.findIndex(l => isObj(l) && l.id === y.id), l = L[i]; if (l && mine(l)) add(s, l, i, +y.qty || 0, r.at, 'Return', -1); }); });
  }
  return out;
}
const toCsv = r => [HEAD, ...r].map(x => x.map(csvs).join(',')).join('\r\n') + '\r\n';
const fileName = (cfg, mf, lname, wk) => { const pre = String(cfg.pre || '').replace(/[^A-Za-z0-9_-]/g, '') || ('BillBex_' + MFN[mf].replace(/\W/g, '') + '_' + String(lname).replace(/[^A-Za-z0-9]+/g, '')); return pre + '_' + addDays(wk, 6).replace(/-/g, '') + '.csv'; };

module.exports = function scan(H) {
  // H: { pool, getDoc, sendMail, mailOn, seal, unseal, privateIp, forEachBiz, audit, ipOf, biz }
  const q = (s, a) => H.pool.query(s, a), ready = new Set();
  const init = async () => { if (!ready.has(H.biz())) { await q(SQL); ready.add(H.biz()); } };
  const get = async k => { await init(); const r = await q('SELECT v,at FROM pos_scan WHERE k=$1', [k]); return r.rows[0] ? { v: JSON.parse(r.rows[0].v), at: +r.rows[0].at } : null; };
  const put = async (k, v) => { await init(); await q('INSERT INTO pos_scan (k,v,at) VALUES ($1,$2,$3) ON CONFLICT (k) DO UPDATE SET v=EXCLUDED.v,at=EXCLUDED.at', [k, JSON.stringify(v), Date.now()]); };
  const cfgOf = async mf => { const r = await get('cfg|' + mf); return r ? r.v : null; };
  const pub = c => c ? { host: c.host, port: c.port, user: c.user, dir: c.dir, pre: c.pre || '', auto: !!c.auto, hasPass: !!c.pass, test: c.test || null } : null;

  async function salesFor(loc, wk) { // a store's sales docs from 120 days before the week (returns of older sales) to its end
    const from = 'pos_S_' + loc + '_' + addDays(wk, -120), to = 'pos_S_' + loc + '_' + addDays(wk, 8);
    const r = await q('SELECT id,data FROM pos_docs WHERE id >= $1 AND id <= $2 AND id LIKE $3', [from, to, 'pos\\_S\\_' + loc.replace(/[\\_%]/g, '\\$&') + '\\_%']);
    const out = []; for (const d of r.rows) { const m = /^pos_S_(.+)_(\d{4}-\d{2}-\d{2})$/.exec(d.id); if (!m || m[1] !== loc) continue; for (const s of Object.values(isObj(d.data && d.data.sales) ? d.data.sales : {})) out.push(s); }
    return out;
  }
  async function file(mf, loc, wk) {
    const g = (await H.getDoc(q, 'pos_g')) || {}, cust = ((await H.getDoc(q, 'pos_cust')) || {}).cust || {}, tz = (isObj(g.mkt) && g.mkt.tz) || 'America/Los_Angeles';
    const r = rows({ mf, loc, wk, g, sales: await salesFor(loc, wk), cust, tz }), lname = ((Array.isArray(g.locs) ? g.locs : []).find(l => isObj(l) && l.id === loc) || {}).name || loc;
    return { csv: toCsv(r), n: r.length, lname, g, tz };
  }
  async function connect(c) {
    let Client; try { Client = require('ssh2-sftp-client'); } catch (e) { throw new Error('SFTP is not installed on the server yet. Redeploy Bill Bex.'); }
    const host = String(c.host || '').trim();
    if (!/^[A-Za-z0-9.-]{1,253}$/.test(host)) throw new Error('Enter the SFTP server name, for example sftp.example.com');
    if (!(process.env.SCAN_ALLOW_LOCAL === '1' && process.env.NODE_ENV !== 'production')) { // automated tests only; never set on Render
      const a = await require('dns').promises.lookup(host, { all: true }).catch(() => { throw new Error('Cannot find ' + host); });
      if (!a.length || a.some(x => H.privateIp(x.address))) throw new Error('That server is on a private network, which is not allowed');
    }
    const s = new Client(), pass = c.pass ? H.unseal(c.pass) : null;
    await s.connect({ host, port: +c.port || 22, username: String(c.user || ''), password: pass && pass.p ? pass.p : undefined, readyTimeout: 20000, retries: 0 });
    return s;
  }
  async function upload(mf, loc, wk, why) {
    const c = await cfgOf(mf); if (!c || !c.host) throw new Error('Add the SFTP login for ' + MFN[mf] + ' first');
    const f = await file(mf, loc, wk), name = fileName(c, mf, f.lname, wk), dir = String(c.dir || '').trim().replace(/\/+$/, '');
    const s = await connect(c);
    try { await s.put(Buffer.from(f.csv, 'utf8'), (dir ? dir + '/' : '') + name); } finally { await s.end().catch(() => {}); }
    const rec = { at: Date.now(), n: f.n, name, why };
    await put('sent|' + mf + '|' + loc + '|' + wk, rec);
    return rec;
  }
  async function sentList() { await init(); const r = await q(`SELECT k,v FROM pos_scan WHERE k LIKE 'sent|%' OR k LIKE 'fail|%' ORDER BY at DESC LIMIT 300`); return r.rows.map(x => ({ k: x.k, ...JSON.parse(x.v) })); }

  // weekly job: last week's file (and the week before, if it never went), from Monday 4 AM store time
  async function job() {
    const g = (await H.getDoc(q, 'pos_g')) || {}, S = isObj(g.scan) ? g.scan : {}; if (!S.on) return;
    const tz = (isObj(g.mkt) && g.mkt.tz) || 'America/Los_Angeles', p = parts(tz, Date.now()); if (!p) return;
    const today = p.year + '-' + p.month + '-' + p.day, mon = monOf(today); if (today === mon && +p.hour < 4) return;
    const locs = (Array.isArray(g.locs) ? g.locs : []).filter(l => isObj(l) && (!Array.isArray(S.locs) || !S.locs.length || S.locs.includes(l.id)));
    const fails = [];
    for (const mf of MF) {
      if (!isObj(S.mf) || !S.mf[mf]) continue; const c = await cfgOf(mf); if (!c || !c.auto || !c.host) continue;
      for (const wk of [addDays(mon, -14), addDays(mon, -7)]) {
        if (c.from && wk < c.from) continue; // only weeks from when weekly sending was turned on
        for (const l of locs) {
          if (await get('sent|' + mf + '|' + l.id + '|' + wk)) continue;
          try { await upload(mf, l.id, wk, 'weekly'); await q('DELETE FROM pos_scan WHERE k=$1', ['fail|' + mf + '|' + l.id + '|' + wk]); }
          catch (e) { const k = 'fail|' + mf + '|' + l.id + '|' + wk, old = await get(k); await put(k, { at: Date.now(), err: String(e.message).slice(0, 200), mailed: old && old.v.mailed }); fails.push({ k, mf, l, wk, err: e.message, old }); }
        }
      }
    }
    // email the admins once a day about anything that didn't go
    const due = fails.filter(f => !(f.old && f.old.v.mailed > Date.now() - 20 * 36e5));
    if (due.length && H.mailOn()) {
      const to = [...new Set((Array.isArray(g.users) ? g.users : []).filter(u => isObj(u) && u.role === 'admin' && /@/.test(u.em || '')).map(u => u.em))];
      const txt = 'Bill Bex could not send these tobacco scan data files:\n\n' + due.map(f => MFN[f.mf] + ', ' + (f.l.name || f.l.id) + ', week of ' + f.wk + ': ' + f.err).join('\n') +
        '\n\nBill Bex keeps trying every half hour. Check the SFTP login in Settings > Payments and receipts > Tobacco scan data. Files must reach the manufacturer by the second Friday after the week ends.';
      let ok = false; for (const em of to) { try { await H.sendMail(em, 'Scan data file not sent', txt); ok = true; } catch (e) { console.error('scan mail', e.message); } }
      if (ok) for (const f of due) { const cur = await get(f.k); if (cur) await put(f.k, { ...cur.v, mailed: Date.now() }); }
    }
  }
  setInterval(() => H.forEachBiz(() => job().catch(e => console.error('scan data', e.message))), 30 * 6e4).unref();

  const okMf = v => MF.includes(v) ? v : '', okWk = v => /^\d{4}-\d{2}-\d{2}$/.test(v || '') && monOf(v) === v ? v : '';
  return {
    rows, toCsv, HEAD, job, bcLong,
    // POST /api/scan {a: status | cfg | test | file | send}
    route: async (req, b, who) => {
      if (!who) return [401, { error: 'Sign in' }];
      if (who.role !== 'admin') return [403, { error: 'Admin only' }];
      const a = String(b.a || ''), mf = okMf(b.mf);
      if (a === 'status') { const cfg = {}; for (const m of MF) cfg[m] = pub(await cfgOf(m)); return [200, { cfg, sent: await sentList() }]; }
      if (a === 'run') { await job(); return [200, { ok: 1 }]; } // send whatever is due now (same as the half-hourly job)
      if (!mf) return [400, { error: 'Choose a manufacturer' }];
      if (a === 'cfg') {
        const old = (await cfgOf(mf)) || {}, host = String(b.host || '').trim().slice(0, 253), port = Math.min(65535, Math.max(1, parseInt(b.port) || 22));
        if (b.off) { await q('DELETE FROM pos_scan WHERE k=$1', ['cfg|' + mf]); await H.audit('scan-sftp-off', who.n, H.ipOf(req), mf); return [200, { ok: 1 }]; }
        if (host && !/^[A-Za-z0-9.-]{1,253}$/.test(host)) return [200, { error: 'Enter the server name only, for example sftp.example.com' }];
        const c = { host, port, user: String(b.user || '').trim().slice(0, 100), dir: String(b.dir || '').trim().replace(/\.\./g, '').slice(0, 200), pre: String(b.pre || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 60),
          pass: typeof b.pass === 'string' && b.pass ? H.seal({ p: b.pass.slice(0, 200) }) : old.pass || '', auto: b.auto ? 1 : 0, from: b.auto ? (old.auto && old.from ? old.from : String(b.from || '')) : '', test: old.host === host && old.user === String(b.user || '').trim() ? old.test || null : null };
        if (c.auto && !/^\d{4}-\d{2}-\d{2}$/.test(c.from)) c.from = monOf(new Date().toISOString().slice(0, 10));
        await put('cfg|' + mf, c); await H.audit('scan-sftp', who.n, H.ipOf(req), mf + ' ' + host); return [200, { ok: 1, cfg: pub(c) }];
      }
      if (a === 'test') {
        const c = await cfgOf(mf); if (!c || !c.host) return [200, { error: 'Save the SFTP login first' }];
        try { const s = await connect(c); let n = 0; try { const dir = String(c.dir || '').trim() || '.'; n = (await s.list(dir)).length; } finally { await s.end().catch(() => {}); } await put('cfg|' + mf, { ...c, test: { at: Date.now(), ok: 1 } }); return [200, { ok: 1, n }]; }
        catch (e) { await put('cfg|' + mf, { ...c, test: { at: Date.now(), ok: 0, err: String(e.message).slice(0, 200) } }); return [200, { error: 'Could not connect: ' + e.message }]; }
      }
      const loc = String(b.loc || ''), wk = okWk(b.wk); if (!loc || !wk) return [400, { error: 'Choose a store and week' }];
      if (a === 'file') { const f = await file(mf, loc, wk); return [200, { csv: f.csv, n: f.n }]; }
      if (a === 'send') { try { const r = await upload(mf, loc, wk, b.test ? 'test' : 'by ' + who.n); await H.audit('scan-send', who.n, H.ipOf(req), mf + ' ' + loc + ' ' + wk); return [200, { ok: 1, ...r }]; } catch (e) { return [200, { error: 'Not sent: ' + e.message }]; } }
      return [400, { error: 'Unknown action' }];
    },
  };
};
module.exports.rows = rows; module.exports.toCsv = toCsv; module.exports.HEAD = HEAD; module.exports.bcLong = bcLong;
