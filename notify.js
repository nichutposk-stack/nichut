// Phone alerts (web push) and asking a manager: approvals for discounts, returns and opening the drawer, and messages.
//
// Alerts: each phone or computer that turns alerts on in Bill Bex saves a push subscription (pos_pushsub), with the kinds of
// alerts it wants. Bill Bex sends them with web push (VAPID keys made once and kept in bb_vapid). Only the push services
// of Apple, Google, Mozilla and Microsoft are allowed as addresses, so nobody can make the server call any other address.
// On iPhone, alerts work once Bill Bex is added to the Home Screen (iOS 16.4 or later).
//
// Asking a manager (pos_appr): an employee asks (a discount, a return, opening the drawer, or a message). Admins get an alert
// and answer from any device. An approved return lets that employee save one return on that receipt (see grants()).
const crypto = require('crypto');

const KINDS = { week: 'Weekly summary (Monday morning)', appr: 'Approvals and messages from staff', ret: 'Refunds and returns', drawer: 'Cash drawer opened without a sale', cash: 'Cash drawer short or over at count', day: 'End of day sales total', low: 'Items running low (with the end of day total)', dev: 'A till lost its link to the business', task: 'Staff tasks waiting for approval' };
const PUSH_HOSTS = [/(^|\.)push\.apple\.com$/, /^fcm\.googleapis\.com$/, /^android\.googleapis\.com$/, /(^|\.)push\.services\.mozilla\.com$/, /(^|\.)notify\.windows\.com$/];
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const SQL = [`CREATE TABLE IF NOT EXISTS pos_pushsub (ep text PRIMARY KEY, who text NOT NULL, v text NOT NULL, at bigint NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS pos_appr (id text PRIMARY KEY, v text NOT NULL, at bigint NOT NULL)`];
const APPR_K = { disc: 'Discount', ret: 'Return', drawer: 'Open the cash drawer', msg: 'Message' };

module.exports = function notify(H) {
  // H: { pool, rawPool, biz, users, audit, ipOf }
  const q = (s, a) => H.pool.query(s, a), ready = new Set();
  const init = async () => { if (!ready.has(H.biz())) { for (const s of SQL) await q(s); ready.add(H.biz()); } };
  let wp = null, keys = null;
  async function vapid() {
    if (keys) return keys;
    if (process.env.VAPID_PUBLIC_KEY && process.env.VAPID_PRIVATE_KEY) return (keys = { pub: process.env.VAPID_PUBLIC_KEY, priv: process.env.VAPID_PRIVATE_KEY });
    await H.rawPool.query('CREATE TABLE IF NOT EXISTS bb_vapid (k text PRIMARY KEY, pub text NOT NULL, priv text NOT NULL)');
    let r = await H.rawPool.query("SELECT pub,priv FROM bb_vapid WHERE k='v'");
    if (!r.rows[0]) {
      const W = lib(); if (!W) return null;
      const g = W.generateVAPIDKeys();
      await H.rawPool.query("INSERT INTO bb_vapid (k,pub,priv) VALUES ('v',$1,$2) ON CONFLICT (k) DO NOTHING", [g.publicKey, g.privateKey]);
      r = await H.rawPool.query("SELECT pub,priv FROM bb_vapid WHERE k='v'");
    }
    return (keys = r.rows[0]);
  }
  const lib = () => { if (!wp) { try { wp = require('web-push'); } catch (e) { wp = false; } } return wp; };
  const okEp = ep => { try { const u = new URL(ep); if (process.env.PUSH_ALLOW_LOCAL === '1' && process.env.NODE_ENV !== 'production' && /^(127\.0\.0\.1|localhost)$/.test(u.hostname)) return true; return u.protocol === 'https:' && PUSH_HOSTS.some(r => r.test(u.hostname)); } catch (e) { return false; } };

  // send one alert to everyone who wants this kind (admins), or to one person (to: name)
  async function send(kind, msg, opt = {}) {
    const W = lib(); if (!W) return 0; await init();
    const k = await vapid(); if (!k) return 0; const us = await H.users(), adm = new Set(us.filter(u => u.role === 'admin' && u.h).map(u => u.n));
    const r = await q('SELECT ep,who,v FROM pos_pushsub'); let n = 0;
    const body = JSON.stringify({ title: String(msg.title || 'Bill Bex').slice(0, 80), body: String(msg.body || '').slice(0, 240), url: String(msg.url || '/pos').slice(0, 200), tag: String(msg.tag || kind).slice(0, 60) });
    for (const row of r.rows) {
      let v; try { v = JSON.parse(row.v); } catch (e) { continue; }
      if (opt.to ? row.who !== opt.to : !(adm.has(row.who) && Array.isArray(v.kinds) && (v.kinds.includes(kind) || (opt.also && v.kinds.includes(opt.also))))) continue;
      if (opt.skip && row.who === opt.skip) continue;
      try {
        await W.sendNotification(v.sub, body, { TTL: 3600, urgency: kind === 'appr' ? 'high' : 'normal', vapidDetails: { subject: process.env.VAPID_SUBJECT || 'mailto:support@billbex.com', publicKey: k.pub, privateKey: k.priv } });
        n++;
      } catch (e) {
        if (e && (e.statusCode === 404 || e.statusCode === 410)) await q('DELETE FROM pos_pushsub WHERE ep=$1', [row.ep]); // phone turned alerts off or uninstalled
        else console.error('push', e && (e.statusCode || e.message));
      }
    }
    return n;
  }

  const getA = async id => { await init(); const r = await q('SELECT v FROM pos_appr WHERE id=$1', [id]); return r.rows[0] ? JSON.parse(r.rows[0].v) : null; };
  const putA = async (id, v) => { await init(); await q('INSERT INTO pos_appr (id,v,at) VALUES ($1,$2,$3) ON CONFLICT (id) DO UPDATE SET v=EXCLUDED.v,at=EXCLUDED.at', [id, JSON.stringify(v), v.at]); };
  const rate = new Map(); // alerts and requests per person per hour
  const tooMany = (k, max) => { const now = Date.now(), a = (rate.get(k) || []).filter(t => t > now - 36e5); if (a.length >= max) return true; a.push(now); rate.set(k, a); return false; };
  const str = (v, n) => String(v ?? '').replace(/[<>\u0000-\u001f]/g, ' ').trim().slice(0, n);

  // receipts an employee may save one return on now: approved, not used, within 30 minutes
  async function grants(who) {
    await init(); const r = await q("SELECT id,v FROM pos_appr WHERE at > $1", [Date.now() - 31 * 6e4]), out = new Map();
    for (const x of r.rows) { const v = JSON.parse(x.v); if (v.k === 'ret' && v.st === 'ok' && !v.used && v.by === who.n && v.ans && v.ans.at > Date.now() - 30 * 6e4 && Number.isInteger(v.d && v.d.no)) out.set(v.d.no, { id: x.id, ap: v.ans.by }); }
    return out;
  }
  async function used(ids) { for (const id of ids) { const v = await getA(id); if (v && !v.used) { v.used = Date.now(); await putA(id, v); } } }

  return {
    KINDS, send, grants, used,
    // POST /api/alerts {a: key | sub | unsub | me | test | notify}
    alerts: async (req, b, who) => {
      if (!who) return [401, { error: 'Sign in' }];
      const a = String(b.a || ''); await init();
      if (a === 'key') { const k = await vapid(); if (!k) return [200, { error: 'Alerts are not installed on the server yet' }]; return [200, { pub: k.pub, on: !!lib(), kinds: who.role === 'admin' ? KINDS : {} }]; }
      const ep = String((b.sub && b.sub.endpoint) || b.ep || '');
      if (a === 'sub') {
        if (!okEp(ep) || !isObj(b.sub) || !isObj(b.sub.keys) || typeof b.sub.keys.p256dh !== 'string' || typeof b.sub.keys.auth !== 'string') return [200, { error: 'This browser gave an address Bill Bex does not send alerts to' }];
        const kinds = who.role === 'admin' ? (Array.isArray(b.kinds) ? b.kinds.filter(k => k in KINDS) : Object.keys(KINDS)) : [];
        const v = { sub: { endpoint: ep, keys: { p256dh: b.sub.keys.p256dh.slice(0, 200), auth: b.sub.keys.auth.slice(0, 100) } }, kinds, dev: str(b.dev, 60) };
        await q('INSERT INTO pos_pushsub (ep,who,v,at) VALUES ($1,$2,$3,$4) ON CONFLICT (ep) DO UPDATE SET who=EXCLUDED.who,v=EXCLUDED.v,at=EXCLUDED.at', [ep, who.n, JSON.stringify(v), Date.now()]);
        return [200, { ok: 1, kinds }];
      }
      if (a === 'unsub') { await q('DELETE FROM pos_pushsub WHERE ep=$1 AND (who=$2 OR $3)', [ep, who.n, who.role === 'admin']); return [200, { ok: 1 }]; }
      if (a === 'me') { const r = await q('SELECT v FROM pos_pushsub WHERE ep=$1 AND who=$2', [ep, who.n]); return [200, { on: !!r.rows[0], kinds: r.rows[0] ? JSON.parse(r.rows[0].v).kinds : [] }]; }
      if (a === 'test') { const r = await q('SELECT ep FROM pos_pushsub WHERE ep=$1 AND who=$2', [ep, who.n]); if (!r.rows[0]) return [200, { error: 'Turn alerts on first' }];
        const n = await send('test', { title: 'Bill Bex', body: 'Alerts work on this device.', tag: 'test' }, { to: who.n }); return [200, { ok: 1, n }]; }
      if (a === 'notify') { // the till reports something worth an alert (a refund, a no-sale drawer, a short drawer, the day's total)
        const k = String(b.k || ''); if (!(k in KINDS) || k === 'appr') return [400, { error: 'Unknown alert' }];
        if (tooMany('n|' + H.biz() + '|' + who.n, 60)) return [200, { ok: 0 }];
        const n = await send(k, { title: str(b.title, 80) || KINDS[k], body: str(b.body, 240), url: '/pos', tag: k + '-' + Date.now() }, { skip: who.n });
        return [200, { ok: 1, n }];
      }
      return [400, { error: 'Unknown action' }];
    },
    // POST /api/appr {a: ask | get | list | ans | mine}
    appr: async (req, b, who) => {
      if (!who) return [401, { error: 'Sign in' }];
      const a = String(b.a || '');
      if (a === 'ask') {
        const k = String(b.k || ''); if (!(k in APPR_K)) return [400, { error: 'Unknown request' }];
        if (tooMany('a|' + H.biz() + '|' + who.n, 40)) return [200, { error: 'Too many requests. Wait a little.' }];
        const d = isObj(b.d) ? b.d : {}, id = crypto.randomBytes(9).toString('hex');
        const v = { k, by: who.n, at: Date.now(), st: 'wait', t: str(b.t, 240), loc: str(b.loc, 60), d: { ...(Number.isInteger(d.no) ? { no: d.no } : {}), ...(Number.isFinite(Number(d.amt)) ? { amt: Math.round(Number(d.amt) * 100) / 100 } : {}), ...(d.dt === '%' || d.dt === '$' ? { dt: d.dt } : {}), ...(Number.isFinite(Number(d.dv)) ? { dv: Number(d.dv) } : {}) } };
        await putA(id, v);
        const n = await send('appr', { title: (k === 'msg' ? '💬 ' + who.n : '✋ ' + who.n + ' asks: ' + APPR_K[k]), body: v.t, url: '/pos#appr=' + id, tag: 'appr-' + id });
        return [200, { ok: 1, id, sent: n }];
      }
      if (a === 'get') { const v = await getA(String(b.id || '')); if (!v || (v.by !== who.n && who.role !== 'admin')) return [404, { error: 'Not found' }]; return [200, { st: v.st, ans: v.ans || null, k: v.k }]; }
      if (a === 'mine') { await init(); const r = await q('SELECT id,v FROM pos_appr WHERE at > $1 ORDER BY at DESC LIMIT 50', [Date.now() - 864e5]); return [200, { list: r.rows.map(x => ({ id: x.id, ...JSON.parse(x.v) })).filter(x => x.by === who.n) }]; }
      if (who.role !== 'admin') return [403, { error: 'Admin only' }];
      if (a === 'list') { await init(); const r = await q('SELECT id,v FROM pos_appr WHERE at > $1 ORDER BY at DESC LIMIT 100', [Date.now() - 2 * 864e5]); return [200, { list: r.rows.map(x => ({ id: x.id, ...JSON.parse(x.v) })) }]; }
      if (a === 'ans') {
        const id = String(b.id || ''), v = await getA(id); if (!v) return [404, { error: 'Not found' }];
        if (v.st !== 'wait' && v.k !== 'msg') return [200, { error: 'Already answered by ' + ((v.ans && v.ans.by) || 'someone'), st: v.st }];
        const ok = !!b.ok, note = str(b.note, 160);
        v.st = v.k === 'msg' ? 'seen' : ok ? 'ok' : 'no'; v.ans = { by: who.n, at: Date.now(), note };
        await putA(id, v); await H.audit('approval', who.n, H.ipOf(req), APPR_K[v.k] + ' for ' + v.by + ': ' + v.st + (v.t ? ' (' + v.t.slice(0, 80) + ')' : ''));
        await send('mine', { title: v.k === 'msg' ? who.n + ' replied' : APPR_K[v.k] + (ok ? ' approved' : ' not approved'), body: note || v.t, url: '/pos', tag: 'ans-' + id }, { to: v.by });
        return [200, { ok: 1, st: v.st }];
      }
      return [400, { error: 'Unknown action' }];
    },
  };
};
module.exports.KINDS = KINDS;
