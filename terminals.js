'use strict';
/* ---- Cloud card machines: Dejavoo (SPIn Cloud) and Clover (Cloud Pay Display / REST Pay Display API).
   The till asks the Bill Bex server, the server asks the card company's cloud, the cloud talks to the card machine.
   So any device can take cards: Windows, Mac, iPad, Android tablet, phone. (PAX still goes through the Bridge.)
   Machines are set up by an admin; their keys (Dejavoo Auth key, Clover access token) are sealed in pos_term and
   never sent to browsers. Card numbers never reach Bill Bex: only approved or not, amounts, last 4, card type, codes.
   Every attempt is kept in pos_termtx, so an answer lost on the way (internet drop) is looked up before trying again,
   and a customer is never charged twice. ---- */
const crypto = require('crypto');
module.exports = function terminals(H) {
  // H: { pool, seal, unseal, audit, ipOf, isObj, fetch }
  const q = (s, a) => H.pool.query(s, a), http = H.fetch || ((...a) => fetch(...a)), ready = new Set();
  const init = async () => { const k = H.biz ? H.biz() : 'x'; if (ready.has(k)) return; await q(`CREATE TABLE IF NOT EXISTS pos_term (id text PRIMARY KEY, v text NOT NULL, at bigint NOT NULL)`); await q(`CREATE TABLE IF NOT EXISTS pos_termtx (ref text PRIMARY KEY, tid text NOT NULL, v text NOT NULL, at bigint NOT NULL)`); ready.add(k); };
  const test = process.env.NODE_ENV !== 'production';
  const DJ = { live: 'https://spinpos.net', test: 'https://test.spinpos.net' }, CL = { live: 'https://api.clover.com', test: 'https://apisandbox.dev.clover.com' };
  const djBase = t => (test && process.env.SPIN_TEST_URL) || DJ[t.env === 'test' ? 'test' : 'live'];
  const clBase = t => (test && process.env.CLOVER_TEST_URL) || CL[t.env === 'test' ? 'test' : 'live'];
  const KINDS = { dejavoo: 'Dejavoo', clover: 'Clover' };
  const str = (v, n) => String(v == null ? '' : v).trim().slice(0, n);
  const pub = (id, t) => ({ id, name: t.name, kind: t.kind, loc: t.loc || '', env: t.env === 'test' ? 'test' : 'live', who: t.kind === 'dejavoo' ? 'TPN ' + String(t.tpn || '').slice(-4).padStart(String(t.tpn || '').length, '•') : 'Device ' + String(t.serial || '').slice(-4).padStart(8, '•'), key: t.kind === 'dejavoo' ? !!t.ak : !!t.tok });
  async function get(id) { await init(); const r = await q('SELECT v FROM pos_term WHERE id=$1', [id]); if (!r.rows[0]) return null; const v = H.unseal(r.rows[0].v); return v && typeof v === 'object' ? v : null; }
  async function list() { await init(); const r = await q('SELECT id,v FROM pos_term ORDER BY at'); return r.rows.map(x => { const v = H.unseal(x.v); return v ? pub(x.id, v) : null; }).filter(Boolean); }
  const putTx = async (ref, tid, v) => { await q('INSERT INTO pos_termtx (ref,tid,v,at) VALUES ($1,$2,$3,$4) ON CONFLICT (ref) DO UPDATE SET v=EXCLUDED.v,at=EXCLUDED.at', [ref, tid, JSON.stringify(v), Date.now()]); };
  const getTx = async ref => { const r = await q('SELECT v FROM pos_termtx WHERE ref=$1', [ref]); return r.rows[0] ? JSON.parse(r.rows[0].v) : null; };
  async function J(url, o, ms) { // fetch JSON with a time limit
    const ac = new AbortController(), tm = setTimeout(() => ac.abort(), ms || 150000);
    try { const r = await http(url, { ...o, signal: ac.signal }); const j = await r.json().catch(() => null); return { s: r.status, j }; }
    finally { clearTimeout(tm); }
  }

  // ---------- Dejavoo SPIn Cloud ----------
  const DJ_LOST = new Set(['2007', '2010', '1014']); // timed out / communication error: the answer may have been lost
  const dvOut = (j, cents) => {
    const g = (j && j.GeneralResponse) || {}, a = (j && j.Amounts) || {}, c = (j && j.CardData) || {}, sc = String(g.StatusCode || '');
    const ok = String(g.ResultCode) === '0' && (sc === '0000' || sc === '0001');
    const tot = Number(a.TotalAmount), tip = Number(a.TipAmount) || 0;
    return { approved: ok, partial: sc === '0001', approvedCents: ok ? (Number.isFinite(tot) && tot > 0 ? Math.round(tot * 100) : cents) : 0, tipCents: Math.round(tip * 100),
      last4: str(c.Last4, 4), cardType: str(c.CardBrand || (c.CardType !== 'None' ? c.CardType : ''), 20), entry: str(c.EntryType !== 'None' ? c.EntryType : '', 20), auth: str(j && j.AuthCode, 20),
      hostRef: str((j && (j.RRN || j.PNReferenceId)) || '', 40), txn: str(j && j.TransactionNumber, 20), code: sc, hostMessage: str(g.HostResponseMessage || g.DetailedMessage || g.Message, 120), lost: DJ_LOST.has(sc) };
  };
  async function dvCall(t, path, body) { return J(djBase(t) + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ...body, Tpn: t.tpn, Authkey: t.ak }) }); }
  async function dvStatus(t, ref, edc) {
    try { const r = await dvCall(t, '/v2/Payment/Status', { PaymentType: edc === 'debit' ? 'Debit' : 'Credit', ReferenceId: ref, PrintReceipt: 'No', GetReceipt: 'No', SPInProxyTimeout: 30 }); return r.j ? dvOut(r.j, 0) : null; } catch (e) { return null; }
  }
  async function dvPay(t, { cents, ref, type, edc }) {
    const body = { Amount: Math.round(cents) / 100, PaymentType: edc === 'debit' ? 'Debit' : 'Credit', ReferenceId: ref, PrintReceipt: 'No', GetReceipt: 'No', CaptureSignature: false, GetExtendedData: false, SPInProxyTimeout: 120 };
    let r; try { r = await dvCall(t, type === 'return' ? '/v2/Payment/Return' : '/v2/Payment/Sale', body); } catch (e) { r = null; }
    let o = r && r.j ? dvOut(r.j, cents) : { approved: false, lost: true };
    if (o.lost) { const s = await dvStatus(t, ref, edc); if (s && s.approved) o = { ...s, approvedCents: s.approvedCents || cents }; else if (s && s.code === '1001') o = { approved: false, hostMessage: 'The card machine has no record of this payment, so the customer was not charged' }; }
    return o;
  }

  // ---------- Clover Cloud ----------
  const clHead = (t, key) => ({ 'content-type': 'application/json', accept: 'application/json', authorization: 'Bearer ' + t.tok, 'x-clover-device-id': t.serial, 'x-pos-id': 'BillBex', 'user-agent': 'BillBex/1.0', 'x-clover-timeout': '120', ...(key ? { 'idempotency-key': key } : {}) });
  const clOut = (r, cents) => {
    const p = (r.j && r.j.payment) || {}, ct = p.cardTransaction || {}, ok = r.s === 200 && p.result === 'SUCCESS';
    return { approved: ok, approvedCents: ok ? (Number(p.amount) || cents) + (Number(p.tipAmount) || 0) : 0, tipCents: Number(p.tipAmount) || 0, last4: str(ct.last4, 4), cardType: str(ct.cardType, 20), entry: str(ct.entryType, 20), auth: str(ct.authCode, 20), hostRef: str(ct.referenceId, 40), txn: str(p.id, 20),
      code: String(r.s), hostMessage: ok ? '' : str((r.j && (r.j.message || (r.j.error && r.j.error.message))) || (p.result ? 'Result: ' + p.result : 'Not approved'), 120) };
  };
  async function clPay(t, { cents, ref, type, orig }) {
    if (type === 'return') {
      if (!orig || !orig.txn) return { approved: false, hostMessage: 'This card payment was not taken on this Clover, so refund it on the Clover itself', manualOk: 1 };
      let r; try { r = await J(clBase(t) + '/connect/v1/payments/' + encodeURIComponent(orig.txn) + '/refunds', { method: 'POST', headers: clHead(t, ref), body: JSON.stringify({ amount: Math.round(cents) }) }); } catch (e) { r = null; }
      if (!r) try { r = await J(clBase(t) + '/connect/v1/payments/' + encodeURIComponent(orig.txn) + '/refunds', { method: 'POST', headers: clHead(t, ref), body: JSON.stringify({ amount: Math.round(cents) }) }); } catch (e) { return { approved: false, lost: true }; }
      const ok = r.s === 200; return { approved: ok, approvedCents: ok ? (Number(r.j && r.j.refund && r.j.refund.amount) || cents) : 0, txn: str(r.j && r.j.refund && r.j.refund.id, 20), code: String(r.s), hostMessage: ok ? '' : str((r.j && r.j.message) || 'Refund not approved', 120) };
    }
    const body = JSON.stringify({ amount: Math.round(cents), externalPaymentId: ref.slice(0, 32), final: true, capture: true });
    let r; for (let i = 0; i < 2 && !r; i++) { try { r = await J(clBase(t) + '/connect/v1/payments', { method: 'POST', headers: clHead(t, ref), body }); } catch (e) { r = null; } } // same Idempotency-Key: never charged twice
    return r ? clOut(r, cents) : { approved: false, lost: true };
  }

  async function ping(t) {
    try {
      if (t.kind === 'dejavoo') { const r = await J(djBase(t) + '/v2/Common/TerminalStatus?request.tpn=' + encodeURIComponent(t.tpn) + '&request.authkey=' + encodeURIComponent(t.ak), { method: 'GET' }, 30000); const st = (r.j && r.j.TerminalStatus) || ''; return { ok: r.s === 200 && /online/i.test(st), status: st || 'No answer (' + r.s + ')' }; }
      const r = await J(clBase(t) + '/connect/v1/device/ping', { method: 'GET', headers: clHead(t) }, 30000); return { ok: r.s === 200, status: r.s === 200 ? 'Online' : r.s === 401 ? 'The access token was not accepted' : 'No answer (' + r.s + ')' };
    } catch (e) { return { ok: false, status: 'Could not reach ' + KINDS[t.kind] }; }
  }

  async function route(req, b, who) {
    if (!who) return [401, { error: 'Sign in' }]; await init();
    const a = String(b.a || '');
    if (a === 'list') return { terms: await list() }; // names only: every signed-in device picks its machine
    if (a === 'pay') { // charge or refund on a cloud card machine
      const t = await get(str(b.tid, 40)); if (!t) return [404, { error: 'This card machine is no longer set up. Choose it again in Settings › Hardware & Receipts.' }];
      const cents = Math.round(Number(b.cents)); if (!(cents > 0 && cents <= 9999999)) return [400, { error: 'Check the amount' }];
      const type = b.type === 'return' ? 'return' : 'sale', edc = b.edc === 'debit' ? 'debit' : 'credit';
      // an earlier try whose answer was lost: look it up first, so the customer is never charged twice
      if (b.prev && /^[A-Za-z0-9-]{4,50}$/.test(String(b.prev))) {
        const p = await getTx(String(b.prev));
        if (p && p.res && p.res.approved) return { ...p.res, ref: String(b.prev), again: 1 };
        if (p && t.kind === 'dejavoo') { const s = await dvStatus(t, String(b.prev), p.edc); if (s && s.approved) { await putTx(String(b.prev), b.tid, { ...p, res: s }); return { ...s, ref: String(b.prev), again: 1 }; } }
      }
      // the Register makes the reference for each try, so it can ask about it again if the answer is lost on the way back
      const ref = /^[A-Za-z0-9-]{4,40}$/.test(String(b.ref || '')) ? String(b.ref) : (str(b.ref, 20).replace(/[^A-Za-z0-9]/g, '') || 'S') + '-' + crypto.randomBytes(3).toString('hex');
      const seen = await getTx(ref); if (seen && seen.res) return { ...seen.res, ref, kind: t.kind, again: 1 };
      await putTx(ref, b.tid, { cents, type, edc, by: who.n, at: Date.now() });
      const o = t.kind === 'dejavoo' ? await dvPay(t, { cents, ref, type, edc }) : await clPay(t, { cents, ref, type, orig: H.isObj(b.orig) ? b.orig : null });
      await putTx(ref, b.tid, { cents, type, edc, by: who.n, at: Date.now(), res: o });
      return { ...o, ref, kind: t.kind };
    }
    if (who.role !== 'admin') return [403, { error: 'Admin access needed' }];
    if (a === 'save') {
      const id = /^[a-z0-9]{6,20}$/.test(String(b.id || '')) ? String(b.id) : crypto.randomBytes(6).toString('hex'), old = (await get(id)) || {};
      const kind = KINDS[b.kind] ? b.kind : old.kind; if (!kind) return [400, { error: 'Choose Dejavoo or Clover' }];
      const t = { kind, name: str(b.name, 40) || KINDS[kind], loc: str(b.loc, 60), env: b.env === 'test' ? 'test' : 'live' };
      if (kind === 'dejavoo') { t.tpn = str(b.tpn, 12) || old.tpn || ''; t.ak = str(b.ak, 10) || old.ak || ''; if (!/^[A-Za-z0-9]{10,12}$/.test(t.tpn)) return [400, { error: 'The TPN is 10 to 12 letters or numbers (on the Dejavoo screen or in iPOSpays)' }]; if (!/^[A-Za-z0-9]{10}$/.test(t.ak)) return [400, { error: 'The Auth key is 10 letters or numbers (iPOSpays › SPIn)' }]; }
      else { t.serial = str(b.serial, 20) || old.serial || ''; t.tok = str(b.tok, 200) || old.tok || ''; if (!/^[A-Za-z0-9]{8,20}$/.test(t.serial)) return [400, { error: 'Enter the Clover device serial number (Settings › About on the Clover)' }]; if (t.tok.length < 20) return [400, { error: 'Paste the Clover access token' }]; }
      await q('INSERT INTO pos_term (id,v,at) VALUES ($1,$2,$3) ON CONFLICT (id) DO UPDATE SET v=EXCLUDED.v', [id, H.seal(t), Date.now()]);
      await H.audit('term-save', who.n, H.ipOf(req), KINDS[kind] + ' ' + t.name);
      return { ok: 1, id, terms: await list() };
    }
    if (a === 'del') { await q('DELETE FROM pos_term WHERE id=$1', [str(b.id, 40)]); await H.audit('term-del', who.n, H.ipOf(req), str(b.id, 40)); return { ok: 1, terms: await list() }; }
    if (a === 'test') { const t = await get(str(b.id, 40)); if (!t) return [404, { error: 'Not found' }]; return await ping(t); }
    return [400, { error: 'Unknown request' }];
  }
  return { route, list, KINDS };
};
