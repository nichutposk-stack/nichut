'use strict';
// Cloud card machines (terminals.js): Dejavoo SPIn and Clover, against pretend clouds and an in-memory database.
let pass = 0, fail = 0; const ok = (n, c, i) => { if (c) { pass++; console.log('PASS ' + n); } else { fail++; console.log('FAIL ' + n + (i ? '  ->  ' + JSON.stringify(i).slice(0, 500) : '')); } };
const T = new Map(), TX = new Map(), calls = [];
const pool = { query: async (sql, a = []) => {
  if (/^CREATE TABLE/.test(sql)) return { rows: [] };
  if (/INSERT INTO pos_term \(/.test(sql)) { T.set(a[0], { v: a[1], at: T.has(a[0]) ? T.get(a[0]).at : a[2] }); return { rows: [] }; }
  if (/INSERT INTO pos_termtx/.test(sql)) { TX.set(a[0], { tid: a[1], v: a[2] }); return { rows: [] }; }
  if (/SELECT v FROM pos_termtx/.test(sql)) return { rows: TX.has(a[0]) ? [{ v: TX.get(a[0]).v }] : [] };
  if (/SELECT v FROM pos_term WHERE/.test(sql)) return { rows: T.has(a[0]) ? [{ v: T.get(a[0]).v }] : [] };
  if (/SELECT id,v FROM pos_term/.test(sql)) return { rows: [...T.entries()].map(([id, x]) => ({ id, v: x.v })) };
  if (/DELETE FROM pos_term/.test(sql)) { T.delete(a[0]); return { rows: [] }; }
  throw new Error('sql ' + sql);
} };
let dj = [], cl = []; // queued answers from the pretend clouds
const fake = async (url, o) => { const body = o.body ? JSON.parse(o.body) : null; calls.push({ url, body, h: o.headers || {} }); const list = /spinpos/.test(url) ? dj : cl; const x = list.shift(); if (!x) throw new Error('no answer queued for ' + url); if (x === 'drop') throw new Error('network down'); return { status: x.s || 200, json: async () => x.j }; };
const seal = o => 'S:' + Buffer.from(JSON.stringify(o)).toString('base64'), unseal = s => { try { return JSON.parse(Buffer.from(String(s).slice(2), 'base64').toString()); } catch (e) { return null; } };
const M = require('../terminals')({ pool, seal, unseal, audit: async () => {}, ipOf: () => '1.2.3.4', isObj: v => v && typeof v === 'object' && !Array.isArray(v), fetch: fake });
const admin = { n: 'Boss', role: 'admin' }, cashier = { n: 'Sam', role: 'emp' };
const djOk = (amt, extra) => ({ j: { GeneralResponse: { ResultCode: '0', StatusCode: '0000', Message: 'Approved' }, Amounts: { TotalAmount: amt, Amount: amt, TipAmount: 0 }, AuthCode: 'A1B2C3', TransactionNumber: '17', RRN: '998877', CardData: { CardType: 'Credit', CardBrand: 'Visa', Last4: '4242', EntryType: 'Contactless' }, ...extra } });
const djNo = code => ({ j: { GeneralResponse: { ResultCode: code[0] === '2' ? '2' : '1', StatusCode: code, Message: 'Declined', DetailedMessage: code === '1015' ? 'Declined' : 'The operation has timed out' } } });
(async () => {
  // set up: only admins, keys checked, keys never come back
  let r = await M.route({}, { a: 'save', kind: 'dejavoo', name: 'Front', tpn: '1234567890', ak: 'AbCdE12345', env: 'test' }, cashier);
  ok('Only an admin can add a card machine', Array.isArray(r) && r[0] === 403);
  r = await M.route({}, { a: 'save', kind: 'dejavoo', name: 'Front', tpn: '12', ak: 'x' }, admin); ok('A wrong TPN is refused with a clear message', Array.isArray(r) && /TPN/.test(r[1].error));
  r = await M.route({}, { a: 'save', kind: 'dejavoo', name: 'Front', tpn: '1234567890', ak: 'AbCdE12345', env: 'test' }, admin); const D = r.id;
  r = await M.route({}, { a: 'save', kind: 'clover', name: 'Back', serial: 'C032UQ83960149', tok: 'tok-0123456789abcdefghij', env: 'test' }, admin); const C = r.id;
  const L = (await M.route({}, { a: 'list' }, cashier)).terms;
  ok('The list shows names and the last 4 of the TPN or serial, never the keys', L.length === 2 && !JSON.stringify(L).includes('AbCdE12345') && !JSON.stringify(L).includes('tok-0123') && !JSON.stringify(L).includes('1234567890') && /7890$/.test(L[0].who), L);
  ok('Keys are stored locked (sealed)', [...T.values()].every(x => x.v.startsWith('S:')));
  // Dejavoo sale approved
  dj.push(djOk(21.6)); r = await M.route({}, { a: 'pay', tid: D, cents: 2160, ref: 'R101-aaaaaa', edc: 'credit' }, cashier);
  const c0 = calls.at(-1);
  ok('Dejavoo: sale goes to the test host with the TPN, Auth key, amount in dollars and a unique reference', c0.url === 'https://test.spinpos.net/v2/Payment/Sale' && c0.body.Amount === 21.6 && c0.body.Tpn === '1234567890' && c0.body.Authkey === 'AbCdE12345' && c0.body.ReferenceId === 'R101-aaaaaa' && c0.body.PaymentType === 'Credit', c0.body);
  ok('Dejavoo: approved with last 4, card brand, approval code', r.approved && r.approvedCents === 2160 && r.last4 === '4242' && r.cardType === 'Visa' && r.auth === 'A1B2C3' && r.kind === 'dejavoo', r);
  dj.push(djOk(10)); r = await M.route({}, { a: 'pay', tid: D, cents: 1000, ref: 'R102-bbbbbb', edc: 'debit' }, cashier);
  ok('Dejavoo: debit is sent as Debit (the machine asks for the PIN)', calls.at(-1).body.PaymentType === 'Debit' && r.approved);
  // declined
  dj.push(djNo('1015')); r = await M.route({}, { a: 'pay', tid: D, cents: 500, ref: 'R103-cccccc' }, cashier);
  ok('Dejavoo: a decline is not approved and says why', !r.approved && !r.lost && /Declined/.test(r.hostMessage), r);
  // answer lost: timed out, but the status check finds it approved
  dj.push(djNo('2007'), djOk(15)); r = await M.route({}, { a: 'pay', tid: D, cents: 1500, ref: 'R104-dddddd' }, cashier);
  ok('Dejavoo: when the answer times out, Bill Bex asks the status and finds it approved', r.approved && calls.at(-1).url.endsWith('/v2/Payment/Status') && calls.at(-1).body.ReferenceId === 'R104-dddddd', r);
  // lost and unknown: the try is remembered; Try again checks it before charging again
  dj.push(djNo('2007'), djNo('2007')); r = await M.route({}, { a: 'pay', tid: D, cents: 900, ref: 'R105-eeeeee' }, cashier);
  ok('Dejavoo: no answer at all is reported as lost, not as declined', !r.approved && r.lost === true && r.ref === 'R105-eeeeee', r);
  const n0 = calls.length; dj.push(djOk(9)); r = await M.route({}, { a: 'pay', tid: D, cents: 900, ref: 'R105-ffffff', prev: 'R105-eeeeee' }, cashier);
  ok('Try again: the lost try is looked up first; it had gone through, so no second charge', r.approved && r.again === 1 && calls.length === n0 + 1 && calls.at(-1).url.endsWith('/v2/Payment/Status'), [r, calls.slice(n0).map(c => c.url)]);
  const n1 = calls.length; r = await M.route({}, { a: 'pay', tid: D, cents: 2160, ref: 'R101-aaaaaa' }, cashier);
  ok('The same try sent twice is answered from the record, not charged again', r.approved && r.again === 1 && calls.length === n1);
  dj.push(djNo('1001')); dj.push(djOk(9)); r = await M.route({}, { a: 'pay', tid: D, cents: 900, ref: 'R106-gggggg', prev: 'R103-cccccc' }, cashier);
  ok('Try again after a real decline charges normally', r.approved && calls.at(-1).url.endsWith('/v2/Payment/Sale'));
  // refund
  dj.push(djOk(5)); r = await M.route({}, { a: 'pay', tid: D, cents: 500, ref: 'R107-hhhhhh', type: 'return' }, cashier);
  ok('Dejavoo: refunds use Return', r.approved && calls.at(-1).url.endsWith('/v2/Payment/Return'));
  // Clover sale
  cl.push({ j: { payment: { id: 'PAY1234567890', amount: 2160, tipAmount: 300, result: 'SUCCESS', cardTransaction: { last4: '1111', cardType: 'MC', authCode: 'Z9', entryType: 'EMV_CONTACTLESS' } } } });
  r = await M.route({}, { a: 'pay', tid: C, cents: 2160, ref: 'R201-aaaaaa' }, cashier); const c1 = calls.at(-1);
  ok('Clover: payment goes to the sandbox with the device serial, Bearer token, an idempotency key and the amount in cents', c1.url === 'https://apisandbox.dev.clover.com/connect/v1/payments' && c1.h['x-clover-device-id'] === 'C032UQ83960149' && c1.h.authorization === 'Bearer tok-0123456789abcdefghij' && c1.h['idempotency-key'] === 'R201-aaaaaa' && c1.body.amount === 2160 && c1.body.final === true, c1);
  ok('Clover: approved with the tip the customer added, last 4 and payment id', r.approved && r.approvedCents === 2460 && r.tipCents === 300 && r.last4 === '1111' && r.txn === 'PAY1234567890', r);
  cl.push({ s: 400, j: { message: 'Card declined' } }); r = await M.route({}, { a: 'pay', tid: C, cents: 800, ref: 'R202-bbbbbb' }, cashier);
  ok('Clover: a decline is not approved', !r.approved && /declined/i.test(r.hostMessage), r);
  cl.push('drop', { j: { payment: { id: 'PAY2', amount: 700, result: 'SUCCESS', cardTransaction: {} } } }); r = await M.route({}, { a: 'pay', tid: C, cents: 700, ref: 'R203-cccccc' }, cashier);
  const tw = calls.slice(-2);
  ok('Clover: if the connection drops, it asks again with the same idempotency key (Clover never charges twice)', r.approved && tw.every(x => x.h['idempotency-key'] === 'R203-cccccc'), tw.map(x => x.h['idempotency-key']));
  cl.push({ j: { refund: { id: 'REF1', amount: 500 } } }); r = await M.route({}, { a: 'pay', tid: C, cents: 500, ref: 'R204-dddddd', type: 'return', orig: { txn: 'PAY1234567890' } }, cashier);
  ok('Clover: refunds go back to the original payment', r.approved && calls.at(-1).url.endsWith('/connect/v1/payments/PAY1234567890/refunds') && calls.at(-1).body.amount === 500);
  r = await M.route({}, { a: 'pay', tid: C, cents: 500, ref: 'R205-eeeeee', type: 'return' }, cashier);
  ok('Clover: a refund of a payment not taken on this Clover says to refund it on the Clover', !r.approved && r.manualOk === 1, r);
  // test connection
  dj.push({ j: { TerminalStatus: 'Online', Tpn: '1234567890' } }); r = await M.route({}, { a: 'test', id: D }, admin);
  ok('Test connection: Dejavoo TerminalStatus Online', r.ok && /Online/.test(r.status) && /TerminalStatus\?request\.tpn=1234567890/.test(calls.at(-1).url));
  cl.push({ s: 401, j: {} }); r = await M.route({}, { a: 'test', id: C }, admin); ok('Test connection: a bad Clover token is explained', !r.ok && /token/.test(r.status));
  // checks
  r = await M.route({}, { a: 'pay', tid: D, cents: 0, ref: 'x1234' }, cashier); ok('A zero amount is refused', Array.isArray(r) && r[0] === 400);
  r = await M.route({}, { a: 'pay', tid: 'nope', cents: 100 }, cashier); ok('A removed machine gives a clear message', Array.isArray(r) && r[0] === 404);
  r = await M.route({}, { a: 'pay', tid: D, cents: 100 }, null); ok('Card payments need a signed-in person', Array.isArray(r) && r[0] === 401);
  ok('No card number or key is stored with the payment records', ![...TX.values()].some(x => /AbCdE12345|tok-0123|4242424242/.test(x.v)));
  console.log(`${pass} of ${pass + fail} card machine checks passed`); process.exit(fail ? 1 : 0);
})().catch(e => { console.log('FAIL crashed ' + e.stack); process.exit(1); });
