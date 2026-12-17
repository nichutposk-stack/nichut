'use strict';
// Smart tasks (auto.js) against an in-memory database: making tasks, recounts, warm coolers, late alerts, the weekly summary.
const results = []; const check = (name, ok, info) => { results.push(ok); console.log((ok ? 'PASS ' : 'FAIL ') + name + (ok ? '' : '  ->  ' + JSON.stringify(info).slice(0, 600))); };
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
function dmerge(t, p) { for (const k in p) { const v = p[k]; if (v === null) delete t[k]; else if (isObj(v) && isObj(t[k])) dmerge(t[k], v); else t[k] = v; } return t; }
const docs = new Map(), sent = [];
const like = p => new RegExp('^' + p.replace(/\\(.)|([%_])|([^\\%_])/g, (m, esc, w, c) => esc ? esc.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : w === '%' ? '.*' : w === '_' ? '.' : c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')) + '$');
const pool = { query: async (sql, a = []) => {
  const all = [...docs.entries()].map(([id, data]) => ({ id, data: JSON.parse(JSON.stringify(data)) }));
  if (/pos\\\\_T\\\\_%/.test(sql) || sql.includes("'pos\\_T\\_%'")) return { rows: all.filter(r => /^pos_T_/.test(r.id) && r.id.slice(-10) >= a[0] && r.id.slice(-10) <= a[1]) };
  if (/id LIKE \$1/.test(sql)) { const re = like(a[0]); return { rows: all.filter(r => re.test(r.id) && r.id.slice(-10) >= a[1] && (a[2] == null || r.id.slice(-10) <= a[2])) }; }
  throw new Error('unexpected sql ' + sql);
} };
const getDoc = async (q, id) => docs.has(id) ? JSON.parse(JSON.stringify(docs.get(id))) : null;
const putDoc = async (q, id, d) => { docs.set(id, JSON.parse(JSON.stringify(d))); };
const H = { pool, tx: async fn => fn(pool.query), getDoc, putDoc, dmerge, isObj, forEachBiz: async fn => fn(), biz: () => 'main', send: async (k, m, o) => { sent.push({ k, m, o }); return 1; } };
const realSet = global.setInterval, realTo = global.setTimeout; global.setInterval = () => ({ unref() {} }); global.setTimeout = (f, ms) => ms >= 10000 ? { unref() {} } : realTo(f, ms);
const A = require('../auto')(H); global.setInterval = realSet; global.setTimeout = realTo;
const tz = 'America/Los_Angeles', { day, hm } = A.local(tz), mon = A.monOf(day);

(async () => {
  // a store with 30 items, two employees who worked there, one admin
  const products = Array.from({ length: 30 }, (_, i) => ({ id: i + 1, name: 'Item ' + (i + 1), price: i === 0 ? 25 : 3, cost: 1, cat: i < 5 ? 'Vapes' : i < 15 ? 'Drinks' : 'Snacks' }));
  products.push({ id: 99, name: 'Coffee cup', price: 2, nt: 1, cat: 'Coffee' });
  const g = { mkt: { tz }, locs: [{ id: 'l1', name: 'Main St' }], products, users: [{ n: 'Ann', h: 'x', role: 'emp' }, { n: 'Bob', h: 'x', role: 'emp' }, { n: 'Boss', h: 'x', role: 'admin' }],
    at: { on: 1, cnt: { on: 1, n: 8, per: 1 }, cln: { on: 1, jobs: ['Bathroom', 'Floors', 'Coolers'] }, chk: { on: 1 }, fill: { on: 1 }, date: { on: 1, cats: ['Drinks'] }, tag: { on: 1 }, tmp: { on: 1, cool: ['Walk-in', 'Front'], n: 2, max: 41 }, aa: 1, late: { on: 1, at: '00:00' }, wk: 1, odd: 1 } };
  docs.set('pos_g', g);
  const stock = {}; products.forEach(p => { stock[p.id] = 10; }); stock[7] = -2;
  docs.set('pos_L_l1', { stock, price: {}, dl: {} });
  docs.set('pos_T_' + A.addD(day, -2), { sh: { a: { by: 'Ann', loc: 'l1', in: 1, out: 2 }, b: { by: 'Bob', loc: 'l1', in: 1, out: 2 }, c: { by: 'Ann', loc: 'l1', in: 3, out: 4 } } });
  docs.set('pos_tasks', { t: {} });

  await A.run();
  let T = docs.get('pos_tasks').t; const ks = Object.keys(T);
  const cntK = ks.find(k => k.startsWith('a_cnt_l1_' + day)), cnt = T[cntK];
  check('Makes a stock count of the chosen size, the below-zero item first, never items that don\'t track stock', cnt && cnt.it.length === 8 && cnt.it[0] === 7 && !cnt.it.includes(99), cnt);
  const cl = ks.filter(k => k.startsWith('a_cln_l1_' + mon)).map(k => T[k]);
  check('Weekly cleaning: one task per job, shared in turns between the people who worked there, with a photo', cl.length === 3 && new Set(cl.map(t => t.who)).size === 2 && cl.every(t => t.ph && ['Ann', 'Bob'].includes(t.who) && t.due === A.addD(mon, 6)), cl.map(t => [t.n, t.who]));
  check('Cleaning is approved by itself when auto-approve is on', cl.every(t => t.ap === 0), cl);
  check('Opening and closing checklists with the default lists; closing shows from 17:00', T['a_open_l1_' + day] && T['a_open_l1_' + day].cl.length >= 5 && T['a_close_l1_' + day].from === '17:00', [T['a_open_l1_' + day], T['a_close_l1_' + day]]);
  check('Fill the shelves, date check (this week) and two cooler checks are made', T['a_fill_l1_' + day] && T['a_date_l1_' + mon] && T['a_date_l1_' + mon].cats[0] === 'Drinks' && T['a_tmp_l1_' + day + '_1'] && T['a_tmp_l1_' + day + '_2'].from === '15:00' && T['a_tmp_l1_' + day + '_1'].cool.length === 2, ks);
  check('No price tag task the first time (nothing to compare with yet)', !ks.some(k => k.startsWith('a_tag_')) && docs.get('pos_auto').pr.l1[1] === 25, ks);
  const n0 = ks.length; await A.run(); T = docs.get('pos_tasks').t;
  check('Running again doesn\'t make the same tasks twice', Object.keys(T).length === n0, Object.keys(T).length);

  // a price changes: a tag task lists it
  docs.get('pos_L_l1').price[3] = 3.49; await A.run(); T = docs.get('pos_tasks').t;
  const tag = T['a_tag_l1_' + day];
  check('A price change makes a price tag task with the old and new price', tag && tag.it.length === 1 && tag.it[0].id === 3 && tag.it[0].o === 3 && tag.it[0].p === 3.49, tag);

  // Ann counts: one item off. A sale after her count is taken into account.
  const at = Date.now() - 60000, cn = {}; cnt.it.forEach(id => { cn[id] = id === 7 ? 0 : 10; }); cn[cnt.it[1]] = 4;
  docs.get('pos_L_l1').stock[cnt.it[2]] = 9; // one sold after the count
  docs.set('pos_S_l1_' + day, { sales: { s1: { at: Date.now() - 1000, cashier: 'Bob', total: 3, lines: [{ id: cnt.it[2], qty: 1, price: 3 }] } } });
  T[cntK].log = { [day]: { by: 'Ann', at, st: 'done', cnt: cn } }; docs.get('pos_tasks').t = T;
  await A.run(); T = docs.get('pos_tasks').t;
  const res = T[cntK].log[day].res, rc = T['a_rc_cnt_l1_' + day + '_1'];
  check('The count is checked: matching items, a sale made after the count is not counted as missing', res && res[cnt.it[2]].e === 10 && res[cnt.it[2]].n === 10 && res[7].e === -2, res);
  check('Items that were off go to a recount by someone else (not Ann)', rc && rc.not === 'Ann' && rc.it.length === 2 && rc.it.includes(7) && rc.it.includes(cnt.it[1]), rc);
  const lc = docs.get('pos_auto').lc.l1;
  check('Bill Bex remembers how far off each item was', lc[cnt.it[1]].d === -6 && lc[cnt.it[2]].d === 0 && lc[7].d === 2, lc);
  // Bob recounts: item 7 really is 0 (still off), the other matches now
  const ex7 = docs.get('pos_L_l1').stock[7];
  T['a_rc_cnt_l1_' + day + '_1'].log = { [day]: { by: 'Bob', at: Date.now(), st: 'done', cnt: { 7: 0, [cnt.it[1]]: 10 } } }; docs.get('pos_tasks').t = T; sent.length = 0;
  await A.run();
  const cq = Object.values(docs.get('pos_g').cntq || {});
  check('Still off after two people counted: it goes to the owner as a count to approve, with both names', cq.length === 1 && cq[0].auto && cq[0].lines.length === 1 && cq[0].lines[0].id === 7 && cq[0].lines[0].n === 0 && cq[0].lines[0].s === ex7 && /Ann and Bob/.test(cq[0].by), cq);
  check('The owner gets an alert about it', sent.some(x => x.k === 'task' && /still off/.test(x.m.title)), sent.map(x => x.m.title));
  await A.run(); check('A count is only checked once', Object.values(docs.get('pos_g').cntq).length === 1);

  // a warm cooler
  T = docs.get('pos_tasks').t; sent.length = 0;
  T['a_tmp_l1_' + day + '_1'].log = { [day]: { by: 'Ann', at: Date.now(), st: 'done', tmp: [38, 47], img: 'a'.repeat(20) } }; docs.get('pos_tasks').t = T;
  await A.run();
  check('A cooler above the limit sends an alert and is noted for Today', sent.some(x => /too warm/.test(x.m.title) && /Front 47/.test(x.m.body)) && docs.get('pos_auto').bad.some(b => b.k === 'tmp' && /Front 47/.test(b.t)), [sent, docs.get('pos_auto').bad]);

  // auto-approve a photo task
  T = docs.get('pos_tasks').t; const ck = Object.keys(T).find(k => k.startsWith('a_cln_')); T.x1 = { n: 'Own task', ap: 1, ph: 1, due: day, log: { [day]: { by: 'Ann', at: Date.now(), st: 'done', img: 'b'.repeat(20) } } };
  T.x2 = { n: 'Own task with a note', ap: 1, ph: 1, due: day, log: { [day]: { by: 'Ann', at: Date.now(), st: 'done', img: 'b'.repeat(20), note: 'one tap broken' } } }; docs.get('pos_tasks').t = T;
  await A.run(); T = docs.get('pos_tasks').t;
  check('Tasks back with a photo and no note are approved by themselves; with a note they wait for you', T.x1.log[day].st === 'ok' && T.x1.log[day].ab === 'Auto-approved' && T.x2.log[day].st === 'done', [T.x1.log, T.x2.log]);

  // late: due today, alert time 00:00 -> alerts go out once
  sent.length = 0; T = docs.get('pos_tasks').t; T.x3 = { n: 'Late job', due: A.addD(day, -1), who: 'Bob', log: {} }; docs.get('pos_tasks').t = T;
  await A.run(); const n1 = sent.filter(x => /not done/.test(x.m.title)).length; await A.run();
  check('Late tasks: one alert, not repeated on the next run', n1 >= 1 && sent.filter(x => /not done/.test(x.m.title)).length === n1 && sent.some(x => /Late job \(Bob\)/.test(x.m.body)), sent.map(x => x.m));
  check('The closing checklist is not sent as late', !sent.some(x => /Closing checklist/.test(x.m.body)), sent.map(x => x.m.body));

  // weekly summary for last week: Bob does many refunds
  const lm = A.addD(mon, -7); const S = {}; for (let i = 0; i < 40; i++) { S['a' + i] = { at: Date.parse(lm + 'T18:00:00Z'), cashier: 'Ann', total: 10, lines: [{ id: 2, qty: 1 }] }; S['b' + i] = { at: Date.parse(lm + 'T18:00:00Z'), cashier: 'Bob', total: 10, lines: [{ id: 2, qty: 1 }], ...(i < 8 ? { refunded: true, refBy: 'Bob' } : {}) }; }
  S.c = { at: 1, cashier: 'Ann', total: 10, d: 2, lines: [] }; docs.set('pos_S_l1_' + lm, { sales: S });
  docs.get('pos_L_l1').dl = { [A.addD(lm, 1)]: { ns: [{ by: 'Bob', at: 1 }, { by: 'Bob', at: 2 }] } };
  T = docs.get('pos_tasks').t; T.w1 = { n: 'Last week job', who: 'Ann', due: A.addD(lm, 2), log: {} }; T.w2 = { n: 'Done job', who: 'Bob', due: A.addD(lm, 3), log: { [A.addD(lm, 3)]: { by: 'Bob', at: 1, st: 'ok' } } }; docs.get('pos_tasks').t = T;
  delete docs.get('pos_auto').wk; // the first run already summed up last week (it was empty then)
  sent.length = 0; await A.run();
  const wk = (docs.get('pos_auto').wk || {})[lm];
  if (hm >= '07:00') {
    check('Weekly summary: sales, refunds, discounts and drawer opens per employee', wk && wk.emp.Bob.sales === 40 && wk.emp.Bob.ref === 8 && wk.emp.Bob.ns === 2 && wk.emp.Ann.disc === 1 && wk.emp.Ann.discA === 2, wk && wk.emp);
    check('Weekly summary: tasks done and not done', wk.emp.Bob.td === 1 && wk.emp.Ann.tl === 1 && wk.tasks.all === 2 && wk.tasks.done === 1, [wk.tasks, wk.emp]);
    check('Unusual activity: Bob\'s refunds are pointed out', wk.flags.some(f => f.n === 'Bob' && f.f === 'ref') && !wk.flags.some(f => f.n === 'Ann'), wk.flags);
    check('The weekly summary goes to phones once', sent.filter(x => x.k === 'week').length === 1 && sent.find(x => x.k === 'week').o.also === 'task', sent);
    await A.run(); check('Not sent twice', sent.filter(x => x.k === 'week').length === 1);
  } else console.log('(weekly summary checks skipped before 07:00 store time)');

  // everything off: nothing made
  docs.get('pos_g').at.on = 0; const n2 = Object.keys(docs.get('pos_tasks').t).length; docs.get('pos_tasks').t = {}; await A.run();
  check('Smart tasks off: nothing is made', Object.keys(docs.get('pos_tasks').t).length === 0, n2);
  const ok = results.filter(Boolean).length; console.log(`${ok} of ${results.length} smart task checks passed`); process.exit(ok === results.length ? 0 : 1);
})().catch(e => { console.error(e); process.exit(1); });
