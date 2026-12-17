'use strict';
/* ---- Smart tasks: Bill Bex makes the everyday store tasks by itself, checks what staff send back,
   and keeps the owner informed. Settings are in pos_g.at (an admin turns each part on):
     at = { on, cnt: {on, n, per}, cln: {on, jobs: [..]}, chk: {on, open: [..], close: [..], closeAt}, fill: {on, at},
            date: {on, cats: [..]}, tag: {on}, tmp: {on, cool: [..], n, max}, aa, late: {on, at}, wk, odd }
   Tasks it makes go into pos_tasks like any other task, with g = the kind and ids starting with "a_".
   Its own notes are in pos_auto (read by admins only):
     lc: {loc: {item id: {at, d}}}  last count of an item and how far off it was
     pr: {loc: {item id: price}}     prices seen last time (for the price tag task)
     es: {task|period: stage}        late alerts already sent
     wk: {monday: summary}           weekly summaries, 12 weeks
     bad: [{at, loc, k, n, ...}]     things the owner should look at (counts that stayed off, warm coolers) ---- */
module.exports = function auto(H) {
  // H: { pool, tx, getDoc, putDoc, dmerge, isObj, forEachBiz, biz, send }
  const { isObj } = H, q = (s, a) => H.pool.query(s, a);
  const DEF = {
    cln: ['Clean the bathroom', 'Clean the cooler doors and glass', 'Mop the floors', 'Clean the coffee and drink machines', 'Wipe the counter and shelves', 'Empty the trash and clean the bins'],
    open: ['Lights and signs on', 'Count the drawer float', 'Coffee made and hot food on', 'Coolers full and faced', 'Floor and entrance clean', 'Register and card machine work'],
    close: ['Coolers filled for the morning', 'Coffee machines cleaned', 'Trash taken out', 'Floor swept', 'End of day done and drawer counted', 'Back door and front door locked'],
    cool: ['Cooler']
  };
  const tzOf = g => (isObj(g.mkt) && g.mkt.tz) || 'America/Los_Angeles';
  const local = (tz, t = Date.now()) => {
    let p; try { p = Object.fromEntries(new Intl.DateTimeFormat('en-CA', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(new Date(t)).map(x => [x.type, x.value])); }
    catch (e) { const d = new Date(t).toISOString(); return { day: d.slice(0, 10), hm: d.slice(11, 16) }; }
    return { day: `${p.year}-${p.month}-${p.day}`, hm: `${p.hour}:${p.minute}` };
  };
  const addD = (day, n) => new Date(Date.parse(day + 'T12:00:00Z') + n * 864e5).toISOString().slice(0, 10);
  const monOf = day => { const d = new Date(day + 'T12:00:00Z'), w = (d.getUTCDay() + 6) % 7; return addD(day, -w); };
  const hmOk = v => typeof v === 'string' && /^([01]\d|2[0-3]):[0-5]\d$/.test(v);
  const list = (v, d, max = 12) => { const a = (Array.isArray(v) ? v : d).map(x => String(x || '').replace(/[<>]/g, '').trim().slice(0, 80)).filter(Boolean).slice(0, max); return a.length ? a : d.slice(0, max); };
  const cfg = g => { const a = isObj(g.at) ? g.at : {}; const o = k => isObj(a[k]) ? a[k] : {}; return { on: !!a.on, cnt: o('cnt'), cln: o('cln'), chk: o('chk'), fill: o('fill'), date: o('date'), tag: o('tag'), tmp: o('tmp'), aa: !!a.aa, late: o('late'), wk: !!a.wk, odd: !!a.odd }; };
  const prodsOf = g => (Array.isArray(g.products) ? g.products : []).filter(p => isObj(p) && Number.isInteger(p.id));
  const locsOf = g => (Array.isArray(g.locs) ? g.locs : []).filter(l => isObj(l) && typeof l.id === 'string');

  // sales docs of one store for some days: [{day, sales: [..]}]
  async function salesOf(loc, from, to) {
    const r = await q(`SELECT id, data FROM pos_docs WHERE id LIKE $1 AND right(id, 10) >= $2 AND right(id, 10) <= $3`, ['pos\\_S\\_' + loc.replace(/[\\_%]/g, '\\$&') + '\\_%', from, to]);
    return r.rows.map(x => ({ day: x.id.slice(-10), sales: Object.values(isObj(x.data && x.data.sales) ? x.data.sales : {}).filter(isObj) }));
  }
  const linesOf = s => (Array.isArray(s.lines) ? s.lines : []).filter(l => isObj(l) && Number.isInteger(l.id));

  // who worked at a store in the last days (from clock-ins), most shifts first
  async function staffAt(g, loc, day, days = 14) {
    const r = await q(`SELECT data FROM pos_docs WHERE id LIKE 'pos\\_T\\_%' AND right(id, 10) >= $1 AND right(id, 10) <= $2`, [addD(day, -days), day]), n = {};
    r.rows.forEach(x => Object.values(isObj(x.data && x.data.sh) ? x.data.sh : {}).forEach(s => { if (isObj(s) && s.by && (!s.loc || s.loc === loc)) n[s.by] = (n[s.by] || 0) + 1; }));
    const us = new Set((Array.isArray(g.users) ? g.users : []).filter(u => isObj(u) && u.h && !u.off).map(u => u.n));
    return Object.keys(n).filter(x => us.has(x)).sort((a, b) => (n[b] - n[a]) || a.localeCompare(b));
  }
  // admins clocked in at a store right now
  async function onShift(g, loc, day) {
    const T = (await H.getDoc(q, 'pos_T_' + day)) || {}, adm = new Set((g.users || []).filter(u => isObj(u) && u.role === 'admin').map(u => u.n));
    return [...new Set(Object.values(isObj(T.sh) ? T.sh : {}).filter(s => isObj(s) && !s.out && (!s.loc || s.loc === loc) && adm.has(s.by)).map(s => s.by))];
  }

  // ---- 1. make today's and this week's tasks ----
  async function make(g, c, A, T, now) {
    const tz = tzOf(g), { day, hm } = local(tz, now), mon = monOf(day), out = {}, prods = prodsOf(g), seen = { pr: {} };
    const base = (loc, extra) => ({ loc, who: '', rep: '', ph: 0, ap: 0, at: now, by: 'Bill Bex', log: {}, ...extra });
    for (const l of locsOf(g)) {
      const L = (await H.getDoc(q, 'pos_L_' + l.id)) || {}, stock = isObj(L.stock) ? L.stock : {}, k = s => 'a_' + s + '_' + l.id + '_';
      const track = prods.filter(p => !p.nt && !p.off && !p.wt);
      // stock counts: about n items a shift, the ones most likely to be off first
      if (c.cnt.on) {
        const n = Math.min(30, Math.max(3, parseInt(c.cnt.n) || 10)), per = c.cnt.per === 2 ? 2 : 1, lc = (isObj(A.lc) && isObj(A.lc[l.id])) ? A.lc[l.id] : {};
        const sold = new Map(); for (const d of await salesOf(l.id, addD(day, -28), day)) d.sales.forEach(s => linesOf(s).forEach(x => sold.set(x.id, (sold.get(x.id) || 0) + (Number(x.qty) || 0))));
        const taken = new Set(); for (const t of Object.values(T)) if (isObj(t) && t.g === 'cnt' && t.loc === l.id && t.due === day) (t.it || []).forEach(i => taken.add(i));
        for (let i = 1; i <= per; i++) {
          const key = k('cnt') + day + '_' + i; if (T[key]) continue;
          const score = p => { const st = Number(stock[p.id]) || 0, x = lc[p.id], age = x ? (now - x.at) / 864e5 : 99, pr = Number(p.price) || 0;
            return (st < 0 ? 100 : 0) + (x && x.d ? 50 : 0) + (age > 30 ? 30 : age > 14 ? 10 : 0) + (pr >= 15 || /vape|tobacco|cig|e-?juice|energy/i.test(p.cat || '') ? 20 : 0) + Math.min(20, (sold.get(p.id) || 0) / 5) + (age < 3 ? -80 : 0) + ((p.id * 7919 + day.charCodeAt(9) * 31 + i) % 17) / 2; };
          const pick = track.filter(p => !taken.has(p.id) && ((Number(stock[p.id]) || 0) !== 0 || (lc[p.id] && lc[p.id].d))).sort((a, b) => score(b) - score(a)).slice(0, n).map(p => p.id);
          if (!pick.length) continue; pick.forEach(x => taken.add(x));
          out[key] = base(l.id, { g: 'cnt', n: 'Count ' + pick.length + ' items' + (per > 1 ? (i === 1 ? ' (morning)' : ' (afternoon)') : ''), d: 'Count each item on the shelf and in the back, then type the number you find.', due: day, it: pick, ...(i === 2 ? { from: '14:00' } : {}) });
        }
      }
      // weekly cleaning, shared in turns between the people who work at this store
      if (c.cln.on) {
        const jobs = list(c.cln.jobs, DEF.cln), staff = await staffAt(g, l.id, day), wk = Math.round(Date.parse(mon + 'T12:00:00Z') / (7 * 864e5));
        jobs.forEach((j, i) => { const key = k('cln') + mon + '_' + i; if (T[key]) return; out[key] = base(l.id, { g: 'cln', n: j, d: 'This week\'s cleaning. Take a photo when it is done.', due: addD(mon, 6), who: staff.length ? staff[(i + wk) % staff.length] : '', ph: 1, ap: c.aa ? 0 : 1 }); });
      }
      // opening and closing checklists
      if (c.chk.on) {
        if (!T[k('open') + day]) out[k('open') + day] = base(l.id, { g: 'open', n: 'Opening checklist', due: day, cl: list(c.chk.open, DEF.open, 20) });
        if (!T[k('close') + day]) out[k('close') + day] = base(l.id, { g: 'close', n: 'Closing checklist', due: day, cl: list(c.chk.close, DEF.close, 20), from: hmOk(c.chk.closeAt) ? c.chk.closeAt : '17:00' });
      }
      // fill the shelves (the list is made from today's sales when it is opened)
      if (c.fill.on && !T[k('fill') + day]) out[k('fill') + day] = base(l.id, { g: 'fill', n: 'Fill the shelves', d: 'Bring these from the back before the next rush: what sold most today.', due: day, from: hmOk(c.fill.at) ? c.fill.at : '15:00' });
      // weekly date check (the list is the slowest sellers in the chosen categories)
      if (c.date.on && !T[k('date') + mon]) out[k('date') + mon] = base(l.id, { g: 'date', n: 'Check dates and rotate stock', d: 'Check the dates, move the oldest to the front and take out anything expired.', due: addD(mon, 3), cats: list(c.date.cats, [], 40) });
      // cooler temperatures
      if (c.tmp.on) {
        const cool = list(c.tmp.cool, DEF.cool, 8), n = c.tmp.n === 1 ? 1 : 2;
        for (let i = 1; i <= n; i++) { const key = k('tmp') + day + '_' + i; if (T[key]) continue; out[key] = base(l.id, { g: 'tmp', n: 'Cooler temperatures' + (n > 1 ? (i === 1 ? ' (morning)' : ' (afternoon)') : ''), d: 'Read each thermometer and type the temperature in °F. Take a photo of one.', due: day, cool, ph: 1, ...(i === 2 ? { from: '15:00' } : {}) }); }
      }
      // price tags: prices that changed since last time
      if (c.tag.on) {
        const old = isObj(A.pr) && isObj(A.pr[l.id]) ? A.pr[l.id] : null, nowP = {}, ch = [];
        for (const p of prods) { if (p.off) continue; const v = Number(isObj(L.price) && L.price[p.id] != null ? L.price[p.id] : p.price); if (!Number.isFinite(v)) continue; nowP[p.id] = Math.round(v * 100) / 100; if (old && old[p.id] != null && old[p.id] !== nowP[p.id]) ch.push({ id: p.id, o: old[p.id], p: nowP[p.id] }); }
        seen.pr[l.id] = nowP;
        if (ch.length) {
          const key0 = k('tag') + day; let key = key0, t = T[key0];
          for (let j = 2; t && isObj(t.log) && t.log[day] && t.log[day].st !== 'redo'; j++) { key = key0 + '_' + j; t = T[key]; } // today's list was done: start another
          const it = [...(t && Array.isArray(t.it) ? t.it.filter(x => !ch.some(y => y.id === x.id)) : []), ...ch].slice(-200);
          out[key] = t ? { it } : base(l.id, { g: 'tag', n: 'Change the price tags', d: 'These prices changed. Print the new labels and put them on the shelf.', due: day, it });
        }
      }
    }
    return { out, seen, day, hm };
  }

  // ---- 2. check what staff sent back ----
  async function check(g, c, A, T, now, day) {
    const upd = {}, lc = {}, bad = [], cq = {};
    for (const [key, t] of Object.entries(T)) {
      if (!isObj(t) || !isObj(t.log)) continue;
      for (const [per, x] of Object.entries(t.log)) {
        if (!isObj(x) || x.st !== 'done' || x.pr) continue;
        const set = v => { (upd[key] = upd[key] || { log: {} }).log[per] = { ...(upd[key].log[per] || {}), ...v }; };
        // auto-approve a task that came back with a photo and no note
        if (c.aa && t.ap && x.img && !x.note) set({ st: 'ok', ab: 'Auto-approved', aat: now });
        if ((t.g === 'cnt' || t.g === 'rc') && isObj(x.cnt)) {
          const L = (await H.getDoc(q, 'pos_L_' + t.loc)) || {}, stock = isObj(L.stock) ? L.stock : {}, soldAfter = new Map();
          for (const d of await salesOf(t.loc, local(tzOf(g), x.at).day, day)) d.sales.forEach(s => { if (Number(s.at) > x.at && !s.refunded) linesOf(s).forEach(l => soldAfter.set(l.id, (soldAfter.get(l.id) || 0) + (Number(l.qty) || 0))); });
          const res = {}, off = [];
          for (const [id0, n] of Object.entries(x.cnt)) {
            const id = Number(id0); if (!Number.isInteger(n)) continue;
            const e = (Number(stock[id]) || 0) + (soldAfter.get(id) || 0); res[id] = { n, e }; ((lc[t.loc] = lc[t.loc] || {})[id] = { at: x.at, d: n - e });
            if (n !== e) off.push(id);
          }
          set({ pr: 1, res, st: t.ap ? x.st : 'ok', ab: 'Bill Bex' });
          if (off.length && t.g === 'cnt') { // someone else counts these again
            upd['a_rc_' + key.slice(2)] = { g: 'rc', loc: t.loc, who: '', not: x.by, rep: '', ph: 0, ap: 0, at: now, by: 'Bill Bex', log: {}, due: day, n: 'Recount ' + off.length + ' item' + (off.length > 1 ? 's' : ''), d: 'These did not match. Count them again carefully, on the shelf and in the back.', it: off, src: key };
          }
          if (off.length && t.g === 'rc') { // still off after a second person counted: the owner decides
            const first = isObj(T[t.src]) && isObj(T[t.src].log) ? Object.values(T[t.src].log).find(v => isObj(v) && isObj(v.res)) : null;
            const lines = off.map(id => ({ id, n: res[id].n, s: res[id].e })), at = now;
            cq['a' + at.toString(36) + key.slice(-4).replace(/[^a-z0-9]/gi, '')] = { at, loc: t.loc, by: 'Bill Bex (' + [first && first.by, x.by].filter(Boolean).join(' and ') + ')', lines, auto: 1 };
            bad.push({ at, loc: t.loc, k: 'cnt', n: off.length, by: [first && first.by, x.by].filter(Boolean) });
            await H.send('task', { title: 'Stock count still off', body: off.length + ' item' + (off.length > 1 ? 's' : '') + ' at ' + locName(g, t.loc) + ' did not match after two counts. Review it in Today.', url: '/pos#today', tag: 'cnt-' + t.loc });
          }
        } else if (t.g === 'tmp' && Array.isArray(x.tmp)) {
          const max = Number(c.tmp.max) || 41, hot = (t.cool || []).map((n, i) => [n, Number(x.tmp[i])]).filter(([, v]) => Number.isFinite(v) && v > max);
          set({ pr: 1 });
          if (hot.length) { bad.push({ at: now, loc: t.loc, k: 'tmp', n: hot.length, t: hot.map(([n, v]) => n + ' ' + v + '°F').join(', '), by: [x.by] }); await H.send('task', { title: 'Cooler too warm', body: hot.map(([n, v]) => n + ' ' + v + '°F').join(', ') + ' at ' + locName(g, t.loc) + ' (' + x.by + '). It should be ' + max + '°F or colder.', url: '/pos#today', tag: 'tmp-' + t.loc }); }
        } else set({ pr: 1 });
      }
    }
    return { upd, lc, bad, cq };
  }
  const locName = (g, id) => (locsOf(g).find(l => l.id === id) || {}).name || 'the store';

  // ---- 3. late tasks: first to the admin on shift at that store, an hour later to every admin ----
  async function late(g, c, A, T, now, day, hm) {
    const es = {}; if (!c.late.on) return es; const at = hmOk(c.late.at) ? c.late.at : '18:00', at2 = String(Math.min(23, Number(at.slice(0, 2)) + 1)).padStart(2, '0') + at.slice(2);
    const by = {}; // loc -> [task names]
    for (const [key, t] of Object.entries(T)) {
      if (!isObj(t) || t.off || t.g === 'close') continue;
      const per = t.rep === 'day' ? day : t.rep === 'week' ? monOf(day) : (t.due || ''), due = t.rep === 'day' ? day : t.rep === 'week' ? addD(monOf(day), 6) : t.due;
      if (!due || due > day || hm < at) continue; if (due < addD(day, -7)) continue;
      const x = isObj(t.log) ? t.log[per] : null; if (x && x.st !== 'redo') continue;
      const s = Number((isObj(A.es) ? A.es : {})[key + '|' + per]) || 0, stage = due < day || hm >= at2 ? 2 : 1;
      if (s >= stage) continue; es[key + '|' + per] = stage; (by[(t.loc || '') + '|' + stage] = by[(t.loc || '') + '|' + stage] || []).push(t.n + (t.who ? ' (' + t.who + ')' : ''));
    }
    for (const [lk, names] of Object.entries(by)) {
      const [loc, stage] = lk.split('|'), msg = { title: names.length + ' task' + (names.length > 1 ? 's' : '') + ' not done' + (loc ? ' at ' + locName(g, loc) : ''), body: names.slice(0, 6).join(', ') + (names.length > 6 ? ' and ' + (names.length - 6) + ' more' : ''), url: '/pos#today', tag: 'late-' + loc };
      const mg = stage === '1' && loc ? await onShift(g, loc, day) : [];
      if (mg.length) for (const n of mg) await H.send('task', msg, { to: n }); else await H.send('task', msg);
    }
    return es;
  }

  // ---- 4. the weekly summary, every Monday morning for last week ----
  async function week(g, c, A, T, now, day, hm) {
    const mon = addD(monOf(day), -7), sun = addD(mon, 6);
    if (!(c.wk || c.odd) || hm < '07:00' || (isObj(A.wk) && A.wk[mon])) return null;
    const E = {}, e = n => E[n] = E[n] || { sales: 0, tot: 0, ref: 0, refA: 0, disc: 0, discA: 0, ns: 0, td: 0, tt: 0, tl: 0, co: 0 };
    for (const l of locsOf(g)) {
      for (const d of await salesOf(l.id, mon, sun)) d.sales.forEach(s => {
        if (s.imp) return; if (s.cashier) { const x = e(s.cashier); x.sales++; x.tot += Number(s.total) || 0; if (Number(s.d) > 0) { x.disc++; x.discA += Number(s.d); } }
        if (s.refunded && s.refBy) { const x = e(s.refBy); x.ref++; x.refA += Number(s.total) || 0; }
        (Array.isArray(s.returns) ? s.returns : []).forEach(r => { if (isObj(r) && r.by) { const x = e(r.by); x.ref++; x.refA += Number(r.amt) || 0; } });
      });
      const L = (await H.getDoc(q, 'pos_L_' + l.id)) || {}, dl = isObj(L.dl) ? L.dl : {};
      Object.entries(dl).forEach(([dy, v]) => { if (dy >= mon && dy <= sun && isObj(v) && Array.isArray(v.ns)) v.ns.forEach(x => { if (isObj(x) && x.by) e(x.by).ns++; }); });
    }
    let td = 0, tt = 0, cnt = 0, off = 0; const days = [0, 1, 2, 3, 4, 5, 6].map(i => addD(mon, i));
    for (const t of Object.values(T)) {
      if (!isObj(t)) continue; const log = isObj(t.log) ? t.log : {};
      const pers = t.rep === 'day' ? days : t.rep === 'week' ? [mon] : t.due && t.due >= mon && t.due <= sun ? [t.due] : [];
      for (const per of pers) {
        tt++; const x = log[per];
        if (isObj(x) && x.st !== 'redo' && x.by) { td++; e(x.by).td++; if (isObj(x.res)) { const r = Object.values(x.res).filter(isObj), o = r.filter(v => v.n !== v.e).length; cnt += r.length; off += o; e(x.by).co += o; } }
        else if (t.who) e(t.who).tl++;
      }
    }
    // unusual: someone doing far more refunds, drawer opens or discounts than the others
    const flags = [], ppl = Object.entries(E).filter(([, x]) => x.sales >= 20);
    const rate = (x, f) => x[f] / Math.max(1, x.sales);
    if (c.odd) for (const [f, label] of [['ref', 'refunds and returns'], ['ns', 'drawer opens without a sale'], ['disc', 'discounts']]) for (const [n, x] of ppl) {
      const others = ppl.filter(([m]) => m !== n), avg = others.length ? others.reduce((a, [, y]) => a + rate(y, f), 0) / others.length : 0;
      if (x[f] >= 3 && others.length && rate(x, f) > Math.max(2 * avg, 0.01)) flags.push({ n, f, label, v: x[f], per100: Math.round(rate(x, f) * 1000) / 10, avg100: Math.round(avg * 1000) / 10 });
    }
    const r2 = v => Math.round(v * 100) / 100; Object.values(E).forEach(x => { x.tot = r2(x.tot); x.refA = r2(x.refA); x.discA = r2(x.discA); });
    const sum = { from: mon, to: sun, at: now, emp: E, tasks: { done: td, all: tt }, cnt: { items: cnt, off }, flags };
    const msg = [tt ? Math.round(td / tt * 100) + '% of tasks done' : '', cnt ? off + ' of ' + cnt + ' counted items off' : '', flags.length ? flags.length + ' thing' + (flags.length > 1 ? 's' : '') + ' to look at: ' + flags.slice(0, 2).map(f => f.n + ' (' + f.label + ')').join(', ') : 'nothing unusual'].filter(Boolean).join(' · ');
    await H.send('week', { title: 'Last week at a glance', body: msg, url: '/pos#week', tag: 'week-' + mon }, { also: 'task' });
    return sum;
  }

  const busy = new Set();
  async function run() {
    const g = (await H.getDoc(q, 'pos_g')) || {}, c = cfg(g); if (!c.on) return;
    const now = Date.now(), TD = (await H.getDoc(q, 'pos_tasks')) || {}, T = isObj(TD.t) ? TD.t : {}, A = (await H.getDoc(q, 'pos_auto')) || {};
    const { out, seen, day, hm } = await make(g, c, A, T, now);
    const T2 = { ...T }; for (const [k, v] of Object.entries(out)) T2[k] = T[k] ? { ...T[k], ...v } : v; const ck = await check(g, c, A, T2, now, day), es = await late(g, c, A, T2, now, day, hm), wk = await week(g, c, A, T2, now, day, hm);
    // old tasks Bill Bex made go after 3 weeks
    const gone = {}; for (const [k, t] of Object.entries(T)) if (/^a_/.test(k) && isObj(t) && t.due && t.due < addD(day, -21)) gone[k] = null;
    const tp = { ...out, ...ck.upd, ...gone };
    await H.tx(async tq => {
      if (Object.keys(tp).length) { const cur = (await H.getDoc(tq, 'pos_tasks')) || {}; cur.t = isObj(cur.t) ? cur.t : {}; for (const [k, v] of Object.entries(tp)) if (v === null) delete cur.t[k]; else cur.t[k] = isObj(cur.t[k]) ? H.dmerge(cur.t[k], v) : v; await H.putDoc(tq, 'pos_tasks', cur); }
      if (Object.keys(ck.cq).length) { const g2 = (await H.getDoc(tq, 'pos_g')) || {}; g2.cntq = { ...(isObj(g2.cntq) ? g2.cntq : {}), ...ck.cq }; await H.putDoc(tq, 'pos_g', g2); }
      const a = (await H.getDoc(tq, 'pos_auto')) || {}; let ch = false;
      if (Object.keys(ck.lc).length) { a.lc = isObj(a.lc) ? a.lc : {}; for (const [l, v] of Object.entries(ck.lc)) a.lc[l] = { ...(isObj(a.lc[l]) ? a.lc[l] : {}), ...v }; ch = true; }
      if (Object.keys(seen.pr).length) { a.pr = { ...(isObj(a.pr) ? a.pr : {}), ...seen.pr }; ch = true; }
      if (Object.keys(es).length) { a.es = { ...(isObj(a.es) ? a.es : {}), ...es }; const keep = Object.entries(a.es).slice(-500); a.es = Object.fromEntries(keep); ch = true; }
      if (ck.bad.length) { a.bad = [...(Array.isArray(a.bad) ? a.bad : []), ...ck.bad].slice(-60); ch = true; }
      if (wk) { a.wk = { ...(isObj(a.wk) ? a.wk : {}), [wk.from]: wk }; a.wk = Object.fromEntries(Object.entries(a.wk).sort().slice(-12)); ch = true; }
      if (ch) await H.putDoc(tq, 'pos_auto', a);
    });
  }
  const runSafe = () => { const b = H.biz(); if (busy.has(b)) return Promise.resolve(); busy.add(b); return run().catch(e => console.error('smart tasks', e.message)).finally(() => busy.delete(b)); };
  const soon = {}; // shortly after staff send a task back or an admin changes the settings
  function later() { const b = H.biz(); clearTimeout(soon[b]); soon[b] = setTimeout(() => H.forEachBiz(() => H.biz() === b ? runSafe() : null), 4000); }
  setInterval(() => H.forEachBiz(runSafe), 10 * 6e4).unref();
  setTimeout(() => H.forEachBiz(runSafe), 20000).unref();
  return { run: runSafe, later, local, monOf, addD };
};
