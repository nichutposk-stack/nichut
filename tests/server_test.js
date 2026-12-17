// Starts the real Bill Bex server against an empty Postgres database and checks it comes up and serves its pages.
// It catches start-up crashes, database set-up (SQL) errors and missing files.
// Run: DATABASE_URL=postgres://... node tests/server_test.js   (exits 1 if anything fails)
const { spawn } = require('child_process');
const path = require('path');
if (!process.env.DATABASE_URL) { console.log('FAIL DATABASE_URL is not set'); process.exit(1); }
const PORT = process.env.TEST_SERVER_PORT || '3999', base = 'http://127.0.0.1:' + PORT;
let log = '', pass = 0, fail = 0;
const ok = (name, c, info) => { if (c) { pass++; console.log('PASS ' + name); } else { fail++; console.log('FAIL ' + name + (info ? '  ->  ' + info : '')); } };
const srv = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
  env: { ...process.env, PORT, PGSSL: 'off', R2_ACCOUNT_ID: '', R2_ACCESS_KEY_ID: '', R2_SECRET_ACCESS_KEY: '', R2_BUCKET: '', BACKUP_PASSPHRASE: '' },
  stdio: ['ignore', 'pipe', 'pipe'] });
srv.stdout.on('data', d => { log += d; }); srv.stderr.on('data', d => { log += d; });
let exited = null; srv.on('exit', c => { exited = c; });
const get = async (u, o) => { const r = await fetch(base + u, { redirect: 'manual', ...(o || {}) }); return { s: r.status, t: await r.text(), h: r.headers }; };
(async () => {
  let up = false;
  for (let i = 0; i < 60 && exited === null; i++) { try { const r = await get('/healthz'); if (r.s === 200) { up = true; break; } } catch (e) {} await new Promise(r => setTimeout(r, 500)); }
  ok('Server starts and sets up the database', up, exited !== null ? 'server stopped with code ' + exited : 'no answer on /healthz');
  if (up) {
    const pos = await get('/pos');
    ok('The till page (/pos) loads', pos.s === 200 && /Bill Bex/.test(pos.t), 'status ' + pos.s);
    ok('Security headers are sent', /default-src/.test(pos.h.get('content-security-policy') || ''), pos.h.get('content-security-policy'));
    const home = await get('/');
    ok('The website (/) loads', home.s === 200 || (home.s >= 300 && home.s < 400), 'status ' + home.s);
    for (const f of ['/manifest.webmanifest', '/sw.js']) { const r = await get(f); ok(f + ' is served', r.s === 200, 'status ' + r.s); }
    const st = await get('/api/status');
    ok('/api/status answers', st.s === 200 && /^\s*\{/.test(st.t), 'status ' + st.s);
    const stale = await get('/api/status', { headers: { 'X-BB-Dev': 'ab'.repeat(32) } }); // a till whose link was removed
    ok('A till with an old link still gets the sign-in screen', stale.s === 200 && !/"link":1/.test(stale.t) && /"setup"/.test(stale.t), stale.t.slice(0, 120));
    const api = await get('/api/docs?since=0');
    ok('Sales data needs a sign-in', api.s === 401 || api.s === 403, 'status ' + api.s);
    const plat = await get('/platform');
    ok('Owner page needs a password', plat.s === 401, 'status ' + plat.s);
    ok('Nightly backup stays off without its settings', /backup: off/.test(log), 'log did not say backup: off');
    // per-till billing: a new business on trial gets 3 tills in all, whatever the stores
    const su = await get('/signup', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ biz: 'Till Test Shop', store: 'First', nm: 'Ann Owner', em: 'ann@example.com', ok: '1' }).toString() });
    const dev = (su.t.match(/bb-dev','([a-f0-9]{64})'/) || [])[1];
    ok('Sign-up makes a business with its first till', su.s === 200 && !!dev, 'status ' + su.s);
    if (dev) {
      const j = async (u, body, tok) => { const r = await fetch(base + u, { method: body ? 'POST' : 'GET', headers: { 'Content-Type': 'application/json', 'X-BB-Dev': dev, ...(tok ? { Authorization: 'Bearer ' + tok } : {}) }, body: body ? JSON.stringify(body) : undefined }); return { s: r.status, j: await r.json().catch(() => ({})) }; };
      const set = await j('/api/setup', { name: 'Ann Owner', pin: '135792' }), tok = set.j.token;
      const b0 = await j('/api/billing', null, tok);
      ok('Trial: 3 tills, 1 linked, billed per till', b0.s === 200 && b0.j.tills === 3 && b0.j.linked === 1, JSON.stringify(b0.j).slice(0, 200));
      let linked = 0;
      for (let i = 0; i < 2; i++) { const c = await j('/api/dev/code', { loc: 'main' }, tok); const l = await fetch(base + '/api/link', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code: c.j.code || '' }) }); if (l.status === 200) linked++; }
      const c3 = await j('/api/dev/code', { loc: 'main' }, tok), b1 = await j('/api/billing', null, tok);
      ok('Two more tills can be linked, then the fourth is refused until another till is paid for', linked === 2 && c3.s === 402 && /3 tills/.test(c3.j.error || '') && b1.j.linked === 3, JSON.stringify({ linked, c3: c3.j, b1: b1.j }).slice(0, 300));
      // two businesses now exist: a settings save runs the background jobs for each one, and must not stop the server
      const pu = await j('/api/push', { bid: 'servertest0001', ops: [{ id: 'pos_g', merge: { biz: 'Till Test Shop 2' } }] }, tok);
      await new Promise(r => setTimeout(r, 7000));
      const alive = await get('/healthz').catch(() => ({ s: 0 }));
      ok('With two businesses, saving settings does not stop the server', pu.s === 200 && alive.s === 200 && exited === null, 'push ' + pu.s + ' ' + JSON.stringify(pu.j).slice(0, 120) + ' health ' + alive.s);
    }
    ok('No errors in the server log', !/(^|\n)(Error|TypeError|ReferenceError|SyntaxError)\b|UnhandledPromiseRejection/.test(log), log.split('\n').filter(l => /Error/.test(l)).slice(0, 3).join(' | '));
  }
  srv.kill();
  if (fail) console.log('\n--- server log ---\n' + log.slice(-3000));
  console.log(`\n${pass} of ${pass + fail} server checks passed`);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.log('FAIL test crashed: ' + e.message); srv.kill(); process.exit(1); });
