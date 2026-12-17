'use strict';
// How Bill Bex signs in to Anthropic (ai_auth.js): Render OIDC token swap, reuse until it runs out, fallback to the API key.
const fs = require('fs'), os = require('os'), path = require('path');
let pass = 0, fail = 0; const ok = (n, c, i) => { if (c) { pass++; console.log('PASS ' + n); } else { fail++; console.log('FAIL ' + n + (i ? '  ->  ' + JSON.stringify(i).slice(0, 400) : '')); } };
const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'bbai-')), 'token');
fs.writeFileSync(file, 'jwt-one\n');
let clock = 1e12, calls = [], answer = { status: 200, j: { access_token: 'sk-ant-oat01-AAA', token_type: 'Bearer', expires_in: 3600 } };
const fake = async (url, o) => { calls.push({ url, body: JSON.parse(o.body) }); return { ok: answer.status === 200, status: answer.status, json: async () => answer.j }; };
const mk = env => require('../ai_auth')({ env, fetch: fake, now: () => clock });
(async () => {
  const env = { ANTHROPIC_FEDERATION_RULE_ID: 'fdrl_1', ANTHROPIC_ORGANIZATION_ID: 'org-uuid', ANTHROPIC_WORKSPACE_ID: 'wrkspc_9', ANTHROPIC_SERVICE_ACCOUNT_ID: 'svac_2', ANTHROPIC_IDENTITY_TOKEN_FILE: file };
  const A = mk(env);
  const h1 = await A.headers();
  const b = calls[0] && calls[0].body;
  ok('OIDC: swaps the Render token at /v1/oauth/token with the rule, organization, workspace and service account', calls.length === 1 && calls[0].url === 'https://api.anthropic.com/v1/oauth/token' && b.grant_type === 'urn:ietf:params:oauth:grant-type:jwt-bearer' && b.assertion === 'jwt-one' && b.federation_rule_id === 'fdrl_1' && b.organization_id === 'org-uuid' && b.workspace_id === 'wrkspc_9' && b.service_account_id === 'svac_2', calls);
  ok('OIDC: calls Claude with the short-lived token as a Bearer token, no API key', h1.mode === 'oidc' && h1.h.authorization === 'Bearer sk-ant-oat01-AAA' && !h1.h['x-api-key'], h1);
  clock += 30 * 6e4; await A.headers();
  ok('OIDC: the token is reused while it is still good', calls.length === 1, calls.length);
  fs.writeFileSync(file, 'jwt-two'); answer.j = { access_token: 'sk-ant-oat01-BBB', expires_in: 3600 }; clock += 26 * 6e4;
  const h2 = await A.headers();
  ok('OIDC: 5 minutes before it runs out, a new swap uses the newest Render token from the file', calls.length === 2 && calls[1].body.assertion === 'jwt-two' && h2.h.authorization === 'Bearer sk-ant-oat01-BBB', calls.map(c => c.body.assertion));
  A.drop(); await A.headers(); ok('After a refused call, the next one swaps again', calls.length === 3);
  ok('Status says OIDC and signed in, and no stored key', A.status().oidc === 1 && A.status().signedIn === 1 && A.status().key === 0 && A.ready());
  // refused swap with no key: the error says what to check
  answer = { status: 401, j: { error: { message: 'Authentication failed' } } }; A.drop();
  let err = ''; try { await A.headers(); } catch (e) { err = e.message; }
  ok('A refused swap with no API key gives a clear error', /refused the Render sign-in \(401: Authentication failed\)/.test(err) && /Claude Console/.test(err), err);
  // refused swap with the old key still there: keeps working on the key while moving over
  const B = mk({ ...env, ANTHROPIC_API_KEY: 'sk-ant-api03-OLD' }); const h3 = await B.headers();
  ok('While moving over: if OIDC fails, the old API key keeps AI working, and the problem is shown', h3.mode === 'key' && h3.h['x-api-key'] === 'sk-ant-api03-OLD' && /refused/.test(B.status().problem), [h3, B.status()]);
  // only a key
  const C = mk({ ANTHROPIC_API_KEY: 'sk-ant-api03-K' }); const h4 = await C.headers();
  ok('Without OIDC, the API key is used as before', h4.mode === 'key' && C.status().oidc === 0);
  const D = mk({}); let e2 = ''; try { await D.headers(); } catch (e) { e2 = e.message; }
  ok('Nothing set up: AI is off with a clear message', !D.ready() && /not set up/.test(e2), e2);
  const E = mk({ ...env, ANTHROPIC_IDENTITY_TOKEN_FILE: file + '.missing' }); let e3 = ''; try { await E.headers(); } catch (e) { e3 = e.message; }
  ok('A missing token file is reported', /token file can't be read \(ENOENT\)/.test(e3), e3);
  console.log(`${pass} of ${pass + fail} AI sign-in checks passed`); process.exit(fail ? 1 : 0);
})().catch(e => { console.log('FAIL crashed ' + e.stack); process.exit(1); });
