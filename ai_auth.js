'use strict';
/* How Bill Bex signs in to the Anthropic API.
   1. Render managed OIDC (preferred): Render puts a short-lived identity token for this service in the file named by
      ANTHROPIC_IDENTITY_TOKEN_FILE. Bill Bex swaps it at POST /v1/oauth/token for a short-lived Anthropic access token
      (sk-ant-oat01-...), keeps it until shortly before it expires, then swaps again with a fresh identity token.
      Needs ANTHROPIC_FEDERATION_RULE_ID and ANTHROPIC_ORGANIZATION_ID (and ANTHROPIC_WORKSPACE_ID when the rule covers
      more than one workspace; ANTHROPIC_SERVICE_ACCOUNT_ID is optional).
   2. ANTHROPIC_API_KEY: the long-lived key. Used when OIDC is not set up, and as a fallback while moving over.
   Nothing here is ever sent to browsers. */
const fs = require('fs');
module.exports = function aiAuth(opt = {}) {
  const env = opt.env || process.env, http = opt.fetch || ((...a) => fetch(...a)), now = opt.now || (() => Date.now());
  const base = () => String(env.ANTHROPIC_BASE_URL || 'https://api.anthropic.com').replace(/\/+$/, '');
  const fed = () => !!(env.ANTHROPIC_FEDERATION_RULE_ID && env.ANTHROPIC_ORGANIZATION_ID && (env.ANTHROPIC_IDENTITY_TOKEN_FILE || env.ANTHROPIC_IDENTITY_TOKEN));
  const key = () => env.ANTHROPIC_API_KEY || '';
  let tok = null, exp = 0, last = '', busy = null; // the swapped access token, when it runs out, and the last problem
  const jwt = () => { // read the identity token fresh each time: Render rotates the file
    if (env.ANTHROPIC_IDENTITY_TOKEN_FILE) { try { return fs.readFileSync(env.ANTHROPIC_IDENTITY_TOKEN_FILE, 'utf8').trim(); } catch (e) { throw new Error('The Render identity token file can\'t be read (' + e.code + ')'); } }
    return String(env.ANTHROPIC_IDENTITY_TOKEN || '').trim();
  };
  async function exchange() {
    const body = { grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: jwt(), federation_rule_id: env.ANTHROPIC_FEDERATION_RULE_ID, organization_id: env.ANTHROPIC_ORGANIZATION_ID };
    if (!body.assertion) throw new Error('The Render identity token is empty');
    if (env.ANTHROPIC_SERVICE_ACCOUNT_ID) body.service_account_id = env.ANTHROPIC_SERVICE_ACCOUNT_ID;
    if (env.ANTHROPIC_WORKSPACE_ID) body.workspace_id = env.ANTHROPIC_WORKSPACE_ID;
    const r = await http(base() + '/v1/oauth/token', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    const j = await r.json().catch(() => null);
    if (!r.ok || !j || !j.access_token) throw new Error('Anthropic refused the Render sign-in (' + r.status + (j && j.error && j.error.message ? ': ' + j.error.message : '') + '). Check the federation rule and its history in the Claude Console.');
    tok = j.access_token; exp = now() + Math.max(60, (Number(j.expires_in) || 3600) - 300) * 1000; last = ''; // swap again 5 minutes early
    return tok;
  }
  // headers for one API call; mode tells the caller which way it signed in
  async function headers() {
    if (fed()) {
      try {
        if (!tok || now() >= exp) { busy = busy || exchange().finally(() => { busy = null; }); await busy; }
        return { mode: 'oidc', h: { authorization: 'Bearer ' + tok } };
      } catch (e) { last = e.message; tok = null; if (!key()) throw e; console.error('ai oidc', e.message, '- using ANTHROPIC_API_KEY for now'); }
    }
    if (key()) return { mode: 'key', h: { 'x-api-key': key() } };
    throw new Error('AI is not set up yet. Set up Render OIDC for Anthropic, or add ANTHROPIC_API_KEY in Render (Environment).');
  }
  const drop = () => { tok = null; exp = 0; }; // after a 401: swap again on the next call
  const status = () => ({ ready: fed() || !!key(), oidc: fed() ? 1 : 0, key: key() ? 1 : 0, signedIn: tok && now() < exp ? 1 : 0, problem: last });
  return { headers, drop, status, ready: () => fed() || !!key(), base };
};
