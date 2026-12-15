// Bill Bex down alert. A Cloudflare Worker that runs every minute, outside Render, and checks that
// billbex.com answers. If it doesn't (twice, 20 seconds apart) it emails and/or texts you; every 30 minutes
// while it's still down it reminds you; when it's back it tells you how long it was down.
//
// Cloudflare > Workers > billbex-uptime:
//   Bindings:  KV namespace STATE  (remembers whether the site is down)
//   Triggers:  Cron  * * * * *     (every minute)
//   Variables: ALERT_EMAIL (where to email), ALERT_PHONE (+1..., where to text), CHECK_URL (optional)
//   Secrets:   RESEND_API_KEY + MAIL_FROM for email; TWILIO_SID + TWILIO_TOKEN + TWILIO_FROM for texts
// Open the Worker's own address to see the current status; add ?test=1 to send a test alert.
export default {
  async scheduled(ev, env, ctx) { ctx.waitUntil(check(env)); },
  async fetch(req, env) {
    const u = new URL(req.url);
    if (u.searchParams.get('test') === '1') {
      const sent = await alert(env, 'Bill Bex alert test', 'This is a test. If you got this, down alerts reach you.');
      return json({ test: true, sent });
    }
    return json({ ...(await state(env)), watching: url(env), alertsTo: { email: !!env.ALERT_EMAIL, text: !!env.ALERT_PHONE } });
  }
};
const url = env => env.CHECK_URL || 'https://billbex.com/healthz';
const json = o => new Response(JSON.stringify(o, null, 2), { headers: { 'content-type': 'application/json' } });
const state = async env => (env.STATE && await env.STATE.get('s', 'json')) || { down: false };
const when = t => new Date(t).toLocaleString('en-US', { timeZone: 'America/Los_Angeles', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }) + ' Pacific';
async function ping(u) {
  try {
    const r = await fetch(u, { headers: { 'user-agent': 'BillBex-uptime' }, signal: AbortSignal.timeout(15000), cf: { cacheTtl: 0 } });
    return r.status === 200 ? '' : 'it answered with error ' + r.status;
  } catch (e) { return e && e.name === 'TimeoutError' ? 'no answer within 15 seconds' : 'could not connect'; }
}
async function check(env) {
  let err = await ping(url(env));
  if (err) { await new Promise(r => setTimeout(r, 20000)); err = await ping(url(env)); } // ignore a one-off blip
  const s = await state(env), now = Date.now();
  if (err && !s.down) {
    Object.assign(s, { down: true, since: now, why: err, remind: now });
    await alert(env, 'Bill Bex is DOWN', `billbex.com is not working: ${err} (since ${when(now)}). Registers may not be able to save. Check Render: https://dashboard.render.com`);
  } else if (err && s.down && now - (s.remind || 0) > 30 * 60000) {
    s.remind = now;
    await alert(env, 'Bill Bex is still down', `billbex.com has been down for ${Math.round((now - s.since) / 60000)} minutes: ${err}.`);
  } else if (!err && s.down) {
    const mins = Math.max(1, Math.round((now - s.since) / 60000));
    await alert(env, 'Bill Bex is back up', `billbex.com is working again after about ${mins} minute${mins === 1 ? '' : 's'} (down since ${when(s.since)}).`);
    Object.assign(s, { down: false, last: { since: s.since, mins } }); delete s.since; delete s.why; delete s.remind;
  } else return; // nothing changed: no write (the free plan allows 1,000 writes a day)
  if (env.STATE) await env.STATE.put('s', JSON.stringify(s));
}
async function alert(env, subject, text) {
  const sent = [];
  if (env.ALERT_EMAIL && env.RESEND_API_KEY) {
    const r = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { authorization: 'Bearer ' + env.RESEND_API_KEY, 'content-type': 'application/json' },
      body: JSON.stringify({ from: env.MAIL_FROM || 'Bill Bex <alerts@billbex.com>', to: String(env.ALERT_EMAIL).split(',').map(x => x.trim()).filter(Boolean), subject, text }) }).catch(() => null);
    sent.push('email ' + (r && r.ok ? 'sent' : 'failed' + (r ? ' (' + r.status + ')' : '')));
  }
  if (env.ALERT_PHONE && env.TWILIO_SID && env.TWILIO_TOKEN && env.TWILIO_FROM) {
    const r = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${env.TWILIO_SID}/Messages.json`, { method: 'POST',
      headers: { authorization: 'Basic ' + btoa(env.TWILIO_SID + ':' + env.TWILIO_TOKEN), 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ To: env.ALERT_PHONE, From: env.TWILIO_FROM, Body: subject + ': ' + text }) }).catch(() => null);
    sent.push('text ' + (r && r.ok ? 'sent' : 'failed' + (r ? ' (' + r.status + ')' : '')));
  }
  return sent.length ? sent : ['nothing sent: add ALERT_EMAIL with RESEND_API_KEY, or ALERT_PHONE with the TWILIO settings'];
}
