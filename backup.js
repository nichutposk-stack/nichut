// Nightly encrypted backup of the whole Bill Bex database to Cloudflare R2 (or any S3-compatible storage).
//
// Set these in Render > till-pos > Environment:
//   R2_ACCOUNT_ID         your Cloudflare account ID (or set R2_ENDPOINT to a full https://… S3 endpoint instead)
//   R2_ACCESS_KEY_ID      R2 API token: Access Key ID
//   R2_SECRET_ACCESS_KEY  R2 API token: Secret Access Key
//   R2_BUCKET             the bucket name, for example billbex-backups
//   BACKUP_PASSPHRASE     the secret that locks every backup (16+ characters). Keep a copy somewhere safe:
//                         without it, nobody (not even you) can open the backups.
// Optional:
//   BACKUP_KEEP_DAYS      how many days of backups to keep (default 90)
//   BACKUP_TZ             time zone for "3 AM" (default America/Los_Angeles)
//   BACKUP_HOUR           hour of the day to run, 0-23 (default 3)
//   BACKUP_ALERT_EMAIL    an email address to tell if a backup fails
//
// File format (.bbk): "BBK1" + 16-byte salt + 12-byte IV + AES-256-GCM ciphertext + 16-byte tag.
// The key is scrypt(BACKUP_PASSPHRASE, salt). Inside: gzip of JSON lines, one header line, then one line per row:
//   {"s":"schema","t":"table","r":{…row…}}   (bytea columns appear as "\\x…" hex, as Postgres writes them)
// Open one with:  node tools/open-backup.js <file.bbk>   (asks for the passphrase)

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const https = require('https');
const { pipeline } = require('stream/promises');
const { PassThrough, Transform } = require('stream');

const MAGIC = Buffer.from('BBK1');
const SCRYPT = { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const SKIP = new Set(['public.pos_sessions', 'public.bb_code']); // sign-in sessions and one-time codes: short-lived, not worth keeping
const PREFIX = 'daily/';

const env = k => String(process.env[k] || '').trim();
function cfg() {
  const acct = env('R2_ACCOUNT_ID'), ep = env('R2_ENDPOINT') || (acct ? `https://${acct}.r2.cloudflarestorage.com` : '');
  return { endpoint: ep.replace(/\/+$/, ''), id: env('R2_ACCESS_KEY_ID'), secret: env('R2_SECRET_ACCESS_KEY'), bucket: env('R2_BUCKET'),
    pass: process.env.BACKUP_PASSPHRASE || '', keep: Math.max(7, parseInt(env('BACKUP_KEEP_DAYS')) || 90),
    tz: env('BACKUP_TZ') || 'America/Los_Angeles', hour: Math.min(23, Math.max(0, parseInt(env('BACKUP_HOUR') || '3') || 0)), alert: env('BACKUP_ALERT_EMAIL') };
}
// What is missing before backups can run ('' when ready)
function missing(c = cfg()) {
  const m = [];
  if (!/^https:\/\//.test(c.endpoint)) m.push('R2_ACCOUNT_ID');
  if (!c.id) m.push('R2_ACCESS_KEY_ID');
  if (!c.secret) m.push('R2_SECRET_ACCESS_KEY');
  if (!c.bucket) m.push('R2_BUCKET');
  if (c.pass.length < 16) m.push('BACKUP_PASSPHRASE (16+ characters)');
  return m.join(', ');
}

// ---------- AWS Signature Version 4 (what R2 and S3 use) ----------
const sha = d => crypto.createHash('sha256').update(d).digest('hex');
const hmac = (k, d) => crypto.createHmac('sha256', k).update(d).digest();
const enc = s => encodeURIComponent(s).replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase());
function sign({ method, url, headers, payloadHash, id, secret, region = 'auto', service = 's3', now = new Date() }) {
  const u = new URL(url), amz = now.toISOString().replace(/[:-]|\.\d{3}/g, ''), day = amz.slice(0, 8);
  const h = { ...headers, host: u.host, 'x-amz-date': amz, 'x-amz-content-sha256': payloadHash };
  const names = Object.keys(h).map(k => k.toLowerCase()).sort();
  const lower = Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), String(v).trim()]));
  const query = [...u.searchParams.entries()].map(([k, v]) => [enc(k), enc(v)]).sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : 1).map(x => x.join('=')).join('&');
  const canon = [method, u.pathname.split('/').map(p => enc(decodeURIComponent(p))).join('/'), query, names.map(n => n + ':' + lower[n] + '\n').join(''), names.join(';'), payloadHash].join('\n');
  const scope = `${day}/${region}/${service}/aws4_request`;
  const sts = ['AWS4-HMAC-SHA256', amz, scope, sha(canon)].join('\n');
  const key = hmac(hmac(hmac(hmac('AWS4' + secret, day), region), service), 'aws4_request');
  const sig = crypto.createHmac('sha256', key).update(sts).digest('hex');
  return { ...h, authorization: `AWS4-HMAC-SHA256 Credential=${id}/${scope}, SignedHeaders=${names.join(';')}, Signature=${sig}` };
}
function s3(c, method, key, query, { file, size, hash } = {}) {
  const url = new URL(`${c.endpoint}/${enc(c.bucket)}${key ? '/' + key.split('/').map(enc).join('/') : ''}`);
  Object.entries(query || {}).forEach(([k, v]) => url.searchParams.set(k, v));
  const h = sign({ method, url: url.toString(), headers: file ? { 'content-length': size, 'content-type': 'application/octet-stream' } : {}, payloadHash: hash || sha(''), id: c.id, secret: c.secret });
  return new Promise((ok, bad) => {
    const rq = https.request(url, { method, headers: h, timeout: 120000 }, rs => { const ch = []; rs.on('data', d => ch.push(d)); rs.on('end', () => {
      const body = Buffer.concat(ch).toString(); if (rs.statusCode >= 300) { const m = /<Code>([^<]+)<\/Code>/.exec(body); return bad(new Error(`storage said ${rs.statusCode}${m ? ' ' + m[1] : ''}`)); } ok(body); }); });
    rq.on('timeout', () => rq.destroy(new Error('storage timed out'))); rq.on('error', bad);
    if (file) fs.createReadStream(file).on('error', bad).pipe(rq); else rq.end();
  });
}

// ---------- making the file ----------
const qi = s => '"' + String(s).replace(/"/g, '""') + '"';
async function dump(rawPool, out) {
  const tabs = (await rawPool.query(`SELECT table_schema s, table_name t FROM information_schema.tables
    WHERE table_type='BASE TABLE' AND table_schema NOT IN ('pg_catalog','information_schema') AND table_schema NOT LIKE 'pg\\_%' ORDER BY 1,2`)).rows
    .filter(x => !SKIP.has(x.s + '.' + x.t) && !SKIP.has('public.' + x.t));
  const bin = new Set((await rawPool.query(`SELECT DISTINCT table_schema s, table_name t FROM information_schema.columns WHERE data_type='bytea'`)).rows.map(x => x.s + '.' + x.t));
  const write = async s => { if (!out.write(s)) await new Promise(ok => out.once('drain', ok)); };
  await write(JSON.stringify({ billbex: 'backup', v: 1, at: new Date().toISOString(), tables: tabs.map(x => x.s + '.' + x.t) }) + '\n');
  let rows = 0;
  const c = await rawPool.connect();
  try {
    await c.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY'); // one consistent snapshot of everything
    for (const { s, t } of tabs) {
      const pre = `{"s":${JSON.stringify(s)},"t":${JSON.stringify(t)},"r":`, n = bin.has(s + '.' + t) ? 2 : 500; // pictures and videos: a couple of rows at a time
      await c.query(`DECLARE bk NO SCROLL CURSOR FOR SELECT row_to_json(x)::text AS j FROM ${qi(s)}.${qi(t)} x`);
      for (;;) { const r = await c.query(`FETCH ${n} FROM bk`); for (const x of r.rows) { await write(pre + x.j + '}\n'); rows++; } if (r.rows.length < n) break; }
      await c.query('CLOSE bk');
    }
    await c.query('COMMIT');
  } catch (e) { await c.query('ROLLBACK').catch(() => {}); throw e; } finally { c.release(); }
  out.end();
  return { tables: tabs.length, rows };
}
// Writes an encrypted backup to `file`. Returns {bytes, sha256, tables, rows}.
async function makeFile(rawPool, pass, file) {
  const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12), key = crypto.scryptSync(pass, salt, 32, SCRYPT);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv), h = crypto.createHash('sha256'), src = new PassThrough({ highWaterMark: 1 << 20 });
  let bytes = 0; const tap = (b, push) => { h.update(b); bytes += b.length; push(b); };
  const head = Buffer.concat([MAGIC, salt, iv]);
  const framer = new Transform({ transform(b, e, cb) { if (head.length && !this.h) { this.h = 1; tap(head, x => this.push(x)); } tap(b, x => this.push(x)); cb(); },
    flush(cb) { if (!this.h) tap(head, x => this.push(x)); tap(cipher.getAuthTag(), x => this.push(x)); cb(); } });
  const done = pipeline(src, zlib.createGzip({ level: 6 }), cipher, framer, fs.createWriteStream(file));
  const stats = await Promise.all([dump(rawPool, src), done]).then(r => r[0]);
  return { bytes, sha256: h.digest('hex'), ...stats };
}

// ---------- the nightly job ----------
const dayIn = (tz, t = new Date()) => new Intl.DateTimeFormat('en-CA', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit' }).format(t);
const hourIn = (tz, t = new Date()) => parseInt(new Intl.DateTimeFormat('en-GB', { timeZone: tz, hour: '2-digit', hourCycle: 'h23' }).format(t), 10);
let busy = false;
async function ensureTable(rawPool) {
  await rawPool.query(`CREATE TABLE IF NOT EXISTS bb_backup (day text PRIMARY KEY, at bigint NOT NULL, ok boolean NOT NULL, key text, bytes bigint, rows bigint, err text)`);
}
// Runs one backup now. Returns {ok, day, key, bytes, rows, tables} or throws.
async function runNow(rawPool, { sendMail } = {}) {
  const c = cfg(), m = missing(c); if (m) throw new Error('Backups are not set up yet. Missing: ' + m);
  if (busy) throw new Error('A backup is already running'); busy = true;
  const day = dayIn(c.tz), t0 = Date.now(), file = path.join(os.tmpdir(), `billbex-${day}-${process.pid}.bbk`);
  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19), key = `${PREFIX}billbex-backup-${day}_${stamp}.bbk`;
  try {
    await ensureTable(rawPool);
    const f = await makeFile(rawPool, c.pass, file);
    await s3(c, 'PUT', key, null, { file, size: f.bytes, hash: f.sha256 });
    await rawPool.query(`INSERT INTO bb_backup (day,at,ok,key,bytes,rows,err) VALUES ($1,$2,true,$3,$4,$5,NULL) ON CONFLICT (day) DO UPDATE SET at=$2,ok=true,key=$3,bytes=$4,rows=$5,err=NULL`, [day, Date.now(), key, f.bytes, f.rows]);
    console.log(`backup: saved ${key} (${(f.bytes / 1048576).toFixed(1)} MB, ${f.rows} rows, ${f.tables} tables) in ${((Date.now() - t0) / 1000).toFixed(0)}s`);
    await prune(c).catch(e => console.error('backup: could not remove old backups:', e.message));
    return { ok: true, day, key, ...f };
  } catch (e) {
    console.error('backup failed:', e.message);
    await rawPool.query(`INSERT INTO bb_backup (day,at,ok,err) VALUES ($1,$2,false,$3) ON CONFLICT (day) DO UPDATE SET at=$2,ok=(bb_backup.ok AND bb_backup.key IS NOT NULL),err=$3`, [day, Date.now(), String(e.message).slice(0, 500)]).catch(() => {});
    if (c.alert && sendMail) sendMail(c.alert, 'Bill Bex backup failed', `Last night's Bill Bex backup did not finish.\n\nReason: ${e.message}\n\nIt will try again within the hour. If this keeps happening, check the R2 settings in Render.`).catch(() => {});
    throw e;
  } finally { busy = false; fs.promises.unlink(file).catch(() => {}); }
}
// Removes backups older than BACKUP_KEEP_DAYS (by the date in the file name)
async function prune(c) {
  const cut = dayIn('UTC', new Date(Date.now() - c.keep * 864e5)); let token = '', gone = 0;
  do {
    const xml = await s3(c, 'GET', '', { 'list-type': '2', prefix: PREFIX, ...(token ? { 'continuation-token': token } : {}) });
    const keys = [...xml.matchAll(/<Key>([^<]+)<\/Key>/g)].map(m => m[1].replace(/&amp;/g, '&'));
    for (const k of keys) { const d = /billbex-backup-(\d{4}-\d{2}-\d{2})/.exec(k); if (d && d[1] < cut) { await s3(c, 'DELETE', k); gone++; } }
    const nt = /<NextContinuationToken>([^<]+)<\/NextContinuationToken>/.exec(xml); token = /<IsTruncated>true<\/IsTruncated>/.test(xml) && nt ? nt[1] : '';
  } while (token);
  if (gone) console.log(`backup: removed ${gone} backup(s) older than ${c.keep} days`);
}
// Checks every 20 minutes; after BACKUP_HOUR (local time), makes today's backup once. Retries later if it failed.
function start(rawPool, opts = {}) {
  const tick = async () => {
    const c = cfg(); if (missing(c) || busy || hourIn(c.tz) < c.hour) return;
    try {
      await ensureTable(rawPool);
      const r = (await rawPool.query('SELECT ok, at FROM bb_backup WHERE day=$1', [dayIn(c.tz)])).rows[0];
      if (r && (r.ok || Date.now() - Number(r.at) < 50 * 6e4)) return; // done today, or failed less than ~an hour ago
      await runNow(rawPool, opts);
    } catch (e) { /* already logged */ }
  };
  setInterval(tick, 20 * 6e4).unref(); setTimeout(tick, 60000).unref();
  const m = missing(); console.log(m ? 'backup: off (missing ' + m + ')' : 'backup: on, daily after ' + cfg().hour + ':00 ' + cfg().tz);
}
async function status(rawPool) {
  const m = missing(); let last = null, lastOk = null;
  try { await ensureTable(rawPool); last = (await rawPool.query('SELECT * FROM bb_backup ORDER BY at DESC LIMIT 1')).rows[0] || null; lastOk = (await rawPool.query('SELECT * FROM bb_backup WHERE ok AND key IS NOT NULL ORDER BY at DESC LIMIT 1')).rows[0] || null; } catch (e) {}
  return { on: !m, missing: m, busy, last, lastOk, keep: cfg().keep };
}

module.exports = { start, runNow, status, missing, makeFile, sign, MAGIC, SCRYPT };
