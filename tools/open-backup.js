#!/usr/bin/env node
// Opens a Bill Bex backup (.bbk) made by backup.js.
//
//   node tools/open-backup.js billbex-backup-2026-12-14_….bbk
//       asks for the passphrase, then writes billbex-backup-….jsonl next to it (readable, one row per line)
//       and prints how many rows each table has.
//
//   node tools/open-backup.js <file.bbk> --restore "<DATABASE_URL>"
//       puts every row back into an EMPTY database (start Bill Bex on it once first so the tables exist,
//       or restore into the same database after a disaster). Rows that already exist are left alone.
//
// The passphrase can also come from the BACKUP_PASSPHRASE environment variable.

const fs = require('fs');
const zlib = require('zlib');
const crypto = require('crypto');
const readline = require('readline');
const { MAGIC, SCRYPT } = require('../backup.js');

async function ask(q) {
  if (process.env.BACKUP_PASSPHRASE) return process.env.BACKUP_PASSPHRASE;
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
  rl._writeToOutput = s => { if (s.startsWith(q)) process.stdout.write(s); }; // hide what is typed
  const a = await new Promise(ok => rl.question(q, ok)); rl.close(); process.stdout.write('\n'); return a;
}

// Decrypts and unzips the whole file, checking it was not changed or damaged.
function open(file, pass) {
  const all = fs.readFileSync(file);
  if (all.length < 48 || !all.subarray(0, 4).equals(MAGIC)) throw new Error('This is not a Bill Bex backup file');
  const salt = all.subarray(4, 20), iv = all.subarray(20, 32), tag = all.subarray(all.length - 16), body = all.subarray(32, all.length - 16);
  const d = crypto.createDecipheriv('aes-256-gcm', crypto.scryptSync(pass, salt, 32, SCRYPT), iv); d.setAuthTag(tag);
  let gz; try { gz = Buffer.concat([d.update(body), d.final()]); } catch (e) { throw new Error('Wrong passphrase, or the file is damaged'); }
  return zlib.gunzipSync(gz);
}

async function restore(lines, dbUrl) {
  const { Pool } = require('pg');
  const local = /@(localhost|127\.0\.0\.1)[:/]/.test(dbUrl);
  const pool = new Pool({ connectionString: dbUrl, ssl: local ? false : { rejectUnauthorized: false }, max: 1 });
  const c = await pool.connect(), qi = s => '"' + String(s).replace(/"/g, '""') + '"';
  let n = 0, skipped = 0;
  try {
    await c.query('BEGIN');
    for (const line of lines) {
      const x = JSON.parse(line); if (!x.t) continue;
      await c.query(`CREATE SCHEMA IF NOT EXISTS ${qi(x.s)}`);
      const exists = (await c.query('SELECT 1 FROM information_schema.tables WHERE table_schema=$1 AND table_name=$2', [x.s, x.t])).rowCount;
      if (!exists) { skipped++; continue; } // tables are made by Bill Bex itself when it starts
      const r = await c.query(`INSERT INTO ${qi(x.s)}.${qi(x.t)} SELECT * FROM json_populate_record(NULL::${qi(x.s)}.${qi(x.t)}, $1::json) ON CONFLICT DO NOTHING`, [JSON.stringify(x.r)]);
      n += r.rowCount;
    }
    await c.query('COMMIT');
  } catch (e) { await c.query('ROLLBACK'); throw e; } finally { c.release(); await pool.end(); }
  console.log(`Restored ${n} rows.` + (skipped ? ` ${skipped} rows skipped because their table does not exist yet: start Bill Bex on this database once, then run this again.` : ''));
}

(async () => {
  const [file, flag, dbUrl] = process.argv.slice(2);
  if (!file) { console.log('Usage: node tools/open-backup.js <file.bbk> [--restore "<DATABASE_URL>"]'); process.exit(1); }
  const text = open(file, await ask('Backup passphrase: ')).toString('utf8');
  const lines = text.split('\n').filter(Boolean), head = JSON.parse(lines[0]), count = {};
  lines.slice(1).forEach(l => { const m = /^\{"s":("[^"]*"),"t":("[^"]*")/.exec(l); const k = m ? JSON.parse(m[1]) + '.' + JSON.parse(m[2]) : '?'; count[k] = (count[k] || 0) + 1; });
  console.log(`Backup made ${head.at}: ${lines.length - 1} rows in ${head.tables.length} tables`);
  Object.entries(count).forEach(([k, v]) => console.log(`  ${k}: ${v}`));
  if (flag === '--restore') { if (!dbUrl) throw new Error('Give the database URL after --restore'); await restore(lines.slice(1), dbUrl); }
  else { const out = file.replace(/\.bbk$/i, '') + '.jsonl'; fs.writeFileSync(out, text); console.log('Saved readable copy: ' + out + '  (it is NOT locked: keep it private and delete it when done)'); }
})().catch(e => { console.error(e.message); process.exit(1); });
