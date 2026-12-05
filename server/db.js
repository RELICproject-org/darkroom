// DARKROOM server database (metadata only; media and captions are ciphertext). Uses Node's built-in
// SQLite. Lives in the vault folder (DARKROOM_DATA, default ~/vault), created private (0700).
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');

const MIGRATIONS = [
  // 1: devices that may talk to this vault. Only a fingerprint (SHA-256) of each token is stored.
  `CREATE TABLE devices (
     id TEXT PRIMARY KEY,
     name TEXT NOT NULL,
     role TEXT NOT NULL CHECK (role IN ('lead', 'member')),
     token_hash TEXT NOT NULL UNIQUE,
     created_at INTEGER NOT NULL,
     created_by TEXT,
     last_seen_at INTEGER,
     revoked_at INTEGER
   );`
];

function dataDir(env) { return (env || process.env).DARKROOM_DATA || path.join(os.homedir(), 'vault'); }

function openDb(opts) {
  opts = opts || {};
  let file = ':memory:';
  if (!opts.memory) {
    const dir = opts.dir || dataDir();
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    try { fs.chmodSync(dir, 0o700); } catch (e) { /* best effort */ }
    file = path.join(dir, 'darkroom.db');
  }
  const db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
  const v = db.prepare('PRAGMA user_version').get().user_version;
  MIGRATIONS.forEach((sql, i) => {
    if (i + 1 > v) { db.exec('BEGIN'); try { db.exec(sql); db.exec('PRAGMA user_version = ' + (i + 1)); db.exec('COMMIT'); } catch (e) { db.exec('ROLLBACK'); throw e; } }
  });
  if (!opts.memory) { try { fs.chmodSync(file, 0o600); } catch (e) { /* best effort */ } }
  return db;
}

module.exports = { openDb, dataDir };
