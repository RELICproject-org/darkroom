#!/usr/bin/env node
// Guard: the DARKROOM server must contain NO cryptography and NO outbound network code.
// All encryption happens in the browser; the server only stores and serves ciphertext.
// Runs in `npm test` and CI. Exceptions must be added here deliberately, with a reason.
'use strict';
const fs = require('fs');
const path = require('path');

const RULES = [
  { re: /require\(\s*['"](node:)?crypto['"]\s*\)|from\s+['"](node:)?crypto['"]/, why: 'Node crypto module' },
  { re: /\bsodium\b|tweetnacl|libsodium|webcrypto|crypto\.subtle/i, why: 'crypto library' },
  { re: /createCipher|createDecipher|pbkdf2|scrypt|argon2|createHmac|createHash|randomBytes/, why: 'crypto primitive' },
  { re: /\bfetch\s*\(|require\(\s*['"](node:)?(https?|net|tls|dgram)['"]\s*\)|XMLHttpRequest|WebSocket/, why: 'outbound network code' }
];

// Deliberate, reviewed exceptions: { file: 'server/x.js', why: '...' }.
const EXCEPTIONS = [
  // Device access tokens: random generation + SHA-256 fingerprint for storage. Access control only;
  // never media, captions or case keys. Only these exact operations are tolerated in this file.
  { file: path.join('server', 'tokens.js'), allow: /require\('crypto'\)|crypto\.randomBytes\(32\)|crypto\.createHash\('sha256'\)|crypto\.randomUUID\(\)/ }
];

function scan(root) {
  const dir = path.join(root, 'server'), findings = [];
  for (const name of fs.readdirSync(dir)) {
    if (!name.endsWith('.js')) continue;
    const rel = path.join('server', name);
    const ex = EXCEPTIONS.find(e => e.file === rel);
    fs.readFileSync(path.join(dir, name), 'utf8').split('\n').forEach((line, i) => {
      if (/^\s*(\/\/|\*)/.test(line)) return; // comments may name things
      // In an excepted file, strip the tolerated operations and still scan whatever remains.
      const rest = ex ? line.split(ex.allow).join('') : line;
      for (const r of RULES) if (r.re.test(rest)) findings.push(rel + ':' + (i + 1) + '  [' + r.why + ']  ' + line.trim().slice(0, 100));
    });
  }
  return findings;
}

if (require.main === module) {
  const f = scan(path.join(__dirname, '..'));
  process.stdout.write(f.length ? 'Server crypto/network guard FAILED:\n' + f.map(x => '  ' + x).join('\n') + '\n' : 'Server crypto/network guard: clear (no crypto, no outbound network code in server/).\n');
  process.exit(f.length ? 1 : 0);
}
module.exports = { scan };
