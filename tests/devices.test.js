// Milestone 3 tests: device registry + token auth.
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const { spawnSync } = require('child_process');
module.exports = async function deviceTests(check, assert) {
  const { openDb } = require('../server/db');
  const { createDevices } = require('../server/devices');
  const { buildApp } = require('../server/app');
  const guard = require('../tools/server-crypto-guard');
  process.stdout.write('\nDevices and access tokens (Milestone 3)\n---------------------------------------\n');

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'darkroom-test-'));
  const db = openDb({ dir }), devices = createDevices(db);
  const lead = devices.register('Lead laptop', 'lead', 'vault-host');
  const app = buildApp({ devices }); await app.listen({ host: '127.0.0.1', port: 0 });
  const port = app.server.address().port;
  const req = (method, p, token, body) => new Promise((resolve, reject) => {
    const data = body ? JSON.stringify(body) : null;
    const r = http.request({ host: '127.0.0.1', port, method, path: p, headers: Object.assign(token ? { authorization: 'Bearer ' + token } : {}, data ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data) } : {}) },
      res => { let b = ''; res.on('data', d => b += d); res.on('end', () => resolve({ status: res.statusCode, json: b ? JSON.parse(b) : null })); });
    r.on('error', reject); if (data) r.write(data); r.end();
  });

  await check('Tokens are shown once and stored only as fingerprints (the database never holds a usable token)', () => {
    assert(/^drt1_[A-Za-z0-9_-]{43}$/.test(lead.token));
    const raw = fs.readFileSync(path.join(dir, 'darkroom.db')).toString('latin1') + (fs.existsSync(path.join(dir, 'darkroom.db-wal')) ? fs.readFileSync(path.join(dir, 'darkroom.db-wal')).toString('latin1') : '');
    assert(!raw.includes(lead.token) && !raw.includes(lead.token.slice(5)), 'plain token found in the database');
    const mode = fs.statSync(dir).mode & 0o777; assert(mode === 0o700, 'vault folder should be private (0700), got ' + mode.toString(8));
  });
  await check('API calls without a valid token are refused; the health check stays open', async () => {
    assert((await req('GET', '/api/me')).status === 401);
    assert((await req('GET', '/api/me', 'drt1_' + 'x'.repeat(43))).status === 401);
    assert((await req('GET', '/api/me', 'not-a-token')).status === 401);
    assert((await req('GET', '/api/health')).status === 200);
    const me = await req('GET', '/api/me', lead.token); assert(me.status === 200 && me.json.role === 'lead' && me.json.name === 'Lead laptop');
  });
  let member;
  await check('A team lead registers a member device; members cannot register or list devices', async () => {
    const r = await req('POST', '/api/devices/register', lead.token, { name: 'Phone 2' });
    assert(r.status === 201 && r.json.role === 'member' && /^drt1_/.test(r.json.token));
    member = r.json;
    assert((await req('GET', '/api/me', member.token)).json.role === 'member');
    assert((await req('POST', '/api/devices/register', member.token, { name: 'Sneaky' })).status === 403);
    assert((await req('GET', '/api/devices', member.token)).status === 403);
    const list = await req('GET', '/api/devices', lead.token);
    assert(list.status === 200 && list.json.devices.length === 2 && !JSON.stringify(list.json).includes('token'), 'device list must not include tokens or fingerprints');
  });
  await check('Device names must be short and plain (and the error says why)', async () => {
    const r = await req('POST', '/api/devices/register', lead.token, { name: '<script>alert(1)</script>' });
    assert(r.status === 400 && /neutral/.test(r.json.error));
  });
  await check('Revoking a device locks it out on the very next request', async () => {
    assert((await req('DELETE', '/api/devices/' + member.id, lead.token)).status === 200);
    assert((await req('GET', '/api/me', member.token)).status === 401);
  });
  await check('The last team-lead device cannot be revoked (no accidental lock-out)', async () => {
    const r = await req('DELETE', '/api/devices/' + lead.id, lead.token);
    assert(r.status === 409 && /last team-lead/.test(r.json.error));
  });
  await check('"Last seen" is recorded when a device uses the vault', () => {
    const d = devices.list().find(x => x.id === lead.id); assert(d.last_seen_at > 0);
  });
  await app.close(); db.close();

  await check('The device command registers, lists and revokes on the vault computer', () => {
    const d2 = fs.mkdtempSync(path.join(os.tmpdir(), 'darkroom-cli-'));
    const run = (...a) => spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning', path.join(__dirname, '..', 'tools', 'device.js'), ...a], { env: Object.assign({}, process.env, { DARKROOM_DATA: d2 }), encoding: 'utf8' });
    const add = run('add', 'Lead', 'laptop', '--lead'); assert(add.status === 0 && /ACCESS TOKEN/.test(add.stdout) && /drt1_/.test(add.stdout), add.stdout + add.stderr);
    const id = /id ([0-9a-f-]{36})/.exec(add.stdout)[1];
    assert(/lead\s+Lead laptop/.test(run('list').stdout));
    const rv = run('revoke', id); assert(rv.status === 1 && /last team-lead/.test(rv.stdout), 'should refuse to revoke the only lead');
  });
  await check('The guard still catches any other crypto added to the token file', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'darkroom-guard-'));
    fs.mkdirSync(path.join(tmp, 'server'));
    fs.writeFileSync(path.join(tmp, 'server', 'tokens.js'), "const crypto = require('crypto');\nconst k = crypto.randomBytes(32);\nconst c = crypto.createCipheriv('aes-256-gcm', k, k);\n");
    const f = guard.scan(tmp); assert(f.length === 1 && /createCipheriv/.test(f[0]), JSON.stringify(f));
  });
};
