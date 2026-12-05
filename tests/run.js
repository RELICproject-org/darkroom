#!/usr/bin/env node
// DARKROOM tests: npm test. Plain-English PASS/FAIL, no test framework.
'use strict';
const path = require('path');
const { spawnSync } = require('child_process');
const { resolveBind, isTailscaleAddress, tailscaleAddresses, RefuseToStart } = require('../server/network');
const { buildApp, SECURITY_HEADERS } = require('../server/app');
const guard = require('../tools/server-crypto-guard');

const results = [];
async function check(name, fn) {
  try { const r = await fn(); if (r === false) throw new Error('condition was false'); results.push(true); process.stdout.write('  PASS  ' + name + '\n'); }
  catch (e) { results.push(false); process.stdout.write('  FAIL  ' + name + '\n        ' + (e && e.message) + '\n'); }
}
function assert(c, m) { if (!c) throw new Error(m || 'assertion failed'); }
function refuses(fn, re) { try { fn(); } catch (e) { assert(e instanceof RefuseToStart, 'wrong error: ' + e.message); if (re) assert(re.test(e.message), 'unexpected message: ' + e.message); return; } throw new Error('expected a refusal'); }

const MAC = { lo0: [{ address: '127.0.0.1', family: 'IPv4', internal: true }], en0: [{ address: '192.168.1.20', family: 'IPv4', internal: false }],
  utun4: [{ address: '100.101.102.103', family: 'IPv4', internal: false }, { address: 'fd7a:115c:a1e0::1234', family: 'IPv6', internal: false }] };
const NO_TS = { lo0: MAC.lo0, en0: MAC.en0 };
const V6_ONLY = { tailscale0: [{ address: 'fd7a:115c:a1e0:ab12::1', family: 'IPv6', internal: false }] };

(async () => {
  process.stdout.write('\nNetwork guard (Milestone 1)\n---------------------------\n');
  await check('Recognizes Tailscale addresses and rejects look-alikes', () => {
    ['100.64.0.1', '100.101.102.103', '100.127.255.254', 'fd7a:115c:a1e0::1', 'FD7A:115C:A1E0:ab::2%utun4'].forEach(a => assert(isTailscaleAddress(a), a));
    ['100.63.255.255', '100.128.0.1', '10.0.0.5', '192.168.1.20', '127.0.0.1', '0.0.0.0', '::', 'fd7a:115c:a1e1::1', '100.64.0', 'not-an-ip', ''].forEach(a => assert(!isTailscaleAddress(a), a));
  });
  await check('Picks the Tailscale address on a Mac, IPv4 first, ignoring Wi-Fi and loopback', () => {
    const list = tailscaleAddresses(MAC);
    assert(list[0].address === '100.101.102.103' && list.length === 2);
    const b = resolveBind({ env: {}, ifaces: MAC });
    assert(b.host === '100.101.102.103' && b.port === 8787 && b.mode === 'tailscale');
  });
  await check('Works with an IPv6-only Tailscale address', () => {
    assert(resolveBind({ env: {}, ifaces: V6_ONLY }).host === 'fd7a:115c:a1e0:ab12::1');
  });
  await check('Refuses to start when Tailscale is not connected', () => refuses(() => resolveBind({ env: {}, ifaces: NO_TS }), /Tailscale is not connected/));
  await check('Refuses every wildcard ("listen everywhere") address, even if asked', () => {
    ['0.0.0.0', '::', '', '*', '[::]'].forEach(w => refuses(() => resolveBind({ env: { DARKROOM_BIND: w }, ifaces: MAC }), /every network/));
  });
  await check('Refuses a non-Tailscale address, and a Tailscale address this computer does not have', () => {
    refuses(() => resolveBind({ env: { DARKROOM_BIND: '192.168.1.20' }, ifaces: MAC }), /not a Tailscale address/);
    refuses(() => resolveBind({ env: { DARKROOM_BIND: '100.100.100.100' }, ifaces: MAC }), /not one of this computer/);
    assert(resolveBind({ env: { DARKROOM_BIND: '100.101.102.103' }, ifaces: MAC }).host === '100.101.102.103');
  });
  await check('Development mode binds to 127.0.0.1 only, and refuses to combine with an explicit address', () => {
    assert(resolveBind({ env: { DARKROOM_DEV_LOOPBACK: '1' }, ifaces: NO_TS }).host === '127.0.0.1');
    refuses(() => resolveBind({ env: { DARKROOM_DEV_LOOPBACK: '1', DARKROOM_BIND: '100.101.102.103' }, ifaces: MAC }), /not both/);
  });
  await check('Rejects an invalid port', () => refuses(() => resolveBind({ env: { DARKROOM_PORT: '99999' }, ifaces: MAC }), /port/));

  await check('The real server refuses to start on a machine without Tailscale (this test machine), and on a wildcard address', () => {
    const run = (env) => spawnSync(process.execPath, [path.join(__dirname, '..', 'server', 'index.js')], { env: Object.assign({ PATH: process.env.PATH }, env), encoding: 'utf8', timeout: 15000 });
    const hasTs = tailscaleAddresses(require('os').networkInterfaces()).length > 0;
    if (!hasTs) { const r = run({}); assert(r.status === 2 && /did not start/.test(r.stderr) && /Tailscale is not connected/.test(r.stderr), 'status ' + r.status + ' ' + r.stderr); }
    const w = run({ DARKROOM_BIND: '0.0.0.0' });
    assert(w.status === 2 && /every network/.test(w.stderr), 'wildcard: status ' + w.status + ' ' + w.stderr);
    const n = run({ DARKROOM_BIND: '100.100.100.100' });
    assert(n.status === 2, 'missing address should refuse');
  });

  process.stdout.write('\nServer basics\n-------------\n');
  const app = buildApp();
  await app.listen({ host: '127.0.0.1', port: 0 });
  const base = 'http://127.0.0.1:' + app.server.address().port;
  const http = require('http');
  const get = (p) => new Promise((resolve, reject) => http.get(base + p, res => { let b = ''; res.on('data', d => b += d); res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: b })); }).on('error', reject));
  await check('Health check answers with the service name and version', async () => {
    const r = await get('/api/health'); const j = JSON.parse(r.body);
    assert(r.status === 200 && j.ok === true && j.service === 'darkroom' && j.version);
  });
  await check('Every response carries the strict security headers (CSP allows talking only to this server)', async () => {
    for (const p of ['/api/health', '/', '/nope']) {
      const r = await get(p);
      for (const k of Object.keys(SECURITY_HEADERS)) assert(r.headers[k] === SECURITY_HEADERS[k], p + ' missing ' + k);
      assert(/connect-src 'self'/.test(r.headers['content-security-policy']) && !r.headers['x-powered-by']);
    }
  });
  await check('Serves the client page; unknown paths and hidden files return 404 without echoing anything', async () => {
    const r = await get('/'); assert(r.status === 200 && /DARKROOM/.test(r.body));
    const n = await get('/does-not-exist?q=<script>'); assert(n.status === 404 && n.body === '{"error":"not_found"}');
    const d = await get('/.env'); assert(d.status === 404 || d.status === 403);
  });
  await app.close();

  await require('./crypto.test.js')(check, assert);
  await require('./devices.test.js')(check, assert);

  process.stdout.write('\nServer guard\n------------\n');
  await check('The server contains no cryptography and no outbound network code', () => {
    const f = guard.scan(path.join(__dirname, '..')); assert(f.length === 0, f.join('; '));
  });

  const failed = results.filter(x => !x).length;
  process.stdout.write('\n' + '='.repeat(50) + '\n' + (failed ? failed + ' OF ' + results.length + ' CHECKS FAILED.\n' : 'ALL ' + results.length + ' CHECKS PASSED.\n'));
  process.exit(failed ? 1 : 0);
})().catch(e => { process.stdout.write('TEST RUN CRASHED: ' + (e && e.stack) + '\n'); process.exit(1); });
