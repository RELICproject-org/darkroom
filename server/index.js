#!/usr/bin/env node
// Start DARKROOM's server:  npm start
// It listens ONLY on this computer's Tailscale address (see server/network.js) and refuses to
// start otherwise. If Tailscale is down, the vault is unreachable: that is intended.
'use strict';
const { resolveBind, RefuseToStart } = require('./network');
const { buildApp } = require('./app');

async function main() {
  let bind;
  try {
    bind = resolveBind();
  } catch (e) {
    if (e instanceof RefuseToStart) {
      process.stderr.write('DARKROOM did not start.\n' + e.message + '\n');
      process.exit(2);
    }
    throw e;
  }
  if (bind.mode === 'dev-loopback') {
    process.stderr.write('WARNING: development mode. Listening on 127.0.0.1 only; other devices cannot reach this.\n');
  }
  const { openDb } = require('./db');
  const { createDevices } = require('./devices');
  const devices = createDevices(openDb());
  if (devices.count() === 0) {
    process.stderr.write('No devices are registered yet. On this computer, run:  npm run device -- add "Lead laptop" --lead\n');
  }
  const app = buildApp({ devices });
  await app.listen({ host: bind.host, port: bind.port });
  const shown = bind.host.includes(':') ? '[' + bind.host + ']' : bind.host;
  process.stdout.write('DARKROOM is running at http://' + shown + ':' + app.server.address().port + '/\n' +
    'Only devices on your Tailscale network can reach it. Press Ctrl+C to stop.\n');
}

main().catch(() => { process.stderr.write('DARKROOM stopped because of an unexpected error.\n'); process.exit(1); });
