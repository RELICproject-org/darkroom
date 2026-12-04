// Network guard: DARKROOM's server may only listen on this machine's Tailscale address.
// Tailscale gives every device an address in 100.64.0.0/10 (IPv4) or fd7a:115c:a1e0::/48 (IPv6).
// The server refuses to start if there's no such address, if asked to bind to anything else,
// and it never binds to a wildcard (0.0.0.0 / ::), which would expose it on every network.
'use strict';
const os = require('os');

class RefuseToStart extends Error {
  constructor(message) { super(message); this.name = 'RefuseToStart'; }
}

function ipv4ToInt(a) {
  const p = String(a).split('.');
  if (p.length !== 4 || p.some(x => !/^\d{1,3}$/.test(x) || Number(x) > 255)) return null;
  return ((Number(p[0]) << 24) >>> 0) + (Number(p[1]) << 16) + (Number(p[2]) << 8) + Number(p[3]);
}

const TS_V4_BASE = ipv4ToInt('100.64.0.0');
const TS_V4_MASK = (0xffffffff << (32 - 10)) >>> 0; // /10

function isTailscaleAddress(addr) {
  const a = String(addr || '').toLowerCase().replace(/%.*$/, '');
  const n = ipv4ToInt(a);
  if (n !== null) return ((n & TS_V4_MASK) >>> 0) === TS_V4_BASE;
  return /^fd7a:115c:a1e0:/.test(a);
}

function isWildcard(addr) {
  const a = String(addr || '').trim().toLowerCase();
  return a === '' || a === '0.0.0.0' || a === '::' || a === '[::]' || a === '*';
}

// All Tailscale addresses currently on this machine, IPv4 first.
function tailscaleAddresses(ifaces) {
  const list = [];
  Object.keys(ifaces || {}).forEach(name => {
    (ifaces[name] || []).forEach(i => {
      if (i && !i.internal && isTailscaleAddress(i.address)) list.push({ address: i.address, family: i.family === 4 || i.family === 'IPv4' ? 'IPv4' : 'IPv6', iface: name });
    });
  });
  return list.sort((a, b) => (a.family === b.family ? 0 : a.family === 'IPv4' ? -1 : 1));
}

// Decide where to listen, or refuse with a plain-language reason.
//   DARKROOM_BIND=<addr>        an explicit Tailscale address that must exist on this machine
//   DARKROOM_PORT=<n>           default 8787
//   DARKROOM_DEV_LOOPBACK=1     development only: 127.0.0.1 (never reachable from other devices)
function resolveBind(opts) {
  opts = opts || {};
  const env = opts.env || process.env;
  const ifaces = opts.ifaces || os.networkInterfaces();
  const port = env.DARKROOM_PORT === undefined ? 8787 : Number(env.DARKROOM_PORT);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new RefuseToStart('DARKROOM_PORT must be a port number (0-65535).');

  if (env.DARKROOM_DEV_LOOPBACK === '1') {
    if (env.DARKROOM_BIND) throw new RefuseToStart('Use either DARKROOM_BIND or DARKROOM_DEV_LOOPBACK, not both.');
    return { host: '127.0.0.1', port, mode: 'dev-loopback' };
  }

  const available = tailscaleAddresses(ifaces);
  if (env.DARKROOM_BIND !== undefined) {
    const want = String(env.DARKROOM_BIND).trim();
    if (isWildcard(want)) throw new RefuseToStart('Refusing to listen on every network (' + (want || 'empty') + '). DARKROOM only listens on its Tailscale address.');
    if (!isTailscaleAddress(want)) throw new RefuseToStart('Refusing to listen on ' + want + ': that is not a Tailscale address (100.64.0.0/10 or fd7a:115c:a1e0::/48).');
    if (!available.some(a => a.address.toLowerCase() === want.toLowerCase())) {
      throw new RefuseToStart('Refusing to start: ' + want + ' is not one of this computer\'s Tailscale addresses. Is Tailscale connected?');
    }
    return { host: want, port, mode: 'tailscale' };
  }
  if (!available.length) {
    throw new RefuseToStart('Refusing to start: Tailscale is not connected on this computer, so there is no private address to listen on. Open Tailscale, sign in to the team network, and try again.');
  }
  return { host: available[0].address, port, mode: 'tailscale' };
}

module.exports = { resolveBind, isTailscaleAddress, isWildcard, tailscaleAddresses, RefuseToStart };
