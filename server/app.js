// DARKROOM server application. It stores and serves only encrypted data and metadata.
// It contains NO content cryptography (enforced by tools/server-crypto-guard.js): every
// encryption and decryption happens in the browser client.
'use strict';
const path = require('path');
const fastify = require('fastify');
const pkg = require('../package.json');

const CLIENT_DIR = path.join(__dirname, '..', 'client');

// Strict browser security policy for everything the server sends. connect-src 'self' lets the
// client talk to this server only; nothing else on the internet is reachable from the page.
const SECURITY_HEADERS = {
  'content-security-policy': "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self' blob:; connect-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; style-src 'self'; font-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'cache-control': 'no-store',
  'permissions-policy': 'geolocation=(), microphone=(), interest-cohort=()',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin'
};

function buildApp(opts) {
  opts = opts || {};
  // No request logging: who uploaded what, and when, is itself sensitive.
  const app = fastify({ logger: false, bodyLimit: 1024 * 1024 });

  app.addHook('onSend', async (req, reply, payload) => {
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) reply.header(k, v);
    reply.removeHeader('x-powered-by');
    return payload;
  });

  app.get('/api/health', async () => ({ ok: true, service: 'darkroom', version: pkg.version }));
  if (opts.devices) require('./devices').registerRoutes(app, opts.devices);

  app.register(require('@fastify/static'), {
    root: opts.clientDir || CLIENT_DIR,
    prefix: '/',
    index: ['index.html'],
    dotfiles: 'deny',
    etag: false,
    lastModified: false
  });

  app.setNotFoundHandler((req, reply) => { reply.code(404).send({ error: 'not_found' }); });
  app.setErrorHandler((err, req, reply) => {
    // Never echo request contents back; give a status and a generic message.
    const code = err.statusCode && err.statusCode < 500 ? err.statusCode : 500;
    // Our own validation messages are safe to show; anything else stays generic.
    reply.code(code).send({ error: err.expose && code < 500 ? err.message : 'request_failed' });
  });
  return app;
}

module.exports = { buildApp, SECURITY_HEADERS };
