#!/usr/bin/env node
// OPTIONAL: run client/selftest.html in real browsers (needs Playwright; not a dependency).
//   node tools/browser-selftest.js            (RELIC_BROWSER / DARKROOM_BROWSER = chromium | firefox | webkit)
// Starts the server in development (loopback) mode, opens the self-test, and checks every result.
'use strict';
const pw = require('playwright');
const { buildApp } = require('../server/app');
const ENGINE = process.env.DARKROOM_BROWSER || 'chromium';
(async () => {
  const app = buildApp(); await app.listen({ host: '127.0.0.1', port: 0 });
  const url = 'http://127.0.0.1:' + app.server.address().port + '/selftest.html';
  const b = await pw[ENGINE].launch(); const p = await b.newPage();
  const errs = [], ext = [];
  p.on('pageerror', e => errs.push(e.message)); p.on('console', m => { if (m.type() === 'error') errs.push(m.text()); });
  p.on('request', r => { if (!r.url().startsWith('http://127.0.0.1')) ext.push(r.url()); });
  await p.goto(url); await p.waitForSelector('body[data-done]', { timeout: 120000 });
  const done = await p.getAttribute('body', 'data-done');
  console.log(ENGINE + ': ' + (await p.textContent('#summary')));
  (await p.$$eval('.results li', els => els.map(e => e.textContent))).forEach(t => console.log('  ' + t));
  console.log('external requests: ' + ext.length + ' · page errors: ' + errs.length + (errs.length ? ' ' + errs.join(' | ') : ''));
  await b.close(); await app.close();
  process.exit(done === 'pass' && !ext.length && !errs.length ? 0 : 1);
})().catch(e => { console.log('CRASH ' + e.message); process.exit(1); });
