// Device access tokens. This is the ONE reviewed exception to "no crypto in the server"
// (see tools/server-crypto-guard.js): access control needs random tokens and a one-way
// fingerprint so a stolen database doesn't reveal working tokens. It never touches media,
// captions or case keys, which stay client-side.
'use strict';
const crypto = require('crypto');

const PREFIX = 'drt1_';
function newToken() { return PREFIX + crypto.randomBytes(32).toString('base64url'); }
function fingerprint(token) { return crypto.createHash('sha256').update(String(token)).digest('hex'); }
function looksLikeToken(t) { return typeof t === 'string' && /^drt1_[A-Za-z0-9_-]{43}$/.test(t); }
function newId() { return crypto.randomUUID(); }

module.exports = { newToken, fingerprint, looksLikeToken, newId };
