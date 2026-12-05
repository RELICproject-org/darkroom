// DARKROOM client crypto engine (Milestone 2). ALL of DARKROOM's cryptography lives here, in the
// browser; the server never sees a key or plaintext. Thin, documented wrappers over libsodium.js
// (architecture amendment A1). Same conventions as RELIC (see RELIC docs/INTEROP.md §4).
//
// Key hierarchy:
//   passphrase --Argon2id(salt)--> root key --unwraps--> keyring key (random)
//   keyring key --encrypts--> the keyring body: this device's case keys
//   case key (from the key custodian, out of band) --wraps--> per-file keys, captions;
//                                                  --derives--> the case's dedupe key (A2)
//   per-file key --encrypts--> the file, in 1 MiB chunks (libsodium secretstream)
(function (root) {
  'use strict';
  var S = null;
  var C = {
    FORMAT: 1,
    ARGON2_OPSLIMIT: 4,                 // tune from the Pixel self-test result (target ~0.5-1 s on the phone)
    ARGON2_MEMLIMIT: 64 * 1024 * 1024,
    SALT_BYTES: 16, KEY_BYTES: 32, NONCE_BYTES: 24, TAG_BYTES: 16,
    CHUNK_BYTES: 1024 * 1024,           // plaintext per encrypted chunk
    MIN_PASSPHRASE: 12,
    AD_KEYRING_KEY: 'darkroom/v1/keyring-key',
    AD_KEYRING_BODY: 'darkroom/v1/keyring-body'
  };
  var WRAPPED_LEN = C.NONCE_BYTES + C.KEY_BYTES + C.TAG_BYTES; // 72

  function CryptoError(msg) { var e = new Error(msg || 'Decryption failed: wrong key, or the data was altered or damaged.'); e.name = 'DarkroomCryptoError'; return e; }
  function need() { if (!S) throw new Error('darkroom-crypto used before init()'); return S; }
  function init(sodium) { return sodium.ready.then(function () { S = sodium; return api; }); }

  // ---- encoding ----
  function utf8(s) { return need().from_string(s); }
  function fromUtf8(b) { return need().to_string(b); }
  function b64(b) { return need().to_base64(b, need().base64_variants.URLSAFE_NO_PADDING); }
  function unb64(s) { return need().from_base64(s, need().base64_variants.URLSAFE_NO_PADDING); }
  function hex(b) { return need().to_hex(b); }
  function concat(parts) { var n = 0, o = 0, out, i; for (i = 0; i < parts.length; i++) n += parts[i].length; out = new Uint8Array(n); for (i = 0; i < parts.length; i++) { out.set(parts[i], o); o += parts[i].length; } return out; }
  function memzero(b) { if (b instanceof Uint8Array) { try { need().memzero(b); } catch (e) { b.fill(0); } } }
  function newKey() { return need().randombytes_buf(C.KEY_BYTES); }
  function uuid() { var b = need().randombytes_buf(16); b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80; var h = hex(b); return h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20); }
  function isUuid(s) { return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(String(s)); }

  // ---- AEAD (XChaCha20-Poly1305, random nonce, associated-data label) ----
  function seal(key, plain, ad) {
    var s = need(), nonce = s.randombytes_buf(C.NONCE_BYTES);
    return concat([nonce, s.crypto_aead_xchacha20poly1305_ietf_encrypt(plain, utf8(ad), null, nonce, key)]);
  }
  function open(key, sealed, ad) {
    if (!(sealed instanceof Uint8Array) || sealed.length < C.NONCE_BYTES + C.TAG_BYTES) throw CryptoError('Encrypted data is truncated or damaged.');
    try { return need().crypto_aead_xchacha20poly1305_ietf_decrypt(null, sealed.subarray(C.NONCE_BYTES), utf8(ad), sealed.subarray(0, C.NONCE_BYTES), key); }
    catch (e) { throw CryptoError(); }
  }
  function unwrapKey(kek, wrapped, ad) { var k = open(kek, wrapped, ad); if (k.length !== C.KEY_BYTES) { memzero(k); throw CryptoError('Unwrapped key has the wrong length.'); } return k; }

  function deriveRootKey(passphrase, salt) {
    if (typeof passphrase !== 'string' || !passphrase) throw new Error('Passphrase required');
    var s = need();
    return s.crypto_pwhash(C.KEY_BYTES, utf8(passphrase.normalize('NFKC')), salt, C.ARGON2_OPSLIMIT, C.ARGON2_MEMLIMIT, s.crypto_pwhash_ALG_ARGON2ID13);
  }

  // ---- keyring (this device's case keys), saved as one headerless, random-looking file ----
  //   salt(16) || wrapped keyring key(72) || sealed body
  function createKeyring(passphrase) {
    if (String(passphrase || '').length < C.MIN_PASSPHRASE) throw new Error('Use a passphrase of at least ' + C.MIN_PASSPHRASE + ' characters.');
    var salt = need().randombytes_buf(C.SALT_BYTES), rootKey = deriveRootKey(passphrase, salt), k = newKey();
    var kr = { salt: salt, wrapped: seal(rootKey, k, C.AD_KEYRING_KEY), key: k, cases: {} };
    memzero(rootKey);
    return kr;
  }
  function openKeyring(passphrase, file) {
    if (!(file instanceof Uint8Array) || file.length < C.SALT_BYTES + WRAPPED_LEN + C.NONCE_BYTES + C.TAG_BYTES) throw CryptoError('This is not a DARKROOM keyring, or it is damaged.');
    var salt = file.slice(0, C.SALT_BYTES), wrapped = file.slice(C.SALT_BYTES, C.SALT_BYTES + WRAPPED_LEN), body = file.slice(C.SALT_BYTES + WRAPPED_LEN);
    var rootKey, k;
    try { rootKey = deriveRootKey(passphrase, salt); k = unwrapKey(rootKey, wrapped, C.AD_KEYRING_KEY); }
    catch (e) { throw CryptoError('Wrong passphrase, or this is not a DARKROOM keyring.'); }
    finally { if (rootKey) memzero(rootKey); }
    var data;
    try { data = JSON.parse(fromUtf8(open(k, body, C.AD_KEYRING_BODY))); } catch (e) { memzero(k); throw CryptoError('The keyring is damaged: it failed its integrity check.'); }
    var cases = {};
    Object.keys(data.cases || {}).forEach(function (id) { cases[id] = { key: unb64(data.cases[id].key), label: data.cases[id].label || '' }; });
    return { salt: salt, wrapped: wrapped, key: k, cases: cases };
  }
  function saveKeyring(kr) {
    var body = { format: C.FORMAT, cases: {} };
    Object.keys(kr.cases).forEach(function (id) { body.cases[id] = { key: b64(kr.cases[id].key), label: kr.cases[id].label }; });
    return concat([kr.salt, kr.wrapped, seal(kr.key, utf8(JSON.stringify(body)), C.AD_KEYRING_BODY)]);
  }
  function lockKeyring(kr) { if (!kr) return; memzero(kr.key); Object.keys(kr.cases || {}).forEach(function (id) { memzero(kr.cases[id].key); }); kr.cases = {}; kr.key = null; }

  // ---- case keys: shared out of band (in person / Signal) as a short text with a typo check ----
  //   drk1.<case UUID>.<base64url key>.<4-char check>
  function checkOf(caseId, key) { return hex(need().crypto_generichash(16, concat([utf8('darkroom/v1/share|' + caseId + '|'), key]))).slice(0, 4); }
  function newCaseKey() { return newKey(); }
  function exportCaseShare(caseId, key) {
    if (!isUuid(caseId)) throw new Error('Case IDs are RELIC case UUIDs.');
    return 'drk1.' + caseId + '.' + b64(key) + '.' + checkOf(caseId, key);
  }
  function parseCaseShare(text) {
    var m = /^drk1\.([0-9a-f-]{36})\.([A-Za-z0-9_-]{43})\.([0-9a-f]{4})$/.exec(String(text || '').trim());
    if (!m || !isUuid(m[1])) throw new Error('That does not look like a DARKROOM case key. Check it was copied completely.');
    var key = unb64(m[2]);
    if (key.length !== C.KEY_BYTES || checkOf(m[1], key) !== m[3]) { memzero(key); throw new Error('That case key has a typo (the check doesn\'t match). Ask the key custodian to send it again.'); }
    return { caseId: m[1], key: key };
  }
  // The canary: a small value the case creator encrypts with the case key and stores on the server.
  // A device that receives the key out of band checks it against the canary before trusting it.
  function makeCanary(caseKey, caseId) { return seal(caseKey, utf8('darkroom-canary-v1'), 'darkroom/v1/canary|' + caseId); }
  function verifyCanary(caseKey, caseId, canary) {
    try { return fromUtf8(open(caseKey, canary, 'darkroom/v1/canary|' + caseId)) === 'darkroom-canary-v1'; } catch (e) { return false; }
  }
  function addCase(kr, shareText, label, canary) {
    var p = parseCaseShare(shareText);
    if (canary && !verifyCanary(p.key, p.caseId, canary)) { memzero(p.key); throw new Error('That key does not open this case (canary check failed). Do not use it; contact the key custodian.'); }
    kr.cases[p.caseId] = { key: p.key, label: String(label || '') };
    return p.caseId;
  }

  // ---- per-file keys ----
  function newFileKey() { return newKey(); }
  function wrapFileKey(caseKey, caseId, assetId, fileKey) { return seal(caseKey, fileKey, 'darkroom/v1/file-key|' + caseId + '|' + assetId); }
  function unwrapFileKey(caseKey, caseId, assetId, wrapped) { return unwrapKey(caseKey, wrapped, 'darkroom/v1/file-key|' + caseId + '|' + assetId); }

  // ---- files: libsodium secretstream, 1 MiB plaintext chunks ----
  // Layout: header(24) || chunk1 || chunk2 ... each chunk = plaintext + 17 bytes. The last chunk is
  // marked FINAL, so truncation, reordering, or a swapped file is detected. The asset ID is bound
  // as associated data on every chunk.
  function encryptFile(fileKey, assetId, bytes) {
    var s = need(), st = s.crypto_secretstream_xchacha20poly1305_init_push(fileKey), ad = utf8('darkroom/v1/file|' + assetId), parts = [st.header];
    var n = Math.max(1, Math.ceil(bytes.length / C.CHUNK_BYTES));
    for (var i = 0; i < n; i++) {
      var tag = i === n - 1 ? s.crypto_secretstream_xchacha20poly1305_TAG_FINAL : s.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE;
      parts.push(s.crypto_secretstream_xchacha20poly1305_push(st.state, bytes.subarray(i * C.CHUNK_BYTES, (i + 1) * C.CHUNK_BYTES), ad, tag));
    }
    return concat(parts);
  }
  function decryptFile(fileKey, assetId, data) {
    var s = need(), H = s.crypto_secretstream_xchacha20poly1305_HEADERBYTES, A = s.crypto_secretstream_xchacha20poly1305_ABYTES;
    if (!(data instanceof Uint8Array) || data.length < H + A) throw CryptoError('Encrypted file is truncated or damaged.');
    var st, ad = utf8('darkroom/v1/file|' + assetId), out = [], off = H, done = false;
    try { st = s.crypto_secretstream_xchacha20poly1305_init_pull(data.subarray(0, H), fileKey); } catch (e) { throw CryptoError(); }
    while (off < data.length) {
      if (done) throw CryptoError('Encrypted file has data after its end marker.');
      var len = Math.min(C.CHUNK_BYTES + A, data.length - off);
      var r = s.crypto_secretstream_xchacha20poly1305_pull(st, data.subarray(off, off + len), ad);
      if (!r) throw CryptoError();
      out.push(r.message); off += len;
      if (r.tag === s.crypto_secretstream_xchacha20poly1305_TAG_FINAL) done = true;
    }
    if (!done) throw CryptoError('Encrypted file is truncated (end marker missing).');
    return concat(out);
  }

  // ---- keyed dedupe fingerprint (A2): the server only ever sees this, never a plain hash ----
  function dedupeKey(caseKey) { return need().crypto_kdf_derive_from_key(32, 1, 'drdedupe', caseKey); }
  function dedupeTag(caseKey, bytes) {
    var s = need(), k = dedupeKey(caseKey), st = s.crypto_auth_hmacsha256_init(k);
    for (var o = 0; o < bytes.length; o += C.CHUNK_BYTES) s.crypto_auth_hmacsha256_update(st, bytes.subarray(o, o + C.CHUNK_BYTES));
    var tag = hex(s.crypto_auth_hmacsha256_final(st));
    memzero(k);
    return tag;
  }

  // ---- captions (A3): encrypted with the case key, bound to the asset ----
  function sealCaption(caseKey, caseId, assetId, text) { return b64(seal(caseKey, utf8(String(text)), 'darkroom/v1/caption|' + caseId + '|' + assetId)); }
  function openCaption(caseKey, caseId, assetId, sealed) { return fromUtf8(open(caseKey, unb64(sealed), 'darkroom/v1/caption|' + caseId + '|' + assetId)); }

  var api = {
    init: init, C: C, CryptoError: CryptoError, utf8: utf8, fromUtf8: fromUtf8, b64: b64, unb64: unb64, hex: hex, uuid: uuid, isUuid: isUuid, memzero: memzero,
    createKeyring: createKeyring, openKeyring: openKeyring, saveKeyring: saveKeyring, lockKeyring: lockKeyring,
    newCaseKey: newCaseKey, exportCaseShare: exportCaseShare, parseCaseShare: parseCaseShare, makeCanary: makeCanary, verifyCanary: verifyCanary, addCase: addCase,
    newFileKey: newFileKey, wrapFileKey: wrapFileKey, unwrapFileKey: unwrapFileKey, encryptFile: encryptFile, decryptFile: decryptFile,
    dedupeTag: dedupeTag, sealCaption: sealCaption, openCaption: openCaption
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.DarkroomCrypto = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
