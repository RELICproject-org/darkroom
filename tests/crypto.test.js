// Milestone 2 tests for the client crypto engine (run under Node with the same vendored libsodium).
'use strict';
module.exports = async function cryptoTests(check, assert) {
  require('../client/vendor/sodium.js');
  const dc = require('../client/crypto/darkroom-crypto.js');
  await dc.init(globalThis.sodium);
  const throws = (fn, re) => { try { fn(); } catch (e) { if (re && !re.test(e.message)) throw new Error('wrong error: ' + e.message); return; } throw new Error('expected an error'); };
  const PASS = 'lantern otter maple ninety';
  const caseId = dc.uuid(), assetId = dc.uuid();

  process.stdout.write('\nCrypto engine (Milestone 2)\n---------------------------\n');
  let file, ck;
  await check('A keyring is created with a passphrase, saved, and reopened with its case keys intact', () => {
    throws(() => dc.createKeyring('short'), /at least 12/);
    const kr = dc.createKeyring(PASS);
    ck = dc.newCaseKey();
    dc.addCase(kr, dc.exportCaseShare(caseId, ck), 'Fictional case A');
    file = dc.saveKeyring(kr);
    const back = dc.openKeyring(PASS, file);
    assert(back.cases[caseId] && dc.hex(back.cases[caseId].key) === dc.hex(ck) && back.cases[caseId].label === 'Fictional case A');
    dc.lockKeyring(back); assert(back.key === null && Object.keys(back.cases).length === 0);
  });
  await check('A wrong passphrase, or a single flipped byte in the saved keyring, is refused', () => {
    throws(() => dc.openKeyring('wrong passphrase!!', file), /Wrong passphrase/);
    const bad = file.slice(); bad[bad.length - 5] ^= 1;
    throws(() => dc.openKeyring(PASS, bad), /damaged/);
  });
  await check('The saved keyring contains no readable labels or keys and has no recognizable header', () => {
    const s = Buffer.from(file).toString('latin1');
    assert(!s.includes('Fictional') && !s.includes(caseId) && !s.includes('drk1') && !s.includes('darkroom'));
  });
  await check('Case keys travel as a short text with a typo check; a typo or a truncated copy is caught', () => {
    const share = dc.exportCaseShare(caseId, ck);
    assert(/^drk1\.[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}\.[0-9a-f]{4}$/.test(share), share);
    const p = dc.parseCaseShare(share); assert(p.caseId === caseId && dc.hex(p.key) === dc.hex(ck));
    const i = share.length - 10, typo = share.slice(0, i) + (share[i] === 'A' ? 'B' : 'A') + share.slice(i + 1);
    throws(() => dc.parseCaseShare(typo), /typo/);
    throws(() => dc.parseCaseShare(share.slice(0, -3)), /does not look like/);
    throws(() => dc.exportCaseShare('TWMG-2026-014', ck), /UUID/);
  });
  await check('The canary confirms the right case key, and rejects a different key or case', () => {
    const canary = dc.makeCanary(ck, caseId);
    assert(dc.verifyCanary(ck, caseId, canary) === true);
    assert(dc.verifyCanary(dc.newCaseKey(), caseId, canary) === false);
    assert(dc.verifyCanary(ck, dc.uuid(), canary) === false);
    const kr = dc.createKeyring(PASS);
    throws(() => dc.addCase(kr, dc.exportCaseShare(caseId, dc.newCaseKey()), 'x', canary), /canary check failed/);
  });
  await check('Files round-trip at every size: empty, small, exactly one chunk, and multi-chunk (3.5 MiB)', () => {
    const fk = dc.newFileKey();
    for (const n of [0, 1, 1000, dc.C.CHUNK_BYTES, dc.C.CHUNK_BYTES + 1, Math.floor(3.5 * dc.C.CHUNK_BYTES)]) {
      const plain = globalThis.sodium.randombytes_buf(n);
      const enc = dc.encryptFile(fk, assetId, plain);
      assert(Buffer.compare(Buffer.from(dc.decryptFile(fk, assetId, enc)), Buffer.from(plain)) === 0, 'size ' + n);
    }
  });
  await check('Tampering, truncation, a wrong key, or a file swapped onto another asset ID all fail loudly', () => {
    const fk = dc.newFileKey(), plain = globalThis.sodium.randombytes_buf(2 * dc.C.CHUNK_BYTES + 77), enc = dc.encryptFile(fk, assetId, plain);
    const flip = enc.slice(); flip[dc.C.CHUNK_BYTES + 100] ^= 1;
    throws(() => dc.decryptFile(fk, assetId, flip), /failed|damaged/);
    throws(() => dc.decryptFile(fk, assetId, enc.slice(0, 24 + dc.C.CHUNK_BYTES + 17)), /truncated/);
    throws(() => dc.decryptFile(dc.newFileKey(), assetId, enc), /failed/);
    throws(() => dc.decryptFile(fk, dc.uuid(), enc), /failed/);
  });
  await check('File keys are wrapped by the case key and bound to their case and asset', () => {
    const fk = dc.newFileKey(), w = dc.wrapFileKey(ck, caseId, assetId, fk);
    assert(dc.hex(dc.unwrapFileKey(ck, caseId, assetId, w)) === dc.hex(fk));
    throws(() => dc.unwrapFileKey(ck, caseId, dc.uuid(), w), /failed/);
    throws(() => dc.unwrapFileKey(dc.newCaseKey(), caseId, assetId, w), /failed/);
  });
  await check('Dedupe fingerprints are keyed (A2): same file + same case match; another case, or a plain hash, does not', () => {
    const bytes = globalThis.sodium.randombytes_buf(1500000);
    const t1 = dc.dedupeTag(ck, bytes), t2 = dc.dedupeTag(ck, bytes.slice());
    assert(t1 === t2 && /^[0-9a-f]{64}$/.test(t1));
    assert(dc.dedupeTag(dc.newCaseKey(), bytes) !== t1, 'different case must give a different fingerprint');
    const plain = require('crypto').createHash('sha256').update(bytes).digest('hex');
    assert(plain !== t1, 'must not equal a plain SHA-256');
  });
  await check('Captions are encrypted (A3) and bound to their asset', () => {
    const sealed = dc.sealCaption(ck, caseId, assetId, 'Front door, Thu 21:40');
    assert(!sealed.includes('Front') && dc.openCaption(ck, caseId, assetId, sealed) === 'Front door, Thu 21:40');
    throws(() => dc.openCaption(ck, caseId, dc.uuid(), sealed), /failed/);
  });
  await check('Passphrase strengthening uses Argon2id with 64 MiB and takes a noticeable moment', () => {
    const t = Date.now(); dc.createKeyring(PASS); const ms = Date.now() - t;
    process.stdout.write('        (took ' + ms + ' ms here; the Pixel self-test reports the phone\'s time)\n');
    assert(dc.C.ARGON2_MEMLIMIT >= 64 * 1024 * 1024 && ms > 40);
  });
};
