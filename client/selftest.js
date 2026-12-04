// DARKROOM encryption self-test (Milestone 2). Open /selftest.html on any device, especially the
// ops phone, to confirm the crypto engine works there and to see how long unlocking takes.
/* global DarkroomCrypto, sodium */
(function () {
  'use strict';
  var list = document.getElementById('results'), summary = document.getElementById('summary');
  var results = [], argonMs = null;
  function li(ok, text, detail) {
    var el = document.createElement('li'); el.className = ok ? 'pass' : 'fail';
    el.appendChild(document.createTextNode((ok ? 'PASS  ' : 'FAIL  ') + text));
    if (detail) { var d = document.createElement('span'); d.className = 'detail'; d.textContent = ' — ' + detail; el.appendChild(d); }
    list.appendChild(el);
  }
  function check(name, fn) {
    return Promise.resolve().then(fn).then(function (detail) { results.push(true); li(true, name, detail); },
      function (e) { results.push(false); li(false, name, e && e.message ? e.message : String(e)); });
  }
  function assert(c, m) { if (!c) throw new Error(m || 'check failed'); }
  function same(a, b) { if (a.length !== b.length) return false; for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false; return true; }
  function pause() { return new Promise(function (r) { setTimeout(r, 30); }); }

  document.getElementById('device').textContent = 'Browser: ' + navigator.userAgent;
  var dc = DarkroomCrypto, PASS = 'lantern otter maple ninety', caseId, ck, assetId, worker;

  check('WebAssembly is available (the encryption library needs it)', function () {
    assert(typeof WebAssembly === 'object' && typeof WebAssembly.instantiate === 'function',
      'WebAssembly is switched off for this site. On GrapheneOS/Vanadium: site settings → enable JavaScript JIT for this address, then reload.');
  }).then(function () {
    return check('The encryption library loads', function () { return dc.init(sodium).then(function () { caseId = dc.uuid(); assetId = dc.uuid(); ck = dc.newCaseKey(); }); });
  }).then(pause).then(function () {
    return check('Unlocking (Argon2id, 64 MB) works', function () {
      var t = performance.now(), kr = dc.createKeyring(PASS);
      dc.addCase(kr, dc.exportCaseShare(caseId, ck), 'Self-test case');
      var file = dc.saveKeyring(kr), back = dc.openKeyring(PASS, file);
      argonMs = Math.round((performance.now() - t) / 2);
      assert(back.cases[caseId] && back.cases[caseId].label === 'Self-test case', 'keyring did not reopen correctly');
      var threw = false; try { dc.openKeyring('wrong passphrase!!', file); } catch (e) { threw = true; }
      assert(threw, 'a wrong passphrase was accepted');
      return 'about ' + argonMs + ' ms per unlock on this device';
    });
  }).then(function () {
    return check('Case key text, typo check and canary', function () {
      var share = dc.exportCaseShare(caseId, ck), canary = dc.makeCanary(ck, caseId);
      assert(dc.verifyCanary(dc.parseCaseShare(share).key, caseId, canary), 'canary did not verify');
      assert(!dc.verifyCanary(dc.newCaseKey(), caseId, canary), 'wrong key passed the canary');
    });
  }).then(function () {
    return check('A 5 MB file encrypts in a background worker and decrypts correctly', function () {
      var bytes = sodium.randombytes_buf(5 * 1024 * 1024), copy = bytes.slice(), fk = dc.newFileKey(), t = performance.now();
      worker = new Worker('crypto/worker.js');
      return new Promise(function (resolve, reject) {
        worker.onerror = function (e) { reject(new Error('worker failed to start: ' + (e.message || 'unknown'))); };
        worker.onmessage = function (ev) {
          if (!ev.data.ok) return reject(new Error(ev.data.error));
          var plain = dc.decryptFile(fk, assetId, ev.data.bytes);
          if (!same(plain, copy)) return reject(new Error('decrypted bytes differ'));
          resolve('round trip took ' + Math.round(performance.now() - t) + ' ms');
        };
        worker.postMessage({ op: 'encrypt', id: 1, fileKey: fk, assetId: assetId, bytes: bytes }, [bytes.buffer]);
      });
    });
  }).then(function () {
    return check('Tampering with an encrypted file is detected', function () {
      var fk = dc.newFileKey(), enc = dc.encryptFile(fk, assetId, sodium.randombytes_buf(200000));
      enc[enc.length - 3] ^= 1;
      var threw = false; try { dc.decryptFile(fk, assetId, enc); } catch (e) { threw = true; }
      assert(threw, 'tampered file was accepted');
    });
  }).then(function () {
    return check('Keyed duplicate fingerprints match between the worker and this page', function () {
      var bytes = sodium.randombytes_buf(300000), mine = dc.dedupeTag(ck, bytes);
      return new Promise(function (resolve, reject) {
        worker.onmessage = function (ev) { if (!ev.data.ok) return reject(new Error(ev.data.error)); ev.data.tag === mine ? resolve() : reject(new Error('fingerprints differ')); };
        worker.postMessage({ op: 'dedupe', id: 2, caseKey: ck, bytes: bytes.slice() });
      });
    });
  }).then(function () {
    return check('Captions encrypt and decrypt', function () {
      var s = dc.sealCaption(ck, caseId, assetId, 'Front door, Thu 21:40');
      assert(s.indexOf('Front') < 0 && dc.openCaption(ck, caseId, assetId, s) === 'Front door, Thu 21:40');
    });
  }).then(function () {
    if (worker) worker.terminate();
    var failed = results.filter(function (x) { return !x; }).length;
    summary.className = 'summary ' + (failed ? 'bad' : 'good');
    summary.textContent = failed ? failed + ' of ' + results.length + ' checks failed. Send a screenshot of this page.'
      : 'All ' + results.length + ' checks passed. Unlocking takes about ' + argonMs + ' ms on this device.';
    document.body.setAttribute('data-done', failed ? 'fail' : 'pass');
  });
})();
