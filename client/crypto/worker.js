// Background worker: does the heavy encryption off the main thread, so the phone UI stays smooth.
// Receives a file key + bytes, returns ciphertext (buffers are transferred, not copied).
/* global importScripts, DarkroomCrypto, sodium */
'use strict';
importScripts('../vendor/sodium.js', 'darkroom-crypto.js');
var ready = DarkroomCrypto.init(sodium);
self.onmessage = function (ev) {
  var m = ev.data || {};
  ready.then(function () {
    if (m.op === 'encrypt') {
      var out = DarkroomCrypto.encryptFile(m.fileKey, m.assetId, m.bytes);
      self.postMessage({ id: m.id, ok: true, bytes: out }, [out.buffer]);
    } else if (m.op === 'dedupe') {
      self.postMessage({ id: m.id, ok: true, tag: DarkroomCrypto.dedupeTag(m.caseKey, m.bytes) });
    } else {
      self.postMessage({ id: m.id, ok: false, error: 'unknown operation' });
    }
  }).catch(function (e) { self.postMessage({ id: m.id, ok: false, error: String(e && e.message || e) }); });
};
