# DARKROOM milestones

In order. Each milestone ends with its exit test passing in CI, plus any listed manual check.

| # | Milestone | Exit criteria | Status |
|---|---|---|---|
| **M1** | Skeleton + network guard | The server refuses to start without a Tailscale address, and refuses wildcard or non-Tailscale binds. Strict security headers. The no-crypto / no-outbound guard is in CI. **Manual: start it on the vault Mac with Tailscale on, then reach it from the phone.** | ✅ Done (CI + manual check on the vault Mac and phone passed) |
| **M2** | Client crypto engine | libsodium.js (A1): unlock (Argon2id), keyring, case-key canary, keyed dedupe HMAC (A2), worker round trip, caption encryption (A3). Unit tests in desktop browsers. **Manual: unlock timing and correctness on the actual Pixel/Vanadium (A9)**: open `/selftest.html` on the phone. | ✅ Built (24 Node checks; self-test passes in Chromium and Firefox); **Pixel check pending** |
| **M3** | Device registry + token auth | Team lead registers a device; the token is shown once and stored hashed. Revocation works instantly. *The guard gains one reviewed exception for token hashing.* | ✅ Built (`npm run device`, `/api/me`, `/api/devices`; 9 checks). Phone pairing UI comes with M4. |
| **Gate S** | **Safety gate (before any real media)** | `docs/SAFETY.md` adopted by the team. CSAM training done. **Legal review by a specialist completed.** The "Report & remove" design is agreed. | **Owner action** |
| **M4** | End-of-night drop | Mobile UI, chunked resumable upload, keyed dedupe, operative-blur step, spot-verify, the SAFE TO CLEAR gate, and "Report & remove". **Manual: 15 mixed files from the Pixel over a limited connection; killed mid-upload, it resumes cleanly.** | |
| **M5** | Gallery + viewer | Grid, lazy decryption of thumbnails, encrypted captions, Tonight badge. No plaintext cached anywhere. Smooth on a mid-range Android. | |
| **M6** | Destructive blur | Region tool, replace-commit, crypto-shred of the old blob (A8). Exit: the server holds exactly one blob; the old key is unrecoverable. | |
| **M7** | Delete/trash, activity, locks | Sweeper (72 h, crypto-shred), restore, auto-lock, panic lock. | |
| **M8** | RELIC bundle + production export | `relic-bundle` v1 per INTEROP.md (EXIF stripped, sensitivity routing). Production folder export with victim/minor warning. Re-import tagged "produced". *Needs the RELIC-side importer (INTEROP.md §10).* | |
| **M9** | Docs + acceptance | README phone setup, backup routine, key routines, caption and face-policy training, Help page, full checklist. | |
