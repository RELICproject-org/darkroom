# DARKROOM — Technical Architecture (v2.1)

**v2.1 = the owner's v2 "Ops Gallery Edition" (reproduced in full below) plus the amendments in this first section**, agreed through the RELIC ↔ DARKROOM contract (`RELICproject-org/relic`, `docs/INTEROP.md`, v1). Where an amendment and the v2 text disagree, **the amendment wins**.

## v2.1 amendments (binding)

| # | Topic | v2 said | v2.1 rule | Why |
|---|---|---|---|---|
| A1 | Crypto library | "libsodium (TweetNaCl.js)" | **libsodium.js (sumo)**, the same library RELIC vendors | TweetNaCl has neither Argon2id nor XChaCha20-Poly1305, both of which this design requires. |
| A2 | Dedupe hash | Plaintext SHA-512 sent to `/api/assets/hash-check` | Server only ever sees **HMAC-SHA-256** keyed with a per-case dedupe key derived from the case key | A plaintext hash lets anyone holding the server test whether the vault contains a known image (a confirmation attack). |
| A3 | Captions | Plaintext metadata (open decision) | **Encrypted client-side with the case key**, from the start | Keeps "nothing inside but ciphertext" literally true; the gallery decrypts thumbnails anyway. |
| A4 | Case IDs | Human labels like `TWMG-2026-014` | **RELIC's case UUID is the canonical ID**; labels are display only | Shared, unguessable identity across both tools. |
| A5 | RELIC export | `reliv-bundle` with a `blurred` flag | **`relic-bundle` v1**, per INTEROP.md §6. `operative_redaction` flag, `sensitivity` field, EXIF/GPS and device identifiers stripped, SHA-256 per file | Correct name; no location leakage; carries the Classified routing. |
| A6 | Faces | Operatives vs targets | Adds **victims and possible minors**: a per-item `sensitivity: classified` flag (not face labels). Not blurred in the vault; routed into RELIC's Classified tier; production export warns; never public | Their identity matters to law enforcement but needs extra protection. |
| A7 | CSAM | Not addressed | **Mandatory firewall** (see `docs/SAFETY.md`): policy and training gate before M4; a "Report & remove" action (immediate delete, content never logged, no export); a client-side hash-check hook; **legal review before team media ships** | Possession is a crime even for NGOs; a shared vault puts the whole team in possession. |
| A8 | "Secure delete" | Old blob securely deleted | Guarantee is **crypto-shredding**: new file key plus the old wrapped key destroyed. Blob deletion is best effort (SSDs). Copies already exported are out of reach, and the UI says so | Honest limits; blur at drop time is the real control. |
| A9 | Phone crypto | (assumed) | **M2 must run unlock and Argon2id on the actual Pixel/Vanadium.** If WebAssembly is disabled per site, document the setting, or ship an asm.js-capable build | Vanadium can disable JIT/WebAssembly per site. |
| A10 | Trash | 72 h default (open) | **72 h confirmed** (configurable to 0); every sweep crypto-shreds | Owner decision. |
| A11 | Tailscale metadata | — | Use neutral device names; consider self-hosted Headscale | Tailscale's coordination service sees device names, IPs and connection times. |
| A12 | Repository | — | `RELICproject-org/darkroom`, AGPL-3.0, pseudonymous `relic-maintainer` identity | Owner decision. |

---

## v2 as written by the owner (for reference)

**Project:** DARKROOM (Media Vault), Redact suite module.
**Supersedes:** DARKROOM Architecture v1. The Media Vault Build Spec v2 remains the feature/acceptance companion, except where noted. Its Mac-staging ingest flow is now the fallback path; phone ingest is primary.
**Role:** a shared, private team gallery for field media. Think "Google Photos, but ours": phone-in, everyone-sees, edit-and-remove freely. Media is used to give law enforcement warm leads that LE independently re-validates. Chain of custody is explicitly out of scope.
**Prime directive (unchanged):** the server can never decrypt anything. Client-side encryption only.

### 0. Handoff prompt
Implement DARKROOM exactly per this architecture. There are two deliverables:
- a Node.js server ("darkroom-server") binding ONLY to the Tailscale interface;
- a responsive browser client ("darkroom-client") that must work equally well on desktop and on an Android phone browser (Vanadium/GrapheneOS).

Core experiences, in priority order:
1. end-of-night batch upload from the ops phone;
2. a shared gallery all teammates browse;
3. destructive edits: face blurring that overwrites the original and cannot be undone;
4. real deletion;
5. a RELIC photo-with-caption export bundle;
6. production export for video editing, with re-import of finished videos.

All cryptography is client-side via libsodium *(A1)*. No outbound network calls, no telemetry. Follow the §10 milestones in order.

### 1. What changed from v1
| Area | v1 | v2 |
|---|---|---|
| Primary ingest | Pixel → USB → Mac → browser | Pixel → vault directly over Tailscale, from the phone browser |
| Mental model | Evidence locker | Shared ops gallery (Google Photos analog) |
| Edits | None | Destructive blur/annotate; original overwritten |
| Deletion | Soft-delete + custody log | Real delete, with a short safety trash (auto-empties) |
| Custody/manifests | Informal | Gone, except integrity hashes (dedupe + transfer verification) |
| RELIC tie-in | Attachment summary JSON | Photo-with-caption bundle RELIC renders inline |
| New | — | Production export → edit video elsewhere → re-import |

### 2. System topology
- **The ops phone** (Pixel / GrapheneOS / Vanadium) and **teammate Macs** reach `darkroom-server` (:8787, Tailscale-only) on the **vault host Mac**. It stores `~/vault/` (SQLite + encrypted blobs).
- **Out of band, never through the server:** case keys and device tokens, handed over in person or by Signal disappearing messages, from the key custodian.
- **The phone is a first-class client.** A teammate installs the Tailscale Android app, joins the team tailnet, bookmarks the vault page, and at end of night opens it and drops the day's media.
- **USB → Mac stays as the fallback**, for when there's no Tailscale connectivity or for very large video files.

Design rules:
- the server refuses to start off-Tailscale;
- zero crypto code in the server (CI-enforced grep);
- no public exposure of any kind;
- if Tailscale is down, the vault is unreachable, and that's accepted.

### 3. Component inventory
| Component | Runs on | Notes |
|---|---|---|
| darkroom-server | Vault host Mac | Node.js + Fastify + SQLite. Blob store, metadata, activity, trash sweeper. Zero content crypto. |
| darkroom-client | Every device | Responsive single-page app served from the host. Does ALL crypto, EXIF handling, blurring and zips. Mobile-tuned UI. |
| Pixel staging (fallback) | Field phone | USB-C → Mac folder → ingest via desktop browser. |
| Video editor (external) | Any teammate's machine | NOT built. Production export hands media to iMovie/CapCut; finished video re-imports through normal upload. |

### 4. Cryptography and face policy
**Key hierarchy:**
- passphrase → Argon2id → personal master key → local keyring;
- case keys arrive out of band and are canary-verified;
- each file gets its own key, and blobs are XChaCha20-Poly1305;
- wrapped file keys are stored server-side, so anyone holding the case key can decrypt that case's assets.

**Mutable assets:** every save of an edited asset generates a new file key and a new blob. The old blob is deleted *(A8: crypto-shredded)* after the new one is verified uploaded. No edit history, no versions.

**4.1 Face policy (resolved):**
- **Operative faces** are destroyed early and permanently, by blurring before upload ("Teammates in frame?") or as the first gallery edit.
- **Target faces** are never blurred in the vault: target identity is the intel. Every export path ships them intact.
- **Public or donor-facing videos:** target redaction happens in the external editor, per video.
- The blur tool has exactly one mode: destructive, for operatives. *(A6 adds victims/possible minors.)*

**4.2 Captions:** *(A3: encrypted.)*

### 5. Server API (bearer device-token auth, Tailscale-bound)
| Method | Route | Purpose |
|---|---|---|
| POST | `/api/devices/register` | Team lead registers a device; the token is returned once |
| GET / POST | `/api/cases` | List and create case shells *(A4: RELIC case UUIDs)* |
| GET | `/api/gallery?case=X` | Gallery feed metadata, newest first |
| POST | `/api/assets/hash-check` | Dedupe probe *(A2: HMAC)* |
| POST | `/api/assets/upload` | Streamed blob + wrapped key + metadata (chunked, resumable) |
| GET | `/api/assets/:id/blob`, `/keywrap` | Download encrypted blob / wrapped key |
| PATCH | `/api/assets/:id` | Update caption *(encrypted)*, notes, case assignment |
| POST | `/api/assets/:id/replace` | Destructive edit commit |
| DELETE | `/api/assets/:id` | Move to trash |
| POST | `/api/assets/:id/restore` | Undo from trash |
| GET | `/api/trash?case=X` | Trash view |
| GET | `/api/activity?case=X` | Activity feed |
| GET | `/api/export/relic-bundle?case=X&ids=…` | §7 *(A5)* |
| GET | `/api/export/production?case=X&ids=…` | §8 |

The trash sweeper wipes items older than 72 h *(A10)*.

### 6. Core flows
**6.1 End-of-night drop** (the critical path):
1. Unlock.
2. Tap ⊕ and multi-select (or use Camera).
3. Optional operative blur before encryption ("Teammates in frame?").
4. A Web Worker processes each file: keyed hash *(A2)* → dedupe → new file key → encrypt → upload in 512 KB chunks, resumable.
5. A live progress strip shows how far along the batch is.
6. Spot-check verification: re-download a sample, decrypt and verify.
7. **"SAFE TO CLEAR"** shows only when every file is verified acknowledged.
8. The activity feed updates.

Files that fail 3 retries are flagged, never counted as uploaded.

**6.2 Gallery:**
- per-case grid, newest first, month headers;
- lazy client-side decryption of thumbnails;
- "thumbs on Wi-Fi only" toggle;
- full-screen viewer with swipe, a caption editor, and actions;
- a "Tonight" badge for the last 24 h;
- no comments.

**6.3 Destructive blur:**
1. Draw rectangles.
2. Choose pixelate or black bar, and the strength.
3. The operative-only banner shows.
4. Full-resolution preview in a worker.
5. Point-of-no-return confirmation.
6. Re-encrypt with a new key → `/replace` → the old blob is wiped.
7. Activity entry.

No undo; edits bypass the trash.

**6.4 Deletion:** delete moves items to trash (restorable for 72 h); "delete immediately" skips the trash.

### 7. RELIC photo + caption bundle
*Replaced in detail by INTEROP.md §6–7 (A5).*

Select assets → "Send to RELIC" → the client renders derivatives: images resized to 1600 px, videos as a poster frame. This produces a bundle JSON plus files. RELIC imports it onto a case, re-sending updates the RELIC figure, and the bundle is the contract.

### 8. Production export and video re-import
1. Select → "Production export" → decrypted originals go to a dated folder.
2. Edit externally.
3. For public videos, blur targets in the editor *(and never show victims, A6)*.
4. Re-import the finished video via normal upload, tagged "produced".

### 9. Threat model (deltas)
**Unchanged:**
- a stolen host gets FileVault and encrypted blobs only;
- an exploited server yields ciphertext only;
- interception on the network is covered by WireGuard plus app-layer encryption;
- a seized teammate device has an Argon2id keyring, a panic lock and no plaintext at rest.

**New in v2:**
- operative identity exposure is controlled by blur timing;
- trash is a liability, so the window is kept short;
- phone theft mid-upload exposes only encrypted blobs, and revoking the device token cuts access.

Still descoped: court admissibility, nation-state endpoints, formal custody. *(Added in v2.1: the CSAM firewall, A7.)*

### 10. Milestones
See `docs/MILESTONES.md` (v2 milestones plus v2.1 gates).

### 11. Open decisions
- Production blur policy: resolved (§4.1).
- Caption tier: resolved (A3).
- Trash window: resolved (A10).
- **Host hardware: still open.** Recommendation: a dedicated stay-home Mac mini with FileVault, firmware password, auto-login off, a screen lock, a UPS, and an encrypted offline backup routine for `~/vault/`.

### 12. What DARKROOM refuses to become
- not a cloud service, multi-tenant or SaaS;
- not a video editor;
- not an archive;
- not a custody system;
- not a face-labeling system.

One door in (Tailscale), nothing inside but ciphertext.
