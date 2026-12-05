# DARKROOM

**A private, end-to-end-encrypted team gallery for field media.** Teammates drop the day's photos and videos from their phones; the whole team browses one shared gallery; operative faces are blurred for good; and selected media is sent to RELIC as photo-with-caption figures for law-enforcement tips.

**The server can never decrypt anything.** All encryption happens in each person's browser; the server stores only ciphertext, and it only listens on the team's private Tailscale network.

Companion to [RELIC](https://github.com/RELICproject-org/relic). The contract between the two tools is RELIC's [`docs/INTEROP.md`](https://github.com/RELICproject-org/relic/blob/main/docs/INTEROP.md).

> **Status:** Milestones 1–3 of 9 (server skeleton + network guard; client encryption engine; device registry and access tokens). **Not ready for real media.** See [`docs/SAFETY.md`](docs/SAFETY.md): no real field media until the safety gate (including legal review) is complete.

## Read first

- [`docs/SAFETY.md`](docs/SAFETY.md): CSAM rules, face policy, captions, the limits of deletion. **Required reading for every teammate.**
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md): the design (v2.1 = owner's v2 + agreed amendments).
- [`docs/MILESTONES.md`](docs/MILESTONES.md): the build plan and status.

## Running it (vault host Mac)

Needs Node.js 22.13+ (your Mac's Node 24 is fine) and Tailscale signed in to the team network.

```bash
npm install
```

```bash
npm start
```

It prints the private address to bookmark.

**Register devices (on the vault Mac):**

```bash
npm run device -- add "Lead laptop" --lead
```

```bash
npm run device -- add "Phone 2"
```

```bash
npm run device -- list
```

```bash
npm run device -- revoke <id>
```

Each new device's access token is printed **once**. Hand it over in person or by Signal disappearing message, and use neutral device names. The vault's data lives in `~/vault` (private to your user; override with `DARKROOM_DATA`). **If Tailscale isn't connected, it refuses to start; that's deliberate.** For development only, `DARKROOM_DEV_LOOPBACK=1 npm start` listens on 127.0.0.1, which no other device can reach.

## Tests

```bash
npm test
```

That runs the network guard, server basics, the encryption engine tests, and the "no crypto / no outbound network in the server" guard.

**On any device (especially the ops phone):** open `http://<vault address>:8787/selftest.html`. It runs the encryption engine there with made-up data and shows PASS/FAIL plus how long unlocking takes. Optional automated version: `node tools/browser-selftest.js` (needs Playwright).

## Conventions

AGPL-3.0. Commits as `relic-maintainer` (pseudonymous; never personal names or emails). No real media, case data or keys in the repository, issues or screenshots.
