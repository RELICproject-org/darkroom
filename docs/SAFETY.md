# DARKROOM safety rules

These rules come before features. Some are enforced by the software; the rest by training. **No real field media goes into DARKROOM until Gate S in `MILESTONES.md` is complete.**

## 1. Child sexual abuse material (CSAM): never capture, never upload

- **Never photograph, screenshot, download or upload** anything you suspect is child sexual abuse material, including to "preserve" it. Possessing it is a serious crime for everyone, including NGOs, and encryption doesn't change that. A shared vault would put the whole team in possession.
- **Instead:** write down *where* you saw it (the URL, site, account name, time) as text in RELIC, and report it to the **NCMEC CyberTipline** (US: report.cybertip.org, 1-800-843-5678) or your country's equivalent hotline. Tell your coordinator.
- **If it ever reaches DARKROOM by accident:** use **Report & remove**. It deletes immediately (no trash), records only that a removal happened (never the content), and is excluded from every export. Then report as above.
- The software will include a client-side check point for known-CSAM hash lists. Access to those lists requires partnerships (e.g. with NCMEC); it will be enabled only if that access is obtained.
- **Legal review:** before team media goes live, a lawyer experienced in this area reviews this policy and the app's handling.

## 2. Faces: who gets blurred, and when

| Who | In the vault | Exports to law enforcement / RELIC | Public or donor videos |
|---|---|---|---|
| **Operatives** (our people) | **Blurred before upload** ("Teammates in frame?"), or as the first edit. Destroyed for good. | Already gone | Already gone |
| **Targets** | Never blurred: their identity is the intel | Intact | Blurred in the video editor |
| **Victims / possible minors** | Not blurred (law enforcement may need them), but the item is marked **Classified** | Intact for law enforcement; imported into RELIC's Classified tier | **Never shown** |

The software never stores *who* a face belongs to. The distinction lives in *when* you blur and in the Classified flag.

## 3. Captions

Captions are encrypted, but keep them operational ("Front door, Thursday 21:40"), not personal. No names of victims or operatives.

## 4. What "deleted" and "blurred" really mean

On the DARKROOM server, a blurred or deleted original can't be recovered: its key is destroyed. But **copies made earlier are out of DARKROOM's reach**:
- production exports already on someone's disk;
- RELIC bundles already imported;
- a teammate's open viewer.

That's why operative blurring happens at drop time.

## 5. Devices and network

- Use neutral device names on Tailscale; no real names or "ops-phone".
- Lock your phone and computer.
- Report a lost device to the key custodian immediately, so its access token can be revoked.
