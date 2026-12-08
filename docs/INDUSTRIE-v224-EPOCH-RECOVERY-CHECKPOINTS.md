# PALACO INDUSTRIE v224 — Epoch-Aware Recovery Checkpoint Issuance and Historical Signer Enforcement

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout or P.P. issue.

## New separately signed checkpoint ledger
- `security/v224-epoch-recovery-checkpoints.js` issues **new, separately stored v224 recovery checkpoint evidence** with the exact current authenticated v223 signer generation. Each checkpoint binds its revision, previous v224 checkpoint hash, v223 signed transition hash and new-generation attestation hash, that generation's unique recovery signer roster digest, previously signed v222 checkpoint head, full signed v221 recovery and v219 receipt evidence histories and the persistent v221 quarantine fingerprint.
- At least two **distinct Ed25519 witnesses from the correct v223 generation** sign the domain-separated checkpoint bytes. A former witness cannot sign under newer generation keys; every historic v224 signature is reverified against exactly the historic signer roster recorded and authenticated at that generation.
- One v224 checkpoint can be signed per generation, and generations must be contiguous. Signatures from an earlier generation may continue proving earlier v224 checkpoints, but never gain authority in later checkpoints. No reissue is permitted for an unchanged generation.
- Issuance requires pinned v223 and v222 heads, authenticated v223 transition and attestation replay, the original v222/v221/v219 proof chain and an exact independently supplied previous v224 checkpoint head. The v224 insert is a local SQLite `BEGIN IMMEDIATE` transaction after rechecking concurrent changes.
- Historical audits bind v224 receipts to all cryptographic predecessor hashes, original signer rosters, v222 anchor, v221 recovered proof chain, v219 signed receipt chain, and quarantine continuity. They reject altered historical generation signatures, deleted records, changed trust anchors, stale external pins and missing signed recovery evidence.
- All successful results remain evidence-only `authorization: DENY`; original v214 incident quarantine and v212 publication replay prohibition remain.

## Explicit constraints
- This is a **new v224 checkpoint evidence ledger**. It does not modify the legacy v222 issuance or audit format; old v222 checkpoints remain signed by the initial v222 roster and are always verified using that historic roster.
- Every v224 checkpoint currently binds the same latest v222 checkpoint anchor and its already verified v221/v219 evidence state. v222 audits require the latest state to be covered, so new v221 recoveries without an additional v222 checkpoint are not yet a complete cross-version progression protocol.
- Signing keys, trust sets and pinned latest heads remain caller supplied. Key separation and Ed25519 signatures do not by themselves prove remote operator independence, off-host signing-key custody, independently retained latest heads, external publication or physical durable storage.
- The module does not contact a network, replay a delivery, release quarantines, authorize an identity, merge a PR, or deploy any production infrastructure.

## Regression
```sh
node --test tests/v224-epoch-recovery-checkpoints.test.js
```
Only declare tests PASS after exact GitHub Actions validation on the final commit.
