# PALACO INDUSTRIE v228 — Independent Reconciliation Checkpoint Witnesses & Historical Conflict Attestation

**GO-13: DRAFT / HOLD / DENY.** No production release, merge, external witness publication or P.P. issue.

## New checkpoint attestations
- `security/v228-reconciliation-checkpoint-witnesses.js` creates a separately domain-separated and SHA-256 linked, two-signature v228 checkpoint ledger over authenticated v227 offline remote-recovery reconciliation. Each checkpoint binds the complete local v227 recovery sequence/head, the separate v227 signed conflict marker or a canonical no-conflict token, the v225 publication receipt sequence/head, the authenticated v224 generation-aware recovery checkpoint head and a canonical v228 signer roster digest.
- Each checkpoint requires **two distinct Ed25519 witnesses** over exact canonical checkpoint bytes. v228 witness keys must differ from v225 publication receipt witnesses and all earlier v219/v216/v217/v222/v223 signer generations. Duplicate identities, signature substitution or a single witness fail closed.
- The module re-audits complete v227 signed recovery evidence, including each v226 challenge-bound retrieval proof, v225 receipt signatures, recorded v225 event integrity and permanent local split-view quarantine before accepting a new signed checkpoint.
- Every append requires an externally authenticated exact v228 predecessor head and is committed with SQLite `BEGIN IMMEDIATE`, rechecking that no predecessor, evidence hash or signed conflict has changed.
- Historical verification rechecks each v228 Ed25519 quorum, v227 recovery head for the referenced sequence, the historical v225 receipt chain, monotonic sequence, retained conflict evidence and caller-supplied latest v228 head. Duplicate unchanged checkpoints and a removed historical conflict are denied.
- All successful results are evidence-only with `authorization: DENY`; no local incident quarantine, publication uncertainty or readback no-retry restriction is released.

## Known security boundaries
- Cryptographic witness separation is NOT proof of separately operated external organizations, off-host signing-key custody, independently retained latest head, remote durable receipt storage or real-world publication.
- v228 uses a single caller-supplied checkpoint witness roster across historical versions. Authenticated signer rotation for v228 checkpoints is not yet implemented.
- Privileged writers able to change SQLite and all caller-supplied pins can defeat a purely local anti-rollback mechanism; independently trusted, retained external checkpoint anchors remain a requirement.
- A v227 reconciliation insert and a v228 witness checkpoint are separate transactions. This module does not automatically retry, release conflicts, adjudicate receipt truth, issue identities or authorize deployments.
- v228 seals the existing v224 checkpoint revision anchor. Authenticated progression of new recovery evidence across fresh v222/v224 issuance remains a separate future integration.

## Test command
```sh
node --test tests/v228-reconciliation-checkpoint-witnesses.test.js
```
Only declare tests PASS after exact GitHub Actions validation on the final commit.
