# PALACO INDUSTRIE v219 — Independent Epoch Checkpoint Publication Receipts

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout or identity issuance.

## Evidence contract
- `security/v219-independent-epoch-publications.js` validates independently Ed25519-signed receipt *claims* referencing a v218 epoch-aware checkpoint and an exact register/revision/epoch/checkpoint SHA-256 digest and unique publication ID.
- Signatures are checked against caller-provided, separately pinned public witness keys. At least two distinct witness signatures for the latest v218 revision are required for an affirmative local evidence audit; the witness signing keys may **not** overlap with any historical v217/v216 checkpoint signers. Duplicate receipt IDs and second receipts by the same witness for a checkpoint revision are rejected.
- The module replays the **complete v214–v218 chain** against supplied latest v215, v216, v217 and v218 pins before accepting signed receipt evidence. A valid but conflicting signed claim (wrong v218 hash or epoch) is retained as a `CONFLICT` event in the same SQLite transaction that creates a persistent `v219_quarantine`. The current local checkpoint remains unchanged. No further receipt intake is allowed after quarantine.
- Every signed receipt or conflict becomes a SHA-256 linked durable v219 event. Historical audits recompute the full event chain, re-verify Ed25519 signatures, validate the receipt indexes against signed events, check quarantine consistency and compare with a **separately supplied v219 head anchor**. Missing receipts, deleted events, signer substitution or local evidence mutation fail closed.
- The original v209 and v214 quarantine, the v212 outbound non-replay journal and the v215-v218 checkpoint chain remain untouched. Every result returns `authorization: DENY`.

## Explicit limitations
- No actual independent remote witness service was contacted, published to or deployed. A signed receipt proves the configured key signed a particular checkpoint claim, **not** that an independent party persisted or published it.
- This module uses offline-supplied receipt packets; durable remote custody, independent key custody, network transport, freshness, key revocation distribution, gossip between external operators and trustworthy time require future integrations.
- Local SHA-256 event chains are tamper-evident **only relative to a genuine independent latest anchor**. Privileged SQLite writers may alter or delete records and can forge a consistent replacement if they also control all reference pins and witness keys.
- The v214 incident ledger currently allows a permanent singleton conflict and the v215 incident head remains fixed. v219 signs and tracks v218 checkpoints of this same frozen incident evidence, not newly admitted independent incidents.
- Receipt-key separation is **cryptographic key separation**, not proof of distinct real-world organizations or infrastructure. No production authorization, release, P.P. issue or external publication.

## Tests
```sh
node --test tests/v219-independent-epoch-publications.test.js
```
Only declare tests PASS after confirming the final GitHub Actions run on the exact commit.
