# PALACO INDUSTRIE v225 — Independent Recovery Checkpoint Publication & Durable Signed Receipt Continuity

**GO-13: DRAFT / HOLD / DENY.** No release, merge, external production publication or identity issue.

## Signed evidence protocol
- `security/v225-recovery-checkpoint-publications.js` validates independently Ed25519-signed receipt *claims* referencing a precise v224 recovery checkpoint register ID, revision, signer generation and SHA-256 digest, plus unique witness and publication identities.
- A positive evidence audit needs **two distinct independently signed receipt witnesses** for the most recent v224 checkpoint revision. Source verification keys must be distinct from all v223 recovery signer generations, v222 original signer keys, v219 receipt keys and the earlier v216/v217 checkpoint signers. Duplicate publication IDs or repeated receipts from the same witness for a revision are rejected.
- The verifier first audits the complete, externally pinned v224/v223/v222/v221/v219 evidence and quarantine lineage and then stores accepted signed receipts in a SHA-256-linked `v225_events` history with a receipt index.
- A valid signed *conflicting* v224 checkpoint hash or signer generation causes a `CONFLICT` event and persistent `v225_quarantine` in the same SQLite transaction. No later signed receipt is accepted after this conflict. The signed conflicting claim is never treated as authority to replace the original checkpoint.
- Every historical audit replays all receipt signatures, links, classifications, uniqueness and index bindings against a separately supplied v225 latest head. Deleting a receipt, altering its signature or removing quarantine fails closed. All results return `authorization: DENY`.

## Important boundaries
- **Offline receipt verification only:** v225 does not contact remote servers, publish checkpoint heads or prove independent witness storage. Signed claims attest to use of configured signing keys, not institutional independence or physical durability.
- External anchors for v225 and all inherited v224–v215 evidence must be separately authenticated and retained; a privileged SQLite writer with control over trust keys and anchors can defeat local anti-rollback.
- This module uses one caller-provided publication witness roster during historical replay. Future roster succession needs a separate authenticated historical trust protocol.
- v224 issues signed checkpoint records for the frozen v222 recovery reference; v225 does not admit new external incidents or release v214/v221 quarantines, v212 uncertain publications or GO-13 holds.
- No automatic network retry, P.P. issue, production deployment, merge or authorization.

## Verification
```sh
node --test tests/v225-recovery-checkpoint-publications.test.js
```
Only declare tests PASS after exact GitHub Actions validation on the final commit.
