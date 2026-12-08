# PALACO INDUSTRIE v231 — Independent Reconciliation Checkpoint Publication Receipts

**GO-13: DRAFT / HOLD / DENY.** No release, merge, production rollout or identity issuance.

## New offline signed receipt protocol
- `security/v231-reconciliation-checkpoint-publications.js` validates caller-provided, independently Ed25519-signed receipt *claims* referencing exact v230 epoch reconciliation checkpoint register, revision, generation and SHA-256 checkpoint hash, together with a unique publication ID and witness identity.
- A positive historical verification needs **two distinct independent receipt witness signatures** for the most recent signed v230 checkpoint. Original v225 publication keys, v228/v229 reconciliation signer keys and earlier v219/v216/v217/v222/v223 signer roles are cryptographically separated from v231 receipt keys. Duplicate receipt IDs or reuse of the same witness on the same checkpoint are rejected.
- The verifier first audits the complete, externally pinned v230/v229/v228/v227/v226/v225/v224 and earlier signed evidence history. Each accepted receipt is inserted into a domain-separated SHA-256 linked `v231_events` history with an exact one-to-one receipt index, in a SQLite `BEGIN IMMEDIATE` transaction.
- A **validly signed contradictory v230 checkpoint hash or signer generation** is recorded as `CONFLICT` with permanent `v231_quarantine` in the same SQLite transaction. Conflicts do not overwrite the original checkpoint, do not release existing quarantine and block all later receipt submissions.
- Historical audits reverify every detached Ed25519 receipt signature, event predecessor hash, receipt index integrity, uniqueness of publication and witness/revision combinations, quarantine classifications, latest v230 references and the independently supplied final v231 head. All outcomes retain `authorization: DENY`.

## Important limitations
- Signed receipt claims are supplied **offline**. This does not publish to any external witness service or establish independently operated remote servers, trusted time, custody of signing hardware or physically durable off-host receipt storage.
- The implementation uses one static caller-provided v231 public-key roster across historical receipts. Rotating that roster requires a separate, signed historical trust-generation protocol.
- Authenticated external latest-head custody is required to detect privileged SQLite rollbacks. Local hashes and locally controlled pins alone are not a physical anti-rollback guarantee.
- This module uses the separate generation-specific v230 checkpoint ledger and does not change the existing v228 issuance format, permit publication retries, adjudicate conflicting testimony or remove original incident/conflict quarantines.
- No P.P. issue, production deployment, merge or authorization.

## Verification
```sh
node --test tests/v231-reconciliation-checkpoint-publications.test.js
```
Only declare tests PASS after GitHub Actions validation on the exact final commit.
