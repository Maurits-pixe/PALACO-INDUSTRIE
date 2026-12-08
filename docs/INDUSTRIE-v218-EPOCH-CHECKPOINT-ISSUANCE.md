# PALACO INDUSTRIE v218 — Epoch-Aware Incident Checkpoint Issuance

**GO-13: DRAFT / HOLD / DENY.** No production deployment, merge or P.P. issue.

## New checkpoint issuance
- `security/v218-epoch-checkpoint-issuance.js` issues **new, separately recorded v218 incident checkpoint proofs** under the current v217 witness generation. Each checkpoint commits to the already-audited v215 incident checkpoint revision/hash, active v217 epoch digest, historical roster fingerprint, predecessor v218 hash, monotonically increasing v218 revision and explicit DENY authorization.
- A minimum of two *distinct current-epoch Ed25519 witnesses* sign the exact domain-separated v218 checkpoint bytes. Expired generations, duplicate signers and wrong roster keys do not validate. Issuance uses SQLite `BEGIN IMMEDIATE` and an explicitly supplied previous v218 checkpoint pin. To avoid ambiguous reissuance, each epoch can issue **at most one** v218 checkpoint in this increment.
- Historical audit replays every v218 checkpoint using **the signer roster stored and cryptographically verified for its exact v217 epoch**, independently re-verifies the full v217 trust chain, the v216 initial four-signer handover, v215 checkpoint chain and v214 signed incident evidence, and requires a separately supplied latest v218 revision/hash. Rollbacks, signature tampering, altered incident anchors and invalid epoch lineage are denied.
- Existing split-view quarantine remains intact, remote publication remains non-replaying and all results preserve `authorization: DENY`.

## Important scope constraints
- This is a new **v218 epoch-aware checkpoint evidence ledger**. It does **not** rewrite or append to the legacy v215 incident checkpoint table, and it does not claim that v215 itself has an epoch-specific format.
- Every v218 checkpoint in this release binds the **same frozen v215 incident head**, because the v214 singleton quarantine currently blocks new incident intake and v217 freezes its v215 anchor. A future release must support safely extending the incident stream and signing genuinely new incident heads before claiming incident progression.
- This module does not publish checkpoints to independent third parties, obtain fresh remote witness attestations, or enforce secure signing-key custody. Caller-provided external pins must be independently authenticated and stored off-host. Privileged SQLite operators can still alter the local archive unless independently pinned.
- The ledger prevents reuse of an old key as a *current* signer while preserving its historical evidence-verification role. Key revocation distribution, trusted time and physical remote durability remain unresolved.

## Verification
```sh
node --test tests/v218-epoch-checkpoint-issuance.test.js
```
Only declare tests PASS after exact GitHub Actions validation on the final commit.
