# PALACO INDUSTRIE v230 — Epoch-Aware Reconciliation Checkpoint Issuance & Historical Signer Enforcement

**GO-13: DRAFT / HOLD / DENY.** No production release, merge, quarantine release or P.P. issue.

## New generation-specific checkpoint ledger
- `security/v230-epoch-reconciliation-checkpoints.js` issues new, separately SHA-256 linked **v230 reconciliation checkpoints** signed by the active authenticated **v229 witness generation**. The pre-existing v228 checkpoint format is not rewritten or retroactively re-signed.
- Every v230 checkpoint cryptographically binds its register/revision/predecessor, the exact signed v229 transition and incoming generation-attestation hashes, the original v228 checkpoint revision and head, and the complete v227 signed reconciliation sequence/hash and v225 signed publication receipt sequence/hash, plus the persistent signed conflict digest.
- The issuance requires **two distinct Ed25519 signatures from the active v229 generation**. Old witness keys, a duplicate signer, a forged signature or mismatched generation fail closed. Every historical v230 checkpoint is verified using the matching **historical** v229 generation roster.
- Only one v230 checkpoint may be issued per generation, and generations must proceed in order. **Retroactive issuance under a retired generation is denied.** A legitimately new witness generation may reattest unchanged underlying v227 evidence because the independently signed new generation transition is itself fresh cryptographic evidence.
- Candidate construction and historical audit reverify all v229 handovers and their original attestation signatures, every referenced v228/v227/v226/v225 checkpoint and source evidence, and caller-supplied latest v229/v228 pins. Checkpoint writes use SQLite `BEGIN IMMEDIATE` and recheck the checkpoint predecessor, v229 generation, conflict digest and v227 evidence immediately before storage.
- Historical audits verify the exact original signer generation, signatures, hash-link continuity, monotonic reconciliation/publication history, persistent conflict state and independently retained latest v230 head. Every successful result is evidence-only: `authorization: DENY`.

## Important limitations
- v230 maintains a **separate ledger** with epoch-aware witness signatures. It does **not** make the older v228 checkpoint format accept new keys and cannot rewrite or replace already issued v228 checkpoints.
- The underlying latest v228 checkpoint reference is fixed while v229 successor generations reattest the same signed v227/receipt history. A protocol for safely accepting newly arrived recovery events after subsequent v228 references, with historical per-checkpoint v228 pins, remains a separate integration.
- All signing keys, trust sets and latest checkpoint head anchors are caller supplied. Key distinction alone cannot demonstrate independent institutions, secure off-host key custody or real-world remote durability.
- Independent authenticated external latest heads are essential for rollback resistance against a privileged SQLite writer. No production external witness or protected timestamping is deployed.
- Existing v212 uncertainty and v214/v221/v225/v227 conflict quarantines stay intact; no remote retry, identity issuance, conflict adjudication, authorization, merge or deployment occurs.

## Regression
```sh
node --test tests/v230-epoch-reconciliation-checkpoints.test.js
```

Only declare tests PASS after exact GitHub Actions validation on the final commit.
