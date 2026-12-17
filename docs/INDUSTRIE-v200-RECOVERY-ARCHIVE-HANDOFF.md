# PALACO INDUSTRIE v200 — Independent Recovery Archive Checkpoint & Dual-Recipient Evidence Handoff

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout, credential issuance or trust grants.

## Independent v199 archive checkpoint handoff

The module `security/v200-recovery-archive-checkpoint-handoff.js` validates a chain of externally anchored, independently signed Ed25519 checkpoints. Each signed checkpoint explicitly binds an exact v199 archive identity, archive sequence, v199 archive-chain head, previous v200 checkpoint hash, the underlying v197 recovery checkpoint tip and **both** independently signed v198 recipient receipt heads. The two witness signing keys are pinned independently, canonical and distinct; invalid witness signatures, reused keys, duplicate signers and checkpoint rollbacks fail closed.

The verifier `verifyArchiveHandoff(filename, archiveId, checkpoints, pins, externalCheckpointTip, externalArchiveHead)` opens the existing v199 SQLite file using a read-only database connection, checks SQLite integrity, and recomputes **every** archived v199 SHA-256 chain link and exact snapshot contents. It replays every historical v197 signed recovery publication and both v198 recipient receipt chains. It then verifies that each v200 signed checkpoint commits to exactly the v199 digest, historical recovery checkpoint endpoint and both recipient heads at the specified snapshot sequence. A terminal checkpoint must bind the current database head and the independently supplied final archive anchor. The read-only result is `EXTERNAL_DUAL_RECIPIENT_HANDOFF_ONLY`.

Genesis snapshots cannot claim previously unissued recipient proofs. The first accepted signed v200 checkpoint must attest to a real v199 archive snapshot. Missing databases are never created by this verifier.

## Explicit trust boundaries

- Caller-provided signing keys and **two independently authenticated final anchors** (v200 checkpoint terminal digest and v199 archive head) must be obtained by a separate trustworthy channel. Reading them from the same untrusted archive would not establish independence.
- Historical v197 and v198 trust roots and recipient key pins remain part of the stored evidence, with cryptographic verification but **not independent real-world proof** of their identity, organizational independence or receipt delivery.
- A signed checkpoint proves a key signed content. It does not prove that the recipients actually received, accepted or independently audited it, nor that any proof was published to a global network.
- The module is a read-only offline verifier. No distributed transparency service, network retrieval, production restore, external anchor publisher, independent organization registry, trusted timestamp verification, witness revocation or cross-host Byzantine consensus is implemented.
- As with v199, the local SQLite prototype is not a forensic zero-write disk acquisition tool; its WAL files and storage integrity require deployment-specific assurances. Physical power-loss tests and disaster-recovery rehearsals remain outstanding.
- The runtime assumes trusted strict JSON ingestion; hostile JS Proxies, monkey-patched Node builtins and concurrent mutation of input objects are not inside this prototype's assured threat model.
- A successful `EXTERNAL_DUAL_RECIPIENT_HANDOFF_ONLY` is a **forensic evidence classification**, not authorization to release GO-13.

## Validation

```sh
node --test tests/v200-recovery-archive-checkpoint-handoff.test.js
npm test
```

18 targeted tests cover valid independent dual-recipient handoff, archive terminal anchors, signed history consistency, forged witness signatures, stale and altered recipient heads, v197 terminal checkpoint substitution, duplicate witness keys, checkpoint forks, deleted/corrupted SQLite records, missing database, false genesis proofs, schema injection and accessor rejection.

**GO-13 remains DRAFT / HOLD / DENY.**
