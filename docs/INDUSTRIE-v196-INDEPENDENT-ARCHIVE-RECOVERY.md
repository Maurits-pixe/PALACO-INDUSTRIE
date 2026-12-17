# PALACO INDUSTRIE v196 — Independent Archive Checkpoint Succession & External Recovery Proof

**GO-13: DRAFT / HOLD / DENY.** No production deployment, merge, issuer authority, trust grants or access policy change.

## Independent archive checkpoint witnesses

`security/v196-archive-checkpoint-recovery.js` validates an externally anchored, domain-separated sequence of **two independently signed Ed25519 archive checkpoints**. Each checkpoint commits to an exact archive identity, v195 snapshot sequence, v195 archive digest and previous v196 checkpoint digest. The final v196 checkpoint digest must match the independently authenticated external checkpoint anchor. Signer public keys are supplied by the verifier's independent trust channel; repeated, untrusted or duplicated witness keys/signatures are denied.

## Independent recovered archive verification

`verifyRecoveredArchive(filename, archiveId, checkpoints, pins, externalCheckpointTip, externalArchiveHead)` opens an existing SQLite file with a read-only database connection. It verifies all of the following before returning an evidence-only verdict:

1. All v196 checkpoint signatures and continuous predecessor links, with an independent terminal anchor.
2. SQLite integrity, strict v195 archive head identity, full snapshot count, original archived bytes, SHA-256 archive chain and exact v195 sequence.
3. **Every v194 Ed25519 receiver receipt and v193 historical checkpoint publication** from every persisted snapshot using their recorded verifier-supplied historical trust metadata.
4. Historical publication and receiver-receipt prefix continuity across successive stored v195 snapshots.
5. Every v196 signed checkpoint against the **exact v195 archive digest at that checkpoint sequence**.
6. Mandatory signed terminal checkpoint matching the latest recovered archive head, which must also equal the independently authenticated archive head.

The only success result is `EXTERNAL_RECOVERY_ARCHIVE_MATCH_ONLY`. It is not approval for recovery into production; the verifier does not mutate or restore state.

`detectRecoverySplitView` independently validates both complete signed checkpoint histories against separately authenticated final tips. Two different v195 archive digests at a shared archive sequence produce `RECOVERY_SPLIT_VIEW_DETECTED`.

## Threat model boundaries

- External trust anchors must be obtained and authenticated **independently** of the received database and evidence. The archived v193/v194 signer keys remain historical recorded assertions, not a fully independent proof of human/organizational authorization.
- The verifier uses pinned long-lived v196 checkpoint witness keys; witness rotation, revocation history and independently published checkpoint transparency are not implemented. Signature timestamps are not independently validated.
- Two distinct Ed25519 keys do not guarantee independent owners or absence of collusion.
- A malicious actor who can rewrite a database **and its independently authenticated external anchors** can evade local verification. This code offers no replicated Byzantine consensus or network gossip.
- SQLite read-only transactions are not equivalent to a forensic zero-write filesystem acquisition; journal and WAL behavior depend on the environment.
- All inputs must be ingested through a strict trusted JSON parser. Hostile JS Proxy objects, process-global monkey patches, memory corruption and concurrent mutation of input objects fall outside this prototype's assured runtime integrity.
- A `PASS` means cryptographic and structural evidence match only. No merge, production rollout or authorization change is permitted.

## Validation

```sh
node --test tests/v196-archive-checkpoint-recovery.test.js
npm test
```

17 targeted regressions cover authenticated archive checkpoint genesis, two-snapshot restart, full signed receiver verification, stale head rejection, missing final checkpoint, forged checkpoint digests, witness key and signature substitution, fork/rollback, truncated history, archive byte corruption, missing database, independently anchored split views and accessor rejection.

**GO-13 remains DRAFT / HOLD / DENY.**
