# PALACO INDUSTRIE v199 — Durable Recovery Receipt Archive & Cross-Recipient Forensic Audit

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout, release decision, authority grant, or issuance.

## New local durable evidence archive

`security/v199-durable-recovery-receipt-archive.js` extends the standalone v198 independent recovery receipt verifier with a local SQLite-backed append-only-at-API-level snapshot archive.

Each archived snapshot contains a complete, cryptographically verified v198 recovery handoff: the v197 historical witness roster and signed publications, both independently pinned v198 recipient receipt histories, the caller-supplied historical trust root and separate final roster, checkpoint and recipient tip digests. Evidence JSON is bounded at 4 MB per snapshot.

The archive initializes only against a separately authenticated genesis digest for its exact archive ID. Each `append(evidence, externallyAuthenticatedPreviousHead)` validates v198 evidence, then uses a SQLite `BEGIN IMMEDIATE` transaction to compare the authenticated previous chain head with the durable head, check **strict extension** of all earlier signed checkpoint publications and both recipient receipt arrays, atomically insert a SHA-256-committed snapshot and advance the durable head by compare-and-swap. Any failed write is rolled back.

`audit(externallyAuthenticatedHead)` checks SQLite integrity, all snapshots and chain digests, independently supplied archive end digest, all archived v197 and v198 signatures, receipt continuity and strict historical snapshot extension. Its sole successful verdict is `EXTERNAL_RECOVERY_RECEIPT_AUDIT_ONLY`. The prototype does not restore or mutate production records.

## Security scope and limitations

- An externally authenticated head is **mandatory** for trustworthy anti-rollback and independent audit. A caller must **not** treat a head read from this same SQLite database as an independently authenticated trust anchor.
- The verifier validates recorded key signatures and separately supplied historical/publication/receipt anchors; it cannot establish that the independently pinned receiver keys belong to independent human reviewers or organizations.
- Snapshots are locally durable with SQLite WAL and `synchronous=FULL`, but physical power-loss experiments, cross-host replication, public transparency dissemination, immutable storage and disaster recovery drills are not implemented. Privileged filesystem attackers can rewrite data; they must not control the independent trust-anchor channel.
- v199 requires exactly the historical v197 witness roster and receiver key identities to remain unchanged between snapshots. A future rotated witness roster would require separately verified, append-only historical roster extension.
- The module revalidates v198 proof objects on every audit, but cannot independently attest actual network delivery or the UTC time of a signed receipt. It is an evidence verifier, not a transparency publisher.
- Inputs should be ingested through a strict trusted JSON parser. Hostile JS Proxy objects, monkey-patched Node runtime APIs and concurrent in-process mutation are beyond this prototype's assured runtime threat model.
- SQLite transactions and read-only SQL auditing are not equivalent to forensic zero-write disk acquisition. Journal/WAL sidecar behavior depends on deployment.

## Tests

```sh
node --test tests/v199-durable-recovery-receipt-archive.test.js
npm test
```

18 targeted tests cover genesis anchoring, transactional complete double-receipt archival, durable reopen, signed-history extension, anti-replay, stale and competing writers, failed-write rollback, corrupted or missing rows, forged hash-chain predecessors, recipient key substitution and archive-identity mismatch.

**GO-13 remains DRAFT / HOLD / DENY.**
