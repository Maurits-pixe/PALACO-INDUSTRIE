# PALACO INDUSTRIE v204 — Durable Forensic Audit Receipt Archive & Independent Historical Audit

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout, restoration, trust grant, or issuance.

## Durable forensic audit snapshots

`security/v204-durable-forensic-audit-archive.js` adds a **separate local SQLite evidence archive** to v203's dual-auditor signed audit receipt chain. Each snapshot stores the full signed v203 audit history alongside the fixed v202 forensic verification context and explicitly supplied historical trust anchors. It binds the original v199 recovery database file separately from the v204 audit database.

`bootstrap(externallyAuthenticatedGenesis)` requires an externally authenticated digest of the archive ID and refuses existing state. `append(evidence, externallyAuthenticatedPreviousHead)` verifies all v203 auditor receipts **and reruns the complete v202 forensic recovery chain** before opening a `BEGIN IMMEDIATE` SQLite transaction. After a compare-and-swap check of the independently authenticated previous archive digest, it atomically adds a domain-separated SHA-256 snapshot and advances the durable head. Failure rolls back.

All subsequent v204 snapshots must strictly extend the historical audit receipts without rewriting previous entries, changing archived auditor identities/keys, historical v201 witness attestations or external v199/v202 trust anchors. The underlying v203 audit receipt chain also cryptographically links each new receipt to the previous entry.

`audit(externallyAuthenticatedArchiveHead)` scans every durable v204 snapshot in a consistent SQLite read transaction. It checks SQLite integrity, full sequential archive continuity, SHA-256 integrity of original evidence bytes, strict historical signed-receipt extension, and **full re-execution of the v203 and v202 verification** against the existing source archive and all stored external anchor values. It compares its terminal hash to a separately authenticated final v204 digest. Its verdict is `INDEPENDENT_DURABLE_FORENSIC_AUDIT_ONLY` (evidence consistency, not authorization).

## Limits and conditions

- **Independent trust is indispensable.** A database's locally returned `head()`, persisted signing keys, stored source-archive hashes or saved audit endpoints are **not independently authenticated** merely because they are in SQLite. An operator must authenticate every key pin and final anchor via an external channel.
- v204 accepts fixed underlying forensic verification roots across the archived history. A newer v202 report for a different v199 archive state requires a separately authenticated new audit chain, not silent replacement of the prior archive.
- Two Ed25519 auditor keys do **not** establish two independently acting people, organizations or an externally confirmed delivery. No online transparency publication, distributed replication, external proof of publication, trusted timestamp validation or disaster-recovery drill is included.
- The prototype provides local SQLite WAL + `synchronous=FULL`; it is not immutable external storage and does not guarantee safety against attackers able to compromise both local database and the off-host anchors. Read-only SQL audit is not disk-level forensic zero-write acquisition.
- Evidence is limited to 4 MB per complete snapshot, using strictly parsed JSON objects. Malicious JS Proxy objects, monkey-patched Node internals and concurrent in-process mutation are beyond this prototype.
- The source v199 archive and v204 audit archive must be distinct files; the module never restores production data.

## Validation

```sh
node --test tests/v204-durable-forensic-audit-archive.test.js
npm test
```

19 targeted regressions cover anchored bootstrap, complete dual-auditor transactional storage, durable reopens, signed-history extension, anti-replay, stale and competing writers, failure rollback, forged or missing audit receipts, wrong external anchors, archive byte substitution, deleted or altered rows, and underlying source evidence tampering.

**GO-13 remains DRAFT / HOLD / DENY.**
