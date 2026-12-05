# PALACO INDUSTRIE v184 — Crash-Recovery Evidence & Transaction Integrity Audit

**GO-13: DRAFT / HOLD / DENY.** Independent local audit prototype; no authority, deployment or merge.

## Contract

`security/v184-recovery-integrity-audit.js` exposes `auditRecovery(filename, anchors)` where `anchors` must contain exactly `initialDigest`, `initialSequence`, and `expectedHeadDigest`. All three MUST originate from independent authenticated evidence; v184 does not establish their authenticity.

The audit opens the existing SQLite database in read-only mode and uses one snapshot transaction to:
1. Run SQLite `PRAGMA integrity_check` and demand the sole response `ok`.
2. Require exactly one singleton checkpoint and reverify its v181 domain-separated SHA-256 digest.
3. Require the checkpoint digest to match the externally authenticated expected head.
4. Traverse **every** v183 receipt in sequence order. Require the v183 domain, monotonically consecutive sequence numbers, predecessor-to-successor linkage, and no duplicates.
5. Require the last receipt digest/sequence to match the checkpoint, including the checkpoint's final predecessor. With zero receipts, demand the initial checkpoint digest.
6. Return `LOGICAL_RECOVERY_AUDIT_ONLY` or fail closed. No automatic repair, erasure or replay.

## Evidence limits

v183 receipts hold only predecessor and successor digests and sequences: **intermediate state/evidence roots cannot be independently rehashed from this format**. The audit proves logical receipt continuity only, assuming anchors are independently trusted and DB contents are not replaced maliciously. It is not a cryptographic signature audit, external root provenance proof, release authorization or independent recovery certificate.

SQLite integrity checks do not prove semantic trustworthiness; malicious but consistent history remains possible without external signed anchors. In WAL mode a read-only open may require pre-existing WAL/SHM support and runtime coordination. Concurrent writers, abrupt process termination, disk corruption, real power-loss recovery, copied databases with missing WAL files, and multi-host consistency need dedicated fault-injection verification and operator procedures before production qualification. A read-only SQLite connection does not issue application SQL mutations; SQLite may still manage filesystem sidecars depending on platform/configuration.

## Verification

```sh
node --test tests/v184-recovery-integrity-audit.test.js
npm test
```

16 new tests include clean genesis, multiple receipts, incorrect anchors, incomplete/forked histories, manually changed checkpoint values, duplicate constraints, malformed anchor, and read-only no-append behavior.

**No merge; no production deployment; GO-13 remains HOLD/DENY.**
