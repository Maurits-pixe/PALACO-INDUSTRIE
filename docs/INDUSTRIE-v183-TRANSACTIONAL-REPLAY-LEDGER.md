# PALACO INDUSTRIE v183 — Transactional Replay Ledger & Recovery Contract

**Status: GO-13 DRAFT / HOLD / DENY.** Not authorized for release, integration or production.

## Design

`security/v183-transactional-replay-ledger.js` introduces a standalone local SQLite prototype using Node 24 `node:sqlite`. The prototype preserves the v181 cryptographic digest-continuity verification and performs **receipt insertion and head-checkpoint advancement in the same SQLite transaction**:

1. Independently validate the v181 previous/current snapshot pair against the caller's externally authenticated anchor.
2. Start `BEGIN IMMEDIATE` to acquire the SQLite writer lock.
3. Compare the committed head against all fields of the supplied predecessor; deny a stale or divergent head.
4. Insert an exclusive predecessor receipt (unique predecessor and successor digests and sequence).
5. Update the singleton checkpoint conditionally on predecessor digest and sequence.
6. Commit both updates together; on any error roll back both.

`bootstrap(initial, authenticatedAnchor)` is one-time-only and requires a separately authenticated digest **supplied by the caller**. This API never authenticates the anchor itself. `head()` and `receipt(digest)` provide read-only snapshots, while `commit()` returns `ATOMIC_LOCAL_COMMIT_ONLY`.

SQLite is configured with WAL, `synchronous=FULL`, foreign keys and a bounded busy timeout. The database is located at an existing trusted absolute directory. This is a local durable atomic state transition, not a distributed transaction.

## Recovery contract

On interruption, reopen the database and independently authenticate the expected head before accepting new operations. SQLite's transaction recovery should leave either both receipt and checkpoint advanced or neither. If journal files, physical database state, trust anchors or receipt history conflict, **DENY** and quarantine for operator review. Never infer authorization from a local receipt alone; never reset or delete evidence automatically.

**Security limitations:** the prototype requires private trusted on-disk directories and storage integrity. Filesystem replacement, malicious database alteration, network filesystem inconsistencies, cross-host consensus, signer verification, revocation, checkpoint-root authenticity and real v180 lineage are not proven here. SQLite transaction atomicity does not make downstream network calls or external database updates atomic. Concurrency tests exercise two handles and uniqueness; cross-process fault injection and power-loss recovery are still required before production qualification.

## Validation

```sh
node --test tests/v183-transactional-replay-ledger.test.js
npm test
```

14 v183 regressions cover bootstrap, duplicate claims, divergent successors, bad anchors, tampered roots, restart reopen, two DB handles, rollback and uniqueness. All previous v181/v182 tests must also pass. Results should be read from GitHub Actions for the exact final commit.

**No merge; no production deployment; GO-13 remains HOLD/DENY.**
