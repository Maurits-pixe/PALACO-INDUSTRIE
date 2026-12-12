# PALACO INDUSTRIE v182 — Durable Replay Claim (DRAFT)

**GO-13: DRAFT / HOLD / DENY.** Not authorized for release, integration, or external execution.

## Contract

`security/v182-durable-replay-claim.js` extends the standalone v181 continuity check with an **exclusive local predecessor claim**. The caller supplies a trusted, previously existing absolute directory and a separately authenticated previous snapshot digest. `claimHandoff(dir, previous, current, anchor)` first runs `verifyHandoff`. It then creates `v182-<previous digest>.claim` with `O_CREAT | O_EXCL | O_NOFOLLOW` (where available), writes a bounded JSON record, calls `fsync` on the claim and parent directory, and returns `LOCAL_CLAIM_ONLY`. Competing writers presenting the same predecessor cannot both create the same local filename on a supported filesystem. An incomplete claim is deliberately **not** cleaned up or retried automatically: uncertain outcome is DENY.

`readClaim(dir, predecessorDigest)` allows inspection; it rejects malformed content and symbolic links. Claim records must never be treated as signature-bearing identity evidence.

## Verified assumptions and limits

- This is a **local filesystem prototype** requiring an existing stable, trusted directory, protected against untrusted modification and deletion. It is not a distributed consensus protocol; O_EXCL and fsync guarantees depend on the filesystem/platform. It cannot protect against an attacker able to delete/replace claim files or control parent directories.
- Existing ancestor directory symlinks, mount substitution, hard links and a concurrent attacker modifying the directory remain outside this prototype's validated threat model. The directory must be configured/protected by the deployment operator.
- On-disk corruption, partial writes and fsync failures may strand a claim; there is **no automatic recovery**. Investigation needs independent evidence and explicit governance approval.
- Local claim exclusivity does **not** implement atomic commit with a database, transaction ledger, downstream side effects or cross-host state. It is an irreversible reservation without automatic rollback. Never use successful return as permission to execute a transfer.
- The authenticated trust anchor, signer signatures, key status, receipt authorization and trusted snapshot history are external mandatory gates. v181 itself is only a digest continuity validator.
- The real v180 implementation baseline has not yet been identified in this repository. No v180 integration is claimed.

## Checks

```sh
node --test tests/v182-durable-replay-claim.test.js
npm test
```

15 new positive/negative cases include restart-style reopening, identical replay, conflicting successors, partial files, symlinks, invalid input, unauthorized anchors, and independent multi-process contention. CI result must be observed before any PASS claim.

## Future integration gate

To claim full atomic handoff, migrate the replay key and actual handoff state into one durable transactional database constraint/commit; prove crash recovery, concurrency, receipt signature verification, version/root authentication and database isolation. Retain DRAFT/HOLD/DENY until an authorized review.
