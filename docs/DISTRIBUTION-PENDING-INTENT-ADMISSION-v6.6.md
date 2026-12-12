# PALACO INDUSTRIE — Per-Intent Independent Admission and Witness Succession v6.6

**Draft PR #36. `authorization=DENY`, `GO-13=HOLD`. No merge, production admission, public service, key activation, database migration or deployment.**

## New security boundary

`distribution/pending-intent-admission-v6.6.js` defines a domain-separated **Ed25519-signed receipt for each admitted durable v6.4 transfer intent**. The signed statement binds namespace, strict admission ordinal, original source intent sequence, hash of the complete immutable canonical v6.5 intent entry, cumulative v6.5 intent-chain digest, predecessor admission receipt digest, independent witness identity, observation time and permanent DENY/HOLD purpose. An additional domain-separated SHA-256 receipt digest binds the signed statement, witness key ID and Ed25519 signature bytes. The application does not hold a signing private key.

An opt-in restricted receipt writer verifies each externally signed witness receipt **before** database insertion. The independently administered `distribution/sql/pending-intent-admission-v6.6.sql` archive serializes namespace inserts, enforces genesis ordinal 1 and zero predecessor, exact contiguous ordinals, strictly ascending intent sequences and matching previous signed receipt digests. UNIQUE constraints reject same sequence and same receipt digest. UPDATE, DELETE and TRUNCATE are rejected. PostgreSQL enforces order, not Ed25519 signature validity.

`createPendingAdmissionContinuityVerifier()` independently reads **the complete list of original pending intents and the complete separate list of signed admission receipts**. Every intent must have exactly one corresponding admission receipt at the correct ordinal, with matching source sequence, canonical entry digest and cumulative chain digest. It verifies all original sender signatures and all admission witness Ed25519 signatures; validates the entire previous-receipt hash chain; rejects duplicates, gaps, mismatched counts, missing roots and untrusted signatures. The caller additionally provides an out-of-band pinned `(ordinal, receiptDigest)` checkpoint, recomputed at that historical position to detect fork or rollback. Success means cryptographic non-authorizing proof only; execution flags remain false.

## Evidence and tests

`tests/distribution-pending-intent-admission-v6.6.test.js` includes six security regression groups: complete per-intent admission, missing/extra/reordered receipts, forged signature/digest/predecessor/pin, recomputed history replacement, denied writer receipt and replay, and revoked/unavailable witness or aborted operation.

`tests/postgres-pending-intent-admission-v6.6.test.js` provisions two disposable logical PostgreSQL 17 databases. With a namespace-restricted SELECT+INSERT receipt writer, it tests denial of an out-of-order second receipt and forged signature; two correct signed admissions; replay and ordinary mutation denial; privileged restoration of the primary intent store to an older history; and removal of the separate admission witness archive. Each missing or inconsistent evidence path returns BLOCKED. CI runs the new PostgreSQL scenario alongside all existing v5/v6 security checks.

## Residual security limits

- **This does not yet make the original intent+admission operation atomic across separate databases**. A crash after the primary intent is committed but before the external receipt exists will cause HOLD. That is intentional; no automatic retry or reconciliation authority is granted.
- The external Ed25519 receipt proves an independently configured key signed an admitted intent, not that an independently controlled real-world service witnessed the intent at the claimed wall-clock time. Test keys and external pins are fixture-backed; real external KMS, trusted timestamping and organizational separation are not provisioned.
- Both logical CI databases run under the same PostgreSQL server/admin; physical isolation and cross-organization resistance to coordinated rollback are **not established**.
- A malicious primary service could conceal a submitted intent **before any durable admission or external observation**. Independent network admission, transactional outbox or pre-commit witness protocol is a separate future workstream.
- Only the newest archival state and one out-of-band historical receipt pin are verified; multiple independently pinned checkpoints and externally published gossip/consistency are required to prevent selective withheld views at scale.
- The verifier scans up to 10,000 entries; historical Ed25519 key rotation, trusted revocation effective dates and segmented audit proofs remain pending.

**All successful responses are non-authorizing. Never merge, synchronize, restore, install, publish or deploy without separate explicit GO-13 authorization.**