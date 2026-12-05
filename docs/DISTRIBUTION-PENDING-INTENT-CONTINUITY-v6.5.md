# PALACO INDUSTRIE — Independently Signed Pending-Intent Continuity v6.5

**Status: DRAFT / authorization DENY / GO-13 HOLD. No merge, production migration, release, key activation, installation or deployment.**

## Design

`distribution/pending-intent-continuity-v6.5.js` provides a read-only verification boundary for the **entire historical v6.4 pending-intent register**. Each intent is normalized to domain-separated bytes committing to namespace, ordered source sequence, audit digest, signed handoff digest, unique nonce, issue/deadline timestamps and sender Ed25519 key/signature. Entries form a SHA-256 predecessor chain, and each original sender signature is checked independently against a trusted historical sender root. The verifier blocks missing, reordered, altered or invalidly signed intents.

The second witness stores an Ed25519-signed checkpoint specifying the namespace, checkpoint number, **complete intent count**, last source sequence, calculated pending-intent chain digest, independent witness identity and observation time. A separate trust-root provider verifies the witness Ed25519 signature. A further **out-of-band pinned historical prefix** `(count, source sequence, digest)` is recomputed on every check; even a colluding reconstruction of newer witness data fails if it alters a previously pinned prefix. Every result is non-authorizing, with `DENY / GO-13 HOLD` and all action flags false.

`distribution/sql/pending-intent-witness-v6.5.sql` is a Draft append-only checkpoint ledger intended for a separately administered database. PostgreSQL serializes namespace inserts, enforces increasing checkpoint numbers, count and last-sequence values, and rejects UPDATE, DELETE and TRUNCATE. The DB schema does not cryptographically verify signatures; only the independent application verifier does. The signer itself, its private key, and production key management are absent.

## Evidence

`tests/distribution-pending-intent-continuity-v6.5.test.js` exercises six negative/positive groups: valid signed history, privileged truncation/reordering, recomputed fork against a pinned historical prefix, forged/revoked Ed25519 roots, missing witness/pin, and aborted or malformed evidence.

`tests/postgres-pending-intent-continuity-v6.5.test.js` creates two disposable logical PostgreSQL 17 databases, stores two sender-signed historical pending intents, signs the full checkpoint with a distinct witness key, verifies the out-of-band prefix, and simulates privileged source schema reconstruction containing only the oldest intent. The independently signed witness survives and explicitly rejects the rollback. Tests also reject ordinary archive mutation and loss of the separate witness.

## Security limits

- CI databases share the same PostgreSQL server/admin: this does not prove physical or operational independence. The witness root and historical pin are CI-memory fixtures, not an independently retained production HSM/PKI/attestation mechanism.
- This verifier checks all recorded historical intents. It cannot prove that a new intent was never omitted **before the first observed witness checkpoint**. A real system needs independent admission receipts, externally signed publication, and durable checkpoint issuance after each successful intent admission.
- This version verifies only the latest stored witness checkpoint plus the separately pinned historical prefix. It does not validate the full historical **witness checkpoint succession** or enforce real-time witnessing.
- No trusted hardware clock is used; a timestamp is an attested claim. A compromised signer or witness and its out-of-band pin can falsify an apparently complete history.
- The read-only verifier permits only up to 10,000 intents in one scan; future segmentation and independent consistency proofs are required before scale-out.
- This module does not change v6.4 custody receipt checking, grant permission to archive/restore automatically, or authorize PALACO identity, world/citadel distribution or releases.

**All safety and authorization flags remain `DENY / GO-13 HOLD`. `main` remains unmodified.**