# PALACO INDUSTRIE — Durable Chained Proof Audit v6.2

**DRAFT / authorization DENY / GO-13 HOLD.** No merge, production data migration, public endpoint, installation or deployment.

## Improvements

`distribution/manifest-proof-gateway-v6.1.js` now invokes the configured audit sink for **concurrent BUSY rejections**, not only sequential requests. An audit failure returns `PROOF_GATEWAY_AUDIT_UNAVAILABLE`, never a successful proof. Concurrent BUSY rejection still does not enter the verifier or release a capability. The gateway remains process-local and replays/rate limits remain memory-only.

`distribution/sql/proof-audit-chain-v6.2.sql` adds a **separate append-only SHA-256 audit ledger**, distinct from the original v6.1 audit table. A trusted PostgreSQL `append_event` function serializes each namespace with an advisory transaction lock, determines the next strict sequence and SHA-256 predecessor, calculates a canonical domain-separated digest, and inserts the complete event within one database transaction. It includes BUSY, invalid and other blocked results, their request hash (not the raw proof), principal, timestamp and permanent DENY/HOLD. UPDATE, DELETE and TRUNCATE are rejected by triggers. This is not a production migration.

`distribution/proof-audit-chain-v6.2.js` exposes a restricted `createChainedAuditWriter` adapter and an **independent read-only `createChainedAuditVerifier`**. The verifier recomputes every SHA-256 link from the complete ordered archive (max 10,000 records) and compares it with a trusted `(sequence,digest)` checkpoint supplied from outside the audit database. Missing entries, insertion/reordering, tampering, truncated history, altered request status, unavailable roots or unavailable database all BLOCK. The database alone is not authoritative about its own past.

## Evidence and CI

`tests/distribution-proof-audit-chain-v6.2.test.js` contains six regression groups covering valid full-chain audit including BUSY, omission/reordering/modification, rollback and fake competing history, malformed/offline pins, restricted append writer and aborts.

`tests/postgres-proof-audit-chain-v6.2.test.js` provisions a disposable PostgreSQL 17 database and a namespace-restricted writer role. A deliberately stalled verifier creates a concurrent BUSY rejection which must be persisted before the first request completes. Two sequential chained audit records and immutable SQL controls are verified. Then a privileged schema drop/restore leaves only the first event; a separately held trusted pin for the second event forces `AUDIT_CHAIN_ROLLBACK_OR_FORK` and DENY/HOLD. GitHub Actions now requires this separate live integration test.

## Boundaries

- The trusted pin is a **CI-memory fixture**, not an authenticated independently hosted witness. Persistent external custody, signed pin transfer and key lifecycle remain required for a real deployment.
- The PostgreSQL role is restricted, but a database superuser can remove schemas/triggers; the cryptographic detection works only while the out-of-band pin cannot be rolled back with the archive.
- The gateway BUSY path now writes an audit before returning. However, a process crash before an audit reaches the database can still lose an unacknowledged request. End-to-end durable admission and distributed quota/replay controls are not yet built.
- The audit hash chain uses database-serialized, domain-separated SHA-256 rather than original signed events. Independent Ed25519-signed audit checkpoint custody is not yet integrated.
- Verification is capped at 10,000 events and operates over a full read-only audit snapshot, not a scalable proof-of-inclusion service. This module does not grant any proof or trust authority.
- No public HTTP endpoint, deployment, production role, key management, merge, repair or data distribution has been enabled.

**All execution flags remain false. Draft PR #36 retains DENY / GO-13 HOLD.**