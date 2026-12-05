# PALACO INDUSTRIE — Durable Admission Recovery Diagnostics v6.7

**DRAFT / authorization DENY / GO-13 HOLD. No merge, activation, production migration, deployment or public exposure.**

## Goal and mechanism

v6.7 adds **read-only crash-recovery diagnosis** to the v6.6 independently signed per-intent admission protocol. The source intent archive, the durable recovery ticket archive, and the separate Ed25519 witness archive are independent dependencies. A recovery ticket must be durably acknowledged before attempting an external witness admission, but this first version does **not** enforce cross-database atomicity.

`distribution/admission-recovery-v6.7.js` defines a domain-separated SHA-256 ticket committing to namespace, immutable admission ordinal, source intent sequence, canonical v6.6 entry digest, expected predecessor witness receipt digest, trusted creation time, and permanent DENY/HOLD. `createAdmissionRecoveryTicketWriter()` validates this contract and inserts through a supplied restricted SQL adapter; no mutate/retry/sign/repair action is exposed. It refuses unconfirmed writes.

`distribution/sql/admission-recovery-v6.7.sql` defines an append-only, namespace-scoped ordered recovery ticket register. Transactional PostgreSQL advisory locks serialize insertion; a strict genesis and contiguous ordinal chain are required, while UNIQUE constraints reject duplicate sequences and hashes. UPDATE, DELETE and TRUNCATE are denied. These triggers do not constitute protection against a database superuser.

`createAdmissionRecoveryInspector()` gathers and strictly compares **all three archives**. It checks every intent against its durable ticket and v6.6 canonical entry digest, verifies each original sender Ed25519 signature, and validates every present signed independent admission statement and its witness key. It recomputes the cumulative v6.5 intent-chain digests and the v6.6 receipt predecessor chain, compares previously trusted external ticket and witness receipt pins, and rejects missing, tampered, unordered or contradictory historical evidence.

The inspector has only two possible non-blocked diagnostic states, both permanently non-authorizing: `AWAITING_EXTERNAL_WITNESS` for an undelivered receipt, and `WITNESSED_PENDING_HUMAN_REVIEW` when every expected receipt is present and independently verified. **Neither state grants a repair, retry, commit, reconciliation, publish, synchronize or release capability.** When an independent pin claims a witness receipt exists but the current archive has lost it, inspection is BLOCKED, not silently downgraded to ordinary pending.

## CI evidence

`tests/distribution-admission-recovery-v6.7.test.js` covers six unit groups: interrupted admission before first receipt, interrupted admission after partial receipt, complete yet non-authorizing evidence, missing/mutated archived data, signer revocation and independent pin availability, plus restricted ticket writer behavior.

`tests/postgres-admission-recovery-v6.7.test.js` provisions three disposable logical PostgreSQL 17 databases and demonstrates: durable ticket admission, simulated application restart by closing and reopening database connections, surviving pending status without a witness, immutable ticket guards and replay denial, subsequent independent Ed25519 signed receipt with a **mandatory human-review result**, and explicit fail-closed behavior if the witness or ticket archive is dropped/recreated.

## Limits and required v6.8 hardening

- This is not a distributed transaction, transactional outbox, automatic recovery agent or durable completion acknowledgment. A crash before the recovery ticket write can still leave an intent without a ticket, which is `BLOCKED` upon full inspection.
- There is no `settled`, `retry`, `republish` or `reconcile` state transition. An operator must independently verify original intent, witness and external pins before any future explicit action.
- In CI all logical databases share a PostgreSQL server and administrator, and signer keys and external pins exist as test fixtures. Production independent custody, trust-root rotation, secure external witnesses and HSM-backed signatures remain unverified.
- Per-process restarts in the test close and reopen clients; they do not kill PostgreSQL itself. Existing separate repository CI tests cover other abrupt PostgreSQL restarts, but the v6.7 scenario tests application process interruption only.
- `AWAITING_EXTERNAL_WITNESS` is an evidence observation, not proof that the recipient never received a message. Recovery therefore never resends or assumes completion.
- Inspection loads at most 10,000 rows per archive. Durable external high-watermark pins and trusted infrastructure need operational provisioning.

**All paths preserve GO-13 HOLD and `authorization=DENY`. `main` untouched.**