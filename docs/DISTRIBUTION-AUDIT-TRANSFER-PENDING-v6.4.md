# PALACO INDUSTRIE — Durable Pending Audit Transfer and Receipt Deadline v6.4

**Draft PR #36 / authorization DENY / GO-13 HOLD. No production migration, deployment, release or merge.**

## Objective

Record an audit-checkpoint transfer **before** its independently signed external receipt exists. Detect absent, overdue, forged, orphaned, and contradictory receipt evidence. Never mistake a signed transfer request or an archived source alone for completed custody.

## Implementation

`distribution/sql/audit-transfer-pending-v6.4.sql` defines an append-only pre-transfer intent in its own logical datastore. Each row binds namespace, source audit sequence/digest, handoff SHA-256 digest, nonce, issued and due timestamps, complete signed handoff statement and sender Ed25519 signature. Unique namespace/sequence, nonce and handoff digest reject basic duplicate submissions; UPDATE/DELETE/TRUNCATE are denied by triggers. The due time must be within the signed handoff lifetime in the verification layer.

`distribution/audit-transfer-pending-v6.4.js` adds two non-authorizing adapters. `createPendingAuditTransferRecorder` independently verifies the sender Ed25519 signature, then re-verifies the complete v6.2 primary audit chain **before** accepting an immutable intent. It does not issue sender keys, generate acknowledgments or synchronize databases.

`createPendingAuditTransferInspector` loads the durable intent archive and the separate v6.3 external custody receipt history; it checks each signed intent, matches its original signed handoff and nonce to the recipient-signed receipt, verifies the independent recipient signature, enforces the receipt deadline, detects extra external receipts without a matching known intent, and checks the entire external custody lineage against an out-of-band pinned checkpoint. Any unacknowledged intent is `BLOCKED`, with the distinct findings `AUDIT_PENDING_RECEIPT_MISSING` and `AUDIT_PENDING_OVERDUE_RECEIPT`. All apparent completion is non-authorizing and requires real archived evidence.

## Tests

`tests/distribution-audit-transfer-pending-v6.4.test.js` adds six test groups covering durable intent, replay, missing and overdue receipt, legitimate signed receipt and independent custody root, forged or delayed receipt, orphan and unavailable custody, invalid source and aborted checks.

`tests/postgres-audit-transfer-pending-v6.4.test.js` provisions three disposable logical PostgreSQL 17 databases (primary audit, pending intent and external custody). It stores and verifies an intent through a namespace-scoped restricted DB writer, observes pre-deadline missing and post-deadline overdue receipt, writes the signed external acknowledgment, verifies independent custody, rejects replay and direct mutations, and simulates privileged removal of the external receipt. The still-preserved pending intent forces `AUDIT_PENDING_OVERDUE_RECEIPT`.

## Threat model and limitations

- The three CI databases are separate logical databases **on the same PostgreSQL server under one administrator**. Physical and administrative independence remains unproven. The independently pinned receipt high-watermark and signing roots are CI fixtures, not production infrastructure.
- A receipt's `receivedAtMs` is a **signed claim from the recipient**, not independently attested wall-clock time. A malicious custodian controlling its signing key could falsely backdate an acknowledgment. Trusted external timestamps and hardware-secured key custody are not implemented.
- Registering an intent in one database and a signed acknowledgment in another is not a distributed atomic transaction. Crashes before intent admission may still leave attempted transfers unrecorded; correctness requires admission ordering and durable operator review.
- No automatic resend, timeout recovery, replay of a request, key activation, release or suppression of HOLD is available. Every missing/overdue/invalid receipt is an explicit DENY/HOLD condition.
- A protected independent high-watermark for **pending intents themselves** is not yet implemented. An administrator who can destroy all pending rows and their independent evidence could conceal historical intents. Future work should add a separately signed pending-intent continuity witness and immutable deadline attestations.
- Full re-verification is currently bounded to 10,000 entries. Historical key rotation and revocation require an independently protected roster and temporal validity policy.

**This is a safe Draft prototype, not a production transfer scheduler. `main` remains unchanged; GO-13 remains HOLD.**