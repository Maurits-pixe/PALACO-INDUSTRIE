# PALACO INDUSTRIE — Independently Signed Audit Checkpoint Custody v6.3

**Security status: DRAFT / authorization DENY / GO-13 HOLD. No merge, public endpoint, production database migration, signature activation, deployment or release.**

## Cryptographic contract

`distribution/signed-audit-checkpoint-transfer-v6.3.js` defines separate domain-separated canonical bytes for an issuer Ed25519 audit-checkpoint handoff and a different recipient Ed25519 archival acknowledgement. Handoff binds namespace, complete v6.2 audit-chain checkpoint sequence and digest, previous externally archived checkpoint sequence and digest, two independent identities, nonce, issue/expiry times, and permanently non-authorizing purpose. The independent custodian acknowledges the exact handoff SHA-256 digest, nonce, namespace and recipient ID and signs the corresponding receipt. Both signatures must be valid under independently provisioned, non-revoked key roots, and the handoff must be valid at receipt time. The verifier does not possess private keys.

## Source and independent archive

`distribution/audit-checkpoint-custody-v6.3.js` implements an opt-in `createAuditCheckpointReceiver` that checks the dual-signed handoff and receipt, **re-verifies the entire original v6.2 source chain against the proposed signed checkpoint**, refuses source histories already ahead/behind the claimed checkpoint, then appends the complete signed evidence to the separately administered external custody register. No optimistic authorization or repair action is permitted. A failed external INSERT, RLS denial, replay or duplicate nonce returns `BLOCKED`.

`distribution/sql/audit-checkpoint-custody-v6.3.sql` creates an append-only external receipt archive. The complete handoff, both detached Ed25519 signatures and the recipient's complete signed receipt are retained in a single row. PostgreSQL serializes namespace insert operations with an advisory transaction lock and checks that each new external checkpoint binds the **previous stored checkpoint**, rejecting forks and disconnected history. Schema guards reject ordinary UPDATE, DELETE and TRUNCATE. The test writer role is limited to namespace-scoped SELECT/INSERT; privileged administrators can still reconstruct databases and bypass triggers.

`createAuditCustodyObserver` reads the **full stored external sequence**, cryptographically reverifies every sender and recipient signature, checks all predecessor checkpoint links, and requires matching an independently supplied `(sequence, digest)` pin. Missing receipts, altered signatures, misplaced steps, unavailable trusted keys, forked digests and rollback below the pin fail closed. The archive verifier is read-only. A preserved external receipt continues to prove prior historical custody if the original source is subsequently restored, but that never authorizes restoring, synchronizing or republishing primary data.

## Verification and CI

`tests/distribution-audit-checkpoint-custody-v6.3.test.js` contains six security test groups: genuine dual signatures, tampering/expiry/forgery, complete source check and replay denial, missing or revoked recipient, missing/tampered historical custody, and unavailable/rolled-back original audit source.

`tests/postgres-audit-checkpoint-custody-v6.3.test.js` provisions two disposable logical PostgreSQL 17 CI databases. It signs a live v6.2 two-event source checkpoint and recipient receipt, validates fail-closed behavior for a forged receipt, archives a legitimate receipt with a namespace-restricted external role, confirms historic signature reverification and duplicate rejection, rejects forbidden SQL mutations, then simulates an authorized CI-only privileged source schema restore. The signed external evidence survives while new handoffs fail source revalidation. Finally, a privileged wipe of the external custody table causes `BLOCKED` despite any surviving source or pinned reference.

## Remaining operational gaps

- **The two CI databases share a PostgreSQL server and administrator**. This demonstrates logical isolation and negative security behavior, not physical or organizationally independent production custody.
- A signed handoff and acknowledgment are supplied as test fixtures. There is no independent external signing service, recipient KMS/HSM, authenticated TLS admission endpoint, recipient identity ceremony, or production credential issuance. A valid Ed25519 receipt proves the configured key signed a statement, not that a human external custodian independently approved it.
- The origin audit log and independent custody writes occur on different databases without a distributed atomic transaction. A primary audit advance during receipt processing can trigger conservative HOLD; no automatic reconciliation is provided.
- The independently trusted minimum external custody checkpoint is currently provided by CI memory, not yet held by a separate protected witness. Compromise of both database and pin allows undetected substitution.
- This version checks full external history, capped at 10,000 receipts. Historical Ed25519 root rotation, effective-date revocation and long-term archival segmentation still require independently trusted governance.
- A process crash before durable receipt registration can leave an unacknowledged attempted handoff. This build detects absent receipts when audited but does not guarantee capture of every attempted transfer.

**Everything remains non-authorizing. No merge, installation, release, production deployment, public publication or change to `main`.**