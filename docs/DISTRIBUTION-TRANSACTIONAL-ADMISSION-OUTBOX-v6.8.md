# PALACO INDUSTRIE — Transactional Admission Outbox v6.8

**Draft PR #36. Mandatory authorization DENY / GO-13 HOLD. No merge, production migration, release, installation, remote send, or deployment.**

## Scope of atomicity

`distribution/sql/admission-outbox-v6.8.sql` creates an append-only outbox **in the same PostgreSQL database as** `palaco_audit_transfer_pending.intents`. A restricted `SECURITY DEFINER` admission function performs both writes in one PostgreSQL transaction: the original full signed intent and its cryptographically linked recovery ticket outbox row. If either SQL operation fails, PostgreSQL aborts both. The outbox has a foreign key to the original intent, strict per-namespace ordinal guards, unique sequence and ticket digest, transaction-level advisory lock, and hard UPDATE/DELETE/TRUNCATE denial. The runtime role should only receive EXECUTE on this function, not direct INSERT or DELETE privileges on either table.

`distribution/transactional-admission-outbox-v6.8.js` exposes a bounded writer that validates the original v6.3 canonical sender-signed handoff with independent Ed25519 root, verifies the namespace, nonce, deadline and signed digest, computes the v6.6 immutable intent-entry digest and v6.7 recovery ticket hash, then invokes precisely **one** atomic SQL function. It never signs a new witness receipt, issues network requests, retries the transaction, or grants any authority. Invalid signatures and inputs cause no database call.

The independent read-only inspector projects actual outbox rows as immutable v6.7 recovery-ticket evidence. It uses the existing cryptographically verified v6.7 audit/admission-recovery inspector to check every original sender statement, every present independent v6.6 Ed25519 witness signature, receipt predecessor links, and separate out-of-band ticket and signed witness receipt pins. Missing receipts report `AWAITING_EXTERNAL_WITNESS`; complete evidence reports `WITNESSED_PENDING_HUMAN_REVIEW`. Neither condition can authorize a retry, release or synchronization. Forged, missing or restored evidence returns `BLOCKED`.

## Tests and CI

`tests/distribution-transactional-admission-outbox-v6.8.test.js` adds six regression groups: single validated atomic SQL invocation, missing external witness after crash, independently signed completed evidence requiring manual review, invalid input/sender signature/abort, missing/tampered outbox and pins, and forged/revoked witnesses.

`tests/postgres-transactional-admission-outbox-v6.8.test.js` provisions two disposable PostgreSQL 17 logical databases. It executes the atomic function with a runtime role granted only EXECUTE. An invalid second outbox insertion is deliberately forced after the intent INSERT and then checked to ensure **both tables remain empty** (transaction rollback). It then commits a valid intent+outbox pair, proves replay denial, rejects direct SQL writes and mutations, restarts the application database connections, detects missing external witness, inserts a separately signed valid witness receipt, and confirms **manual-review-only status**. One-sided privileged outbox schema reset must block.

## Operational trust gaps

- This is a **local PostgreSQL transaction** only, not an atomic commit across the primary and independent witness databases. A process crash before external signature still leaves an unresolved outbox item, never an automatically completed admission.
- The outbox reader is not an automated dispatcher, leasing system or outbox-draining worker. There is no network endpoint, retry, backoff, delivery confirmation or automatic repair and no hidden publish path.
- The read-only inspector relies on distinct outbox and intent *query adapters*, but their tables deliberately share one primary database for atomicity. Independent root and witness custody are separate requirements. In CI both logical databases share a server/administrator.
- The SQL SECURITY DEFINER function must be owned by a separately hardened no-login owner in production and its EXECUTE, schema USAGE, function search_path and related table permissions explicitly audited. The CI function owner is the disposable test administrator and does not prove production least privilege.
- The function validates structural SQL constraints; end-to-end canonical digest and Ed25519 verification run in the supplied application adapter. Bypassing the adapter or compromising the function owner would undermine this admission contract; production needs an independently auditable admission gateway and source attestation.
- Out-of-band ticket and receipt pins are supplied by CI fixtures; independent hardware-protected witness signing and trusted clock are not operationally provisioned.
- An operator must independently review receipt validity, source continuity, keys and incident flags before any new governance decision. GO-13 HOLD remains absolute. No automatic state transition or elevated authority is possible in this module.

**All outputs DENY / GO-13 HOLD. `main` unchanged. This is a prototype and no production data were migrated.**