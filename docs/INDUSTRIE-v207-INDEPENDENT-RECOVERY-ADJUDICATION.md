# PALACO INDUSTRIE v207 — Independent Recovery Adjudication

**GO-13: DRAFT / HOLD / DENY.** This is a read-only adjudication and evidence record for v206 `INDETERMINATE` outcomes, not authority to execute or approve operations.

## Contract
- `security/v207-recovery-adjudication.js` validates the exact Ed25519-signed v206 broker outcome against an externally provided broker public key, request ID, SHA-256 request fingerprint and fresh recovery challenge.
- Only a durable v206 `STARTED` request with a signed `INDETERMINATE` outcome may be examined. Already finalized requests are excluded.
- Review preparation independently validates the full v201 signed witness snapshot history against the supplied pinned genesis and latest head. The v200 register must pass a complete local evidence audit against the **latest signed snapshot**, not merely the old v202 baseline.
- When the v202 barrier is `READY`, its latest sequence, anchor and snapshot must also equal that signed state. A `PENDING` barrier is reported as pending: no implicit reconciliation is performed.
- Each review is domain separated and binds the exact request ID/digest, review challenge, nonce snapshot, independent witness chain head, register identity and current barrier status.
- A minimum of **two distinct externally trusted Ed25519 reviewer public keys** must verify independently signed identical review bytes. Duplicate signer identity, reused key, forged receipt and modified review state are denied.
- `recordReview` records a single immutable-by-API adjudication per request ID under a SQLite write transaction after rechecking the durable STARTED record and snapshot; `auditReview` verifies reviewer signatures and matches an independently retained record hash. No original command is re-executed or finalized.
- Verdict remains `INDETERMINATE_OBSERVED_STATE_ONLY`, and every successful result contains `authorization: DENY`.

## Boundaries
- This is not a trusted determination whether a stopped v206 request executed: the current state may not uniquely establish causal provenance. An independent snapshot signed by distinct keys proves only what those key holders attested, not two humans or trust-root freshness.
- `PENDING` snapshot state is not auto-accepted or cleared; real external publication/reconciliation is still required. Review records do not change v206 outcome status.
- Reviewer trust is supplied by caller and must be pinned in a separate trusted source; the current local implementation does not distribute trust or enforce current key revocation.
- SQLite data remains writable by a privileged process, and v207 storage is not a remote immutable archive. Database origin, physical power-loss survival and exclusive broker filesystem access are unproven.
- NO P.P. issue, merger, deployment or authorization is permitted.

## Validation
```sh
node --test tests/v207-recovery-adjudication.test.js
```
Only report PASS after verifying an exact GitHub Actions run on the committed head.
