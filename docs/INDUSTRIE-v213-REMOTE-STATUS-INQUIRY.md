# PALACO INDUSTRIE v213 — Authenticated Remote Status Inquiry

**GO-13: DRAFT / HOLD / DENY.** This is an evidence-only candidate. No merge, external production publication, authorization or P.P. issue.

## New boundary
- `security/v213-remote-status-inquiry.js` adds a **separate, non-publication** HTTPS endpoint `/v1/witness/status` using the existing v211 mutual TLS client identity, pinned TLS server SPKI, explicitly trusted CA, strict response size, no redirects and bounded timeouts. Its request is a status lookup, never a repeated publish operation.
- Every inquiry binds the **v212 durably reserved publication ID**, witness identity, SHA-256 outbound request digest and a **fresh challenge**. The challenge is durably burned before network transmission. Failure or process termination leaves the inquiry `UNCERTAIN`; reusing the challenge fails closed.
- The configured Ed25519 witness must sign a response over domain-separated status bytes, exact publication ID, witness ID, challenge and original request hash. The only possible outcome claims are `FOUND_CLAIM`, `NOT_FOUND_CLAIM` and `UNKNOWN_CLAIM`.
- A `FOUND_CLAIM` must include the signed receipt digest; a `NOT_FOUND_CLAIM` and `UNKNOWN_CLAIM` must not. The receipt digest is compared with any already retained v209 receipt or v211 storage claim; inconsistent responses are denied.
- Signed status answers are durably archived and independently re-verifiable against the pinned witness key. The v212 original delivery marker is **never changed by the status inquiry** and no result authorizes a retry, issuance or remote write.
- Tests include local HTTPS/mTLS status service requiring trusted client identity, server SPKI mismatch, forged status, replayed challenge, changed request identity and persistent archival audit.

## Critical limits
- A remote `NOT_FOUND_CLAIM` is a witness assertion about its current view, **not an authorization to republish**: the prior attempt may have succeeded but not be observable in that view.
- A remote `FOUND_CLAIM` is only a signed status statement and does not prove physical storage durability, independent external custody or a successful v212 reconciliation.
- The current client does **not** operate a real independent witness server, trusted publication transparency log, external independent archive or a remote immutable status history.
- Read-only means **the protocol does not publish or mutate the remote archive**. The local client records signed inquiry evidence in SQLite. An actual remote endpoint must enforce no mutations server-side; this is not proved by local client code.
- A conflicting remote/local receipt causes a **DENY** error but v213 does not yet write such conflicts into v209's irreversible quarantine register. Future incident continuity needs an independently signed conflict record and a persistent quarantine transition.
- Privileged writers can modify the local SQLite journal or trusted configuration; OS-level isolation, protected key custody, independent witness governance, revocation freshness and physical power-failure durability are unproven.

## Test command
```sh
node --test tests/v213-remote-status-inquiry.test.js
```
Only declare tests PASS after exact GitHub Actions commit-level validation.
