# PALACO INDUSTRIE v211 — Mutual TLS & Signed Remote Storage Claim

**GO-13: DRAFT / HOLD / DENY.** No production deployment, merge or P.P. issue.

## Technical boundary
- `security/v211-mutual-tls-witness.js` extends v210 HTTPS witness publication with **client-certificate-based TLS authentication**. It loads a configured X.509 client certificate and matching private key, refuses absent or mismatched credentials, and sends them in the Node.js HTTPS client handshake. It retains explicit CA validation, peer authorization, exact endpoint path, SHA-256 leaf SPKI pinning, response limits and no redirect following.
- The response must contain the ordinary **v209 Ed25519-signed publication receipt** *and* a separately **Ed25519-signed v211 acknowledgement** whose canonical domain-separated bytes bind witness ID, publication ID, the exact SHA-256 receipt fingerprint, storage ID, status `REMOTE_DURABLE_CLAIM`, and `authorization: DENY`.
- Both signatures must validate against externally provisioned trusted witness public keys, and all IDs/digests must match the request before the client calls the durable v209 anti-replay, split-view and quarantine registry.
- After v209 accepted the receipt, v211 saves the independently signed acknowledgement in a local `v211_remote_acks` table. `auditAcknowledgement` rechecks the signed v209 publication, signed v211 acknowledgement, and corresponding persisted fields to detect tampering. Duplicate acknowledgement IDs are refused.
- Local tests cover genuine mutual TLS with a loopback server requiring a trusted client certificate and negative server-SPKI substitution. They do **not** prove any real independent witness host has been deployed.

## Critical limits
- A witness asserting `REMOTE_DURABLE_CLAIM` is a **cryptographically signed storage assertion**, not independent proof of disk flush, power-loss survival, externally managed storage, audit-grade third-party custody, independent operating organization or finality.
- The local v209 and v211 database writes are two distinct transactions. A crash or power failure between them can leave an accepted v209 receipt without an archived v211 acknowledgement. This ambiguity **must not** be auto-retried; manual evidence reconciliation and remote idempotency are still required.
- Client certificate and private key currently originate in caller-provisioned configuration; OS-secured private key custody, HSM or secure enclave use, certificate revocation monitoring, certificate renewal and broker-controlled configuration have not been implemented.
- The current protocol does not bind the witness acknowledgement to a cryptographic identity of the requester beyond the mutual TLS channel. A signed long-term application-level sender identity, durable remote receipt status query, remote append-only checkpoint service and Byzantine fault tolerance are outstanding.
- The local SQLite database remains writable by privileged processes. External trust-root and SPKI pin distribution, independent reviewer governance and live witness operator onboarding must be completed separately.
- Successful results are **evidence only** and always contain `authorization: DENY`. No P.P. issuance, merge or deployment.

## Tests
```sh
node --test tests/v211-mutual-tls-witness.test.js
```
Only declare tests PASS after verifying an exact GitHub Actions run and commit.
