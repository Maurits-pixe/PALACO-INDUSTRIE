# PALACO INDUSTRIE v204 — Externally Pinned Trigger DDL & Restricted Writer Facade

**Status: GO-13 DRAFT / HOLD / DENY.** No production merge, no deployment, no P.P. issue.

## New control
- `security/v204-pinned-writer-facade.js` recomputes a SHA-256 digest from the **complete raw `sqlite_master.sql` text and names** of all three v203 writer triggers, in stable sorted order and a domain-separated v204 hash envelope.
- The expected hash must come from an **independently authenticated source outside SQLite**. The module intentionally does not generate an authorized pin during operation.
- A trigger replaced by another trigger with the **same name but altered SQL body** is rejected before use. A missing trigger is also rejected.
- The narrow writer facade exports only `issue`, `consume`, `reconcile` and `inspect`, never the underlying SQL handle. It checks pinned trigger definitions before and after the operation, verifies the v203 gate state, and requires v202 signed-snapshot checks.
- All successful evidence verdicts retain `authorization: DENY`.

## Strict limits
**This is NOT privileged process isolation.** The facade is an application programming interface, not an operating-system capability boundary. Another module that already possesses the raw SQLite connection, file permissions, or a reference to the original v202 gate can bypass the facade. Privileged actors can alter triggers, the barrier state or the database itself. The DDL hash may expose such changes to callers who hold an independently trusted pin, but does not stop the underlying tampering. It also cannot prove that trigger bodies have been continuously active between checks (TOCTOU). Production-grade isolation requires a separate broker process with restrictive filesystem rights, authenticated IPC, independent trust-root management, and proof that no other process can open the database for writing.

The DDL hash must be provisioned from trusted reviewed source and stored or pinned separately; reading the local database once and trusting that value without independent provenance is insufficient. Offline unit tests use a retained known-good test pin, not a production-signed policy. No actual remote witness, signed public-key publication, recipient authentication provider, trusted clock or Byzantine consensus is deployed.

## Verification
```sh
node --test tests/v204-pinned-writer-facade.test.js
```
Only declare PASS after checking the exact GitHub Actions run and commit.
