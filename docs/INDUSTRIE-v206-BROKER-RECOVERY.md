# PALACO INDUSTRIE v206 — Durable Broker Recovery & Signed Result Continuity

**GO-13: DRAFT / HOLD / DENY.** Evidence-only prototype. No merge, rollout or P.P. issue.

## New safeguards
- `security/v206-broker-recovery.js` wraps the v205 broker with an additional durable SQLite recovery table. Every correctly signed v205 request gets a unique `STARTED` record before the underlying command runs. This record survives restart and is never automatically retried.
- The broker then executes through v205; a completed action is durably marked `CONFIRMED`, a known failure `DENIED`. If process death occurs between the initial record and finalization, the recovery evidence remains `INDETERMINATE`. It does **not** assert the action was never run, even if the v205 receipt is missing.
- The broker signs responses over a domain-separated exact `requestId`, **caller challenge**, request SHA-256 digest, outcome, brief detail and `authorization: DENY` with an **Ed25519 private key**.
- `verifyResponse` checks the exact response binding and signature against a separately supplied public key. An authenticated recovery query requires a new Ed25519 signature from the configured caller over `requestId` and recovery challenge; response is signed using that new challenge.
- The recovery table and v205 anti-replay receipts together reject re-execution of the same request ID, including after process restart. A signed outcome is evidence only, not a basis for P.P. issuance.

## Critical limits
- A `CONFIRMED` broker result means the **local v205 operation returned successfully**, not that the v202 PENDING barrier was independently reconciled, that an external witness accepted it, or that a user received it.
- `INDETERMINATE` is intentionally **not auto-recoverable**. A separate human-governed reconciliation workflow must inspect the v202/v200 states and the signed witness history; automatic replay may duplicate effects.
- A failure inside the v205 broker after its own durable request-ID commit does not undo the v205 receipt. This is fail-closed but may require manual resolution.
- The broker's Ed25519 private key must be securely provisioned outside requester-controlled files in production. Test fixtures generate ephemeral local PEM keys; no production key custody, OS user isolation, hardware key or remote trust-root service is deployed.
- The current v206 class demonstrates independent signed-response verification in local tests. It is not yet a production process protocol with OS-authenticated caller/peer IDs or socket isolation.
- Privileged database users can still modify v205/v206 tables or bypass the interface; cryptographic signatures cannot substitute for exclusive OS-managed database rights.
- Durable state is SQLite WAL/FULL on one host. No demonstrated physical power-loss durability, live key revocation, distributed consensus or Byzantine tolerance.

## Regression
```sh
node --test tests/v206-broker-recovery.test.js
```
Only declare tests PASS after exact GitHub Actions run and commit verification.
