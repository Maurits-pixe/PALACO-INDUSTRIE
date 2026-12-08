# PALACO INDUSTRIE v205 — Separate-Process Authenticated IPC Writer Broker

**Status: GO-13 DRAFT / HOLD / DENY.** No production deployment, merge or P.P. issue.

## Technical contract
- `security/v205-signed-ipc-broker.js` starts a **separate Node.js child process** via `child_process.fork` and an IPC channel. The child, not the public writer facade, creates its own SQLite v200 registry, v202 gate and v204 trigger-pinned writer.
- The broker configuration contains an externally supplied client **Ed25519 public key**, a known trusted v204 SQL trigger definition hash, SQLite path and registry ID. The broker fails closed at startup if its configured trigger pin differs from the SQLite trigger definitions.
- Each request is domain-separated and signed over the exact request ID, whitelisted operation and JSON evidence payload. An Ed25519 signature from the configured caller key must validate before any state mutation.
- Operations are limited to `inspect`, `issue`, `consume`, and `reconcile`; arbitrary SQL, file paths and destructive operations are not accepted over IPC.
- A SQLite `v205_ipc_receipts` row durably burns each authenticated `requestId` **before the writer operation**, including failed operations. On restart, the same request ID is refused. This prevents a repeated signed operation from being reattempted after process failure, but it does not offer exactly-once completion semantics or automatically reconcile any interrupted v202 PENDING marker.
- Every successful broker response retains `authorization: DENY` and does not issue credentials.

## Limitations and production requirements
- **A separate child process is not sufficient privilege isolation.** The current test parent still has SQLite file access and could open/write the same database. There is no separate OS user, filesystem owner/ACL, sandbox/container boundary, authenticated transport identity beyond the Ed25519 request signature, production key custody, or remote independent witness.
- Broker configuration and its trusted public key / trigger pin are files supplied by the launching application. Attackers able to change these inputs or the SQLite database can undermine authentication. Production should pin configuration outside the caller's writable directories, protect broker file descriptors and prevent all non-broker writers.
- IPC is local Node.js parent/child messaging; no TCP service, mutual TLS or operating-system peer credential verification. Ed25519 request signatures authenticate configured keys only.
- An authenticated request ID is consumed before operation, including on an error, deliberately preferring fail-closed behavior to automatic retry. The broker's response itself is not independently signed, and the receiving process must authenticate its own IPC channel and verify state separately.
- A signed request may carry a forged/stale externally supplied snapshot history or key policy if the caller is malicious. The underlying v202/v204 validators reject invalid histories, but a production broker must obtain separately authenticated current governance pins rather than trusting caller-supplied values.
- Stronger tests of process death inside a real SQL transaction, watchdog recovery, rate limiting, authorizer key revocation, IPC protocol schema strictness, external anti-rollback and signed results are future work.

## Test command
```sh
node --test tests/v205-signed-ipc-broker.test.js
```
Only declare tests PASS after exact GitHub Actions run and commit verification.
