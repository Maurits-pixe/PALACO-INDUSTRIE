# PALACO INDUSTRIE v193 — Multi-Process Concurrency & Interrupted Writer Assurance

**Status: GO-13 DRAFT / HOLD / DENY.** This is a standalone candidate; no P.P. issuance integration, merge, or rollout.

## Additions
- `tests/fixtures/v193-worker.cjs` opens independent Node processes and independent SQLite connections.
- `tests/v193-multiprocess-concurrency.test.js` starts a simultaneous twelve-process race against one externally supplied predecessor, then four separate six-way races, and checks committed history after a writer is killed while holding an uncommitted transaction.
- `.github/workflows/industrie-v193-concurrency.yml` runs the v192 and v193 tests in Node 24, subject to GitHub Actions availability.

## Threat assumptions and limitations
The tests provide local multi-process contention evidence, not mathematically complete linearizability proof. The external predecessor digest is supplied by the test harness; it is **not authenticated by a real independent governance service**. A malicious filesystem administrator, rollback of both the database and external anchors, and distributed multi-host writers remain out of scope. An uncommitted transaction killed with SIGKILL is tested only on GitHub's operating system, not under actual sudden power loss or disk corruption.

Successful concurrency tests do not authorize any PALACO P.P. identifier issuance. Cryptographic identity, revocation, independent witness evidence and policy gates are still required.

## Commands
```sh
node --test tests/v192-concurrency-assurance.test.js
node --test tests/v193-multiprocess-concurrency.test.js
```
