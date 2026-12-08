# PALACO INDUSTRIE v201 — Forked-Process Nonce Concurrency & Signed Snapshot Succession

**GO-13: DRAFT / HOLD / DENY.** Evidence-only; no merge, deployment, account or P.P. issuance.

## Testable controls
- `tests/v201-nonce-concurrency-snapshot.test.js` starts twelve independent Node.js processes over one v200 SQLite WAL nonce database; the race must yield exactly one authenticated PENDING→CONSUMED acceptance and eleven denials.
- A later four-process replay burst must all be denied; an independently reopened SQLite handle verifies durable nonce consumption and denies replay.
- `security/v201-nonce-snapshot-succession.js` validates an externally pinned genesis and latest digest of an append-only, SHA-256 linked sequence of v200 nonce snapshot observations. Each transition binds the registry, strictly increasing sequence, exact predecessor digest, snapshot digest and unique event ID.
- At least two **distinct, externally trusted Ed25519 public keys** must verify each attestation; duplicate witness key material and event replay are denied.
- `auditLatestNonceSnapshot(registry,history,trust,pin)` independently replays the anchored snapshot history and runs the v200 full local evidence audit against the latest attested nonce snapshot.
- All successful verdicts include `authorization: DENY`.

## Security boundary and limitations
The witness set, exact trusted genesis and latest snapshot head are **independently supplied inputs**, not remotely authenticated here. There is no live signed publication exchange, certified trusted time, authenticated transport, proof of two independent humans, distributed consensus, Byzantine tolerance, or actual power-loss evaluation. Signatures can only attest to keys if their origin is independently authenticated. A snapshot digest alone does not establish freshness or rollback protection unless retained securely outside the SQLite host. Twelve forked workers test process contention on one host, not remote/distributed concurrency. The v201 module only verifies externally provided attestation chains; it does not automatically publish signed snapshots at every v200 state transition, and the snapshots may be omitted unless an external system enforces publication.

## Regression
```sh
node --test tests/v201-nonce-concurrency-snapshot.test.js
```
Only report PASS after verifying an exact GitHub Actions run and commit.
