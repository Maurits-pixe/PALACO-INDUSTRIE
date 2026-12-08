# PALACO INDUSTRIE v200 — Durable Recipient Nonce Registry & Acceptance Anti-Replay

**GO-13: DRAFT / HOLD / DENY.** This is an isolated local evidence candidate. No production authorization or P.P. issuance.

## Evidence contract
- `security/v200-durable-recipient-nonce.js` maintains a SQLite `v200_challenges` register using `BEGIN IMMEDIATE`, WAL and synchronous FULL. Challenge nonces have a global primary key and may only be issued once, even after consumption.
- Issuing a challenge requires independently verified v199 inclusion, a recipient identity, an externally authenticated registry head and a recipient Ed25519 public key. The stored challenge binds exact proof bytes, witness trust bytes, recipient-key fingerprint, selected incident and external head.
- Acceptance happens under an exclusive write transaction. The precise challenge must be `PENDING`, the inclusion bundle and recipient trust key must match the registration, and v199 must validate an Ed25519 signature over the exact proof and nonce. One conditional SQL update moves the nonce to `CONSUMED`; subsequent acceptance and reissuance are denied.
- `audit(authenticatedSnapshot)` replays each saved proof and every consumed signature and compares the complete durable nonce state against an independently supplied SHA-256 snapshot. `snapshot()` is merely a local snapshot digest, **not an external trust anchor**.
- Valid results are evidence only and include `authorization: DENY`.

## Explicit limitations
- The current ledger has a single-host SQLite assumption. Tests cover two distinct SQLite handles but do not prove distributed consensus or actual power-loss behavior.
- The challenge is **issued locally**, not through a mutually authenticated remote recipient channel. Receipt delivery, real-world recipient identity, independent authenticated trust-key publication, expiry and rate limiting remain out of scope.
- The caller must independently retain/authenticate a previous snapshot if it wants to detect storage rollback. Computing a digest from an already compromised local database cannot supply this guarantee.
- Repeating the same recipient challenge with a fresh database copy or compromised backup cannot be detected without external anti-rollback persistence. No issued P.P. identifiers, roles, production migrations or approvals are created.

## Regression
```sh
node --test tests/v200-durable-recipient-nonce.test.js
```
Only claim PASS after confirming an exact GitHub Actions run and commit.
