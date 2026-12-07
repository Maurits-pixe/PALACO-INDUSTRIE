# PALACO INDUSTRIE v215 — Independent Signed Incident Checkpoints & Anti-Rollback

**GO-13: DRAFT / HOLD / DENY.** Not authorized for release, production P.P. issue or deployment.

## Implemented
- `security/v215-incident-checkpoints.js` extends the signed v214 incident chain with independently signed **domain-separated Ed25519 checkpoints**. Each checkpoint binds register identity, checkpoint revision, incident sequence, exact verified incident-chain head and predecessor checkpoint digest.
- Creating a checkpoint requires an existing **unresolved v209 conflict quarantine**, complete re-audit of v214 signed evidence, an exact caller-provided predecessor pin and progression to previously uncheckpointed incident history. There is deliberately **no checkpoint for an unchanged incident head**.
- A minimum of two separately trusted, cryptographically distinct Ed25519 checkpoint witness keys must sign the exact canonical checkpoint bytes. Duplicate witness identity, repeated public-key material, substituted or malformed signatures and mismatched checkpoint binding are rejected.
- `append` enforces expected predecessor, incident-history currentness and signer attestations in a SQLite `BEGIN IMMEDIATE` transaction. The checkpoints themselves contain an SHA-256 chain over the full signed state and previous checkpoint.
- `audit` independently replays the *entire* checkpoint lineage, checks signatures, monotonic revisions and incident sequence, re-validates the underlying signed v214 incident history and requires a separately supplied **latest revision and SHA-256 head pin**. Deleting any checkpoint or rewriting the incident/quarantine chain fails when a genuine external latest pin is provided.
- All successful verdicts are evidence-only and return `authorization: DENY`. The original v212 uncertain publication is not retried, finalized or authorized.

## Explicit limitations
- This is a **checkpoint verification and locally stored signed history protocol**, not proof of actual independent remote witnesses. Test witness keys are generated locally and configured via externally supplied trust objects; deployment requires independent signer identity, root distribution, key custody and revocation.
- The latest checkpoint pin is an externally **provided** value. The module does not independently acquire or publish it, and does not prove that the provided pin is authentic or fresh. If attacker and privileged SQLite operator control both the local history and all supplied pins, rollback can go undetected.
- Privileged SQLite access can rewrite or erase the chain and quarantine. The API makes checkpoints append-only, not the underlying storage physically immutable. A real separate witness publication and custody protocol remains necessary.
- Current v214 quarantine can record one durable singleton incident before further intake stops. v215 handles its cryptographic seal correctly but does not expand conflict throughput or implement automatic quarantine release.
- Crash consistency under physical power loss, exclusive OS-controlled writer rights, HSM signing and external witness publication are unproven.

## Regression
```sh
node --test tests/v215-incident-checkpoints.test.js
```
Only declare tests PASS after exact GitHub Actions commit-level validation.
