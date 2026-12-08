# PALACO INDUSTRIE v222 — Independent Signed Recovery Checkpoints & Historical Quarantine Continuity

**GO-13: DRAFT / HOLD / DENY.** This implementation is not production authorization.

## New evidence checkpoint
- `security/v222-recovery-checkpoint-witnesses.js` introduces a separately linked v222 checkpoint ledger. Each checkpoint is domain-separated and binds the exact v221 recovery sequence/head, the complete v219 receipt event sequence/head, the caller-provided verified v218 checkpoint pin, prior v222 checkpoint hash, revision and canonical witness-roster digest.
- An optional v221 recovery quarantine is committed by hashing its exact retained signed old/new packet and recovery proof fields. `NO_QUARANTINE` is an explicit domain-separated constant, never a missing field.
- **Two distinct Ed25519 witness signatures** over the same canonical recovery checkpoint are mandatory. The verifier rejects duplicate signers and keys overlapping v219 publication receipt keys, the original v216 trust roster or any stored v217 signer generation.
- The module re-audits v221 recovery and all referenced v219 signed historical events, checking the source publication signatures and independent witness bindings. An existing recovery quarantine must retain authentic signed evidence attached to a previously recorded publication receipt. No checkpoint is issued for an entirely empty recovery history; duplicate checkpoints over unchanged state are forbidden.
- A candidate can be appended only against an exact caller-provided previous v222 checkpoint head. The final insert is performed with SQLite `BEGIN IMMEDIATE` and re-checks that recovery, publication, quarantine and checkpoint predecessor states have not changed.
- Historical verification requires a separately supplied latest v222 head. It replays every checkpoint against historical v221/v219 heads, verifies both Ed25519 signatures, enforces monotonic recovery and publication sequences, requires unchanged quarantine once present, checks latest evidence coverage, and revalidates the v218/v217/v216/v215/v214 inherited signed trust chain.
- Successful results only attest **locally verifiable evidence** and return `authorization: DENY`. The v212 outbound uncertain state and prior v214 incident quarantine are not released.

## Known limitations
- All witness signing and verification keys are supplied by the caller; cryptographically separate keys are **not proof** of independent production operators, tamper-proof devices, or separate organizations.
- The latest v222 checkpoint head and underlying v215–v218 anchors must be authenticated and stored independently. A privileged SQLite writer able to change both the local ledger and all supplied pins can defeat a purely local rollback check.
- Checkpoints cover offline signed evidence and quarantine, not independently verified remote disk durability or a newly admitted v215 incident. The module does not contact a network, deploy a witness service, publish an anchor, retry a receipt lookup, issue a P.P. identity or clear any HOLD.
- v222 uses one configured checkpoint witness roster for the historical v222 ledger. A future step must implement authenticated per-generation v222 witness succession before safely rotating those checkpoint signer keys.
- The v221 quarantine is a single fail-closed unresolved conflict, and no routine exists to adjudicate or automatically release it.

## Regression
```sh
node --test tests/v222-recovery-checkpoint-witnesses.test.js
```
Only declare tests PASS after exact GitHub Actions validation on the final commit.
