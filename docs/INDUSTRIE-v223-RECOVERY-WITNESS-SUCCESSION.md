# PALACO INDUSTRIE v223 — Independent Recovery Witness Succession & Historical Trust Continuity

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout or P.P. issue.

## New protocol
- `security/v223-recovery-witness-succession.js` adds a separately SHA-256 linked recovery-witness succession history, retaining a typed and signed record for each generation.
- Every transition binds the exact previously issued, independently verified v222 recovery checkpoint hash and revision, the predecessor transition hash, register ID and canonical outgoing/incoming witness roster fingerprints.
- Transitions require **two Ed25519 signatures by distinct outgoing witnesses and two by distinct incoming witnesses**, with an additional dual-signed, domain-separated incoming-generation attestation binding the same v222 checkpoint and transition head.
- Every successive generation permanently excludes identifiers and Ed25519 public keys retired in prior generations; v219 publication receipt keys and v216/v217 historical checkpoint signing keys cannot enter the new recovery witness trust roster.
- All existing transitions and incoming attestations are verified against **their original trust generation**, before another transition or historical audit. The module checks every referenced v222 checkpoint still exists, with its exact signed head, and re-audits the v222, v221 and v219 evidence histories.
- Writes occur in a single SQLite `BEGIN IMMEDIATE` transaction after validating exact caller-provided predecessor and v222 reference pins. Historical audits require independently supplied latest v223 and v222 heads, recheck all signed trust transitions and enforce a fail-closed authorization state of `DENY`.

## Important limitations
- The v223 generations **attest previously signed v222 checkpoints**. They do not change the legacy v222 checkpoint issuance format, which still accepts the original v222 witness roster for subsequent v222 checkpoints. Enabling issuance under the rotated witness roster requires a later change to v222 issuance and historical per-checkpoint roster verification. This release does not claim that upgrade.
- The module does not publish to any external witness service. Signing keys, trust sets and pinned latest heads remain caller-supplied. Separate public keys are not proof of separate organizations, secure custody, trusted time or independently durable storage.
- Privileged SQLite writers may alter local history absent authentic, off-host latest anchors. Signature verification by itself cannot prevent replay of a complete old, consistently signed history without independent anti-rollback pins.
- All original v212/v214/v221 quarantines and HOLD/DENY gates remain. No automatic release, remote retry, identity issuance or merge authorization.

## Regression
```sh
node --test tests/v223-recovery-witness-succession.test.js
```
Only declare tests PASS after GitHub Actions validation on the exact final commit.
