# PALACO INDUSTRIE v217 — Historical Per-Epoch Checkpoint Trust Binding

**GO-13: DRAFT / HOLD / DENY.** No release, merge, production rollout or P.P. issue.

## Engineering
- `security/v217-historical-epoch-trust.js` extends the **single v216 authenticated old-to-new transition** with epoch-specific Ed25519 checkpoint attestations, permitting further local cryptographically signed witness successions. It DOES NOT modify the v216 constraint on its own direct multi-rotation interface.
- Every epoch attests the exact pre-existing, independently dual-signed v215 checkpoint revision/hash, the v216 succession head, register ID, predecessor epoch head, epoch number and the distinct signer-roster digest in a domain-separated v217 message signed by at least **two active epoch witnesses**.
- Subsequent epoch transitions additionally require **two outgoing plus two incoming Ed25519 signatures**, over a domain-separated handover binding the same checkpoint and predecessor. Old witness identities and public-key fingerprints are retired and cannot reappear in future generations; this includes the original v216 outgoing roster.
- Every archived epoch is replayed with exactly the historic signer roster active for that epoch, not the latest one. Historical replay detects missing epochs, swapped keys, invalid quorums, mutated checkpoint references and altered signed handovers.
- The final audit requires three independently supplied **reference pins** (latest v217 epoch, v216 succession, and v215 signed incident checkpoint). It rechecks the full v216 and v215 chains and the signed v214 incident history/quarantine before accepting the v217 archive.
- No successful operation authorizes remote publication, retry, access release or P.P. issuance. All verdicts preserve `authorization: DENY`.

## Precisely bounded limitations
- The v217 epochs each **re-attest the same pinned v215 incident checkpoint**. They do not create new v215 checkpoints signed by newer keys, and thus do not yet enable historic validation of a *newly appended* v215 checkpoint across different roster generations. That integration requires an epoch field and signer-roster binding in v215 checkpoint append/audit.
- The current v214 incident register contains one permanent quarantine singleton, which prevents collecting subsequent incidents through the guarded status path. v217 does not change this.
- Trust pins and roster input remain caller-provided. No independently operated production witness servers, verified external key custody or independent pin-publication service are implemented. The local SQLite chain remains mutable to sufficiently privileged writers.
- Revocation is enforced as **historical never-reuse within the local epoch lineage**, not as externally distributed X.509 or signing-key revocation. Absolute clock freshness, institutional witness independence and physical external durability are not proven.

## Verification
```sh
node --test tests/v217-historical-epoch-trust.test.js
```
Only declare tests PASS after exact GitHub Actions commit-level validation.
