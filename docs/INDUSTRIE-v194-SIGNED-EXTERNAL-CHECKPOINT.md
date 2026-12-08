# PALACO INDUSTRIE v194 — Independently Signed External Register Checkpoint Gate

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout or P.P. issuance.

## Evidence contract
- `security/v194-signed-external-checkpoint.js` validates an Ed25519 signed, domain-separated checkpoint: `[DOMAIN, registryId, sequence, headDigest, epoch]`.
- Two **different trusted public keys** must verify signatures over **identical canonical bytes**; repeated signer IDs and duplicate key material are rejected.
- The caller supplies the **independently authenticated** key policy containing signer IDs, Ed25519 public keys, validity epochs, revocation epochs, and an external minimum checkpoint (`floor.sequence`, `floor.digest`). A revoked key cannot sign at or after its revocation epoch.
- Checkpoint verification rejects rollback below the floor and conflicting digest at the floor sequence.
- `auditWithCheckpoint()` additionally audits the v192 full local SQLite chain against the signed digest and signed sequence.
- `recordWithCheckpoint()` first checks the signed predecessor and then uses the existing v192 SQLite conditional CAS transaction to add **one intent only**. Another intent requires a fresh externally attested checkpoint.

## Trust boundaries
- **External key-policy origin and floor integrity are assumptions, not implemented services.** An attacker who controls both the signed checkpoint input and policy inputs can substitute trust roots. Revocation changes must be delivered and authenticated independently; stale trust policy may misclassify revoked keys.
- The checkpoint `epoch` is a protocol-order value, **not an authenticated real-world time**. No clock source, transparency log, OCSP/CRL, remote witness network, or anti-equivocation gossip is implemented.
- Two cryptographically different keys do not prove independent human or organizational oversight.
- v192 persistence remains a local SQLite prototype. This is not a distributed consensus protocol or proof against all filesystem replacement threats.
- Functions never authorize P.P. issuance and return `authorization: DENY` for evidence-only outcomes. They do not update a production or shared P.P. register.

## Test command
```sh
node --test tests/v194-signed-external-checkpoint.test.js
```

Regressions target valid dual signatures, wrong domain, tampering, duplicate keys, signer revocation and activation, stale/split checkpoint history, invalid encoding, signed/local sequence mismatch, stale CAS predecessors, and non-authorizing results.
