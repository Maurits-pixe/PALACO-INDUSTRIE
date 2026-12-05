# PALACO INDUSTRIE v195 — Signed Trust Policy Succession and Revocation Continuity

**GO-13: DRAFT / HOLD / DENY.** This module is evidence-only. No production trust roots or P.P. identifiers are issued.

## Contract
- `security/v195-trust-policy-continuity.js` starts with a governance-supplied, **externally pinned** SHA-256 digest of the genesis trust policy and registry identity, an externally pinned floor, and an externally pinned policy-head digest/epoch.
- Every policy transition is domain-separated and countersigned with **two distinct valid predecessor Ed25519 keys**; signatures bind epoch, exact previous policy-head digest and canonical policy digest.
- The append-only chain disallows skipped epochs, substituted registry identities, key replacement under reused identity, retroactive key activation, deletion of historical signers, revocation rollback, and an insufficient number of active successor signers.
- Changes to the trusted checkpoint floor can only move forward; a fork at the same sequence is denied.
- `verifyAgainstHistory()` derives effective signer trust from the verified full history before applying the existing v194 signed-checkpoint verifier.
- All successful results have `authorization: DENY`.

## Important limitations
The authenticated governance channel that **delivers** the root pin and latest policy head is not implemented here. They are required independent inputs. This is not a trusted revocation-fetch service or distributed transparency log. An attacker able to replace both the input history and every external pin defeats the model. The `epoch` is protocol order, not trusted wall-clock time; revocation freshness and synchronization across peers are unproven. Policy transitions are parsed JS objects rather than a canonical wire protocol, and require a trusted parser to prevent serialization ambiguity. Cryptographically different keys do not prove independent real-world signers.

No P.P. issuance gate, merged production branch, network service, real-world attestations, or production trust-root registry is created.

## Regression
```sh
node --test tests/v195-trust-policy-continuity.test.js
```

All validation claims must refer to an exact CI workflow run and commit. Historical v192-v194 checks are retained.
