# PALACO INDUSTRIE v187 — Signed Revocation Epoch & Historical Attestation Policy

**Authorization: DRAFT / GO-13 HOLD / DENY.** No merge, key issuance, deployment, or delegation.

## Scope

`security/v187-revocation-epoch-policy.js` adds a separately witnessed and externally anchored *logical epoch* register for:
- `attest`: witness signs the signer ID and the final digest of a v185 historical dual-root snapshot chain.
- `revoke`: witness signs the revoked signer ID and a zero history digest. After revocation, further attestations for the same signer are denied.

Every witness event contains domain `PALACO-INDUSTRIE/v187/revocation-epoch-attestation/1`, strict consecutive epoch, previous event digest, signer ID, history digest, and a canonical Ed25519 witness signature. An independently supplied trusted witness public key and **externally authenticated terminal witness digest** prevent signature substitution and truncation/rollback within the assumed trusted-anchor model. The separately trusted v186 founder fingerprint and final signer-succession digest are required. No provided register is allowed to self-authorize its own root/tip.

`verifyHistoricalAttestation` combines v186 succession validation, v185 signed historical roots vs v183 local database receipts, and witnessed v187 attestation. It returns `WITNESSED_HISTORICAL_MATCH_ONLY` with the attestation epoch. A historical attestation witnessed before a later revocation is preserved; an event after revocation is denied.

## Limitations

- Epochs are **ordered logical counters**, NOT wall-clock timestamps or independently proven signing times. A witness signature demonstrates control of the witness key, not independent human approval or a trustworthy real-world timestamp. An attestation epoch cannot prove when a historical signature was *actually made*; post-compromise backdating is outside this version's guarantees.
- The witness binds to the signer ID and **final history digest**, not the individual raw signature bytes. Root/custodian substitution, identity governance, independently trusted wall-clock witnesses, cross-registry chronological ordering and signer-compromise response remain separate gates.
- Existing v186 signer succession is separately signed and anchored. This module does not mutate or enforce the production key registry. An attestation made by an earlier key may be verified after retirement, but this does not establish that the signing happened before retirement.
- Current-signer authority and physical key revocation are not granted here; historical witness verification is **evidence only**. All signing in tests uses ephemeral fixture keys.
- Trust anchors are provided by the caller: they must be independently acquired and authenticated, not extracted from untrusted register data.
- The baseline described as v180 in prior conversations remains unlocated in this repository; no integration is claimed.

## Verification

```sh
node --test tests/v187-revocation-epoch-policy.test.js
npm test
```

17 new tests target signed epochs, revocation, duplicate attestations, truncated ledgers, malicious key substitution, epoch manipulation, forged signatures, accessors, historical signature verification and unwitnessed history refusal. Observe GitHub CI on exact final commit before reporting PASS.

**GO-13 stays DRAFT / HOLD / DENY.**
