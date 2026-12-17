# PALACO INDUSTRIE v186 — Trusted Signer Succession & Historical Revocation Guard

**GO-13: DRAFT / HOLD / DENY.** No merge, rollout or change in signer authority.

The standalone `security/v186-signer-succession-guard.js` validates a chain of Ed25519 signer rotations. Each transition is signed by **both the existing signer and the incoming signer**, commits to the previous register digest, and is tied to a strict consecutive epoch. The register must start from a separately trusted **initial signer key fingerprint** and must match a separately authenticated **terminal register digest**. This detects truncated, forked or rolled-back registers when the external terminal digest is sound.

Signer identifiers and public keys cannot be reused after rotation. All former keys are excluded from **current-signer verification**. `verifyCurrentSignerHistory` checks the final active key against the existing v185 signed historical root evidence and v183 receipts, yielding `CURRENT_SIGNER_HISTORY_MATCH_ONLY` (never execution authorization).

## Limits and policy

- This is a **succession-chain and current-signer guard**. It does NOT validate historical signature issuance times or permit historical signatures by retired signers. v185 signatures carry no independently authenticated signing epoch; claimed signing times would be spoofable. A future version needs signed event timestamps, verified time witnesses, and effective-from/effective-until policies before historical revocation conclusions are justified.
- The terminal digest and initial key fingerprint MUST be independently authenticated and stored outside the untrusted succession register. Verifier inputs cannot create their own anchor.
- Two signatures on a transition demonstrate key control, not human governance approval. Independent reviewer policies, key compromise responses, secure external issuance, key custody, CRLs or signed revocation notices remain outside this module.
- The module is read-only against the v183 SQLite database. It cannot grant signer roles, rotate credentials in production, or alter any checkpoint.
- Tests use ephemeral Ed25519 private keys exclusively as local fixtures, never real PALACO issuance keys.

## Verification

```sh
node --test tests/v186-signer-succession-guard.test.js
npm test
```

17 targeted regression tests cover dual-signed rotation, founder substitution, missing transitions, wrong anchors, forged signatures, replayed IDs, retired-key reuse, epoch gaps, malformed accessor fields, current-key history matching, and retired-key refusal. Exact commit CI must be observed before reporting PASS.

**GO-13 DRAFT / HOLD / DENY — no merge or deployment.**
