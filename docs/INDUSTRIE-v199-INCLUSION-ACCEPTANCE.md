# PALACO INDUSTRIE v199 — Full-Chain Inclusion Proof & Ed25519 Recipient Acceptance

**Status: GO-13 DRAFT / HOLD / DENY.** This is an evidence-only component, not a production authorizer.

## New checks
- `security/v199-inclusion-and-acceptance.js` exports a **full-chain proof** rather than a Merkle-tree path. Every ordered row descriptor (sequence, incident ID, evidence digest, row digest) is required to reconstruct the v198 SHA-256 chain from its deterministic genesis to the **separately authenticated latest register head**.
- A selected v198 recipient-labelled evidence archive is independently verified against caller-supplied witness trust; its incident ID and evidence hash must match exactly the selected row of the complete chain.
- The full proof is produced after the v198 full-history audit and re-read in a SQLite read snapshot, checking the head has not changed. The read-only snapshot does not confer any authority.
- `verifyRecipientAcceptance` verifies an Ed25519 signature from an **externally authenticated recipient public key** over the exact JSON proof digest, recipient identity and challenge nonce. Signature substitution, cross-recipient reuse, proof modification and wrong challenge are rejected.
- All successful verdicts include `authorization: DENY`.

## Important limitations
1. The proof is **O(N)** in registry history size, not compact or Merkle-based. The current bounded exporter/verifier supports at most 10,000 rows. For deployment, use an independently anchored authenticated data structure and size limits.
2. Externally authenticated register head, trusted witness key set and recipient key are **inputs**, not identities provisioned, distributed, or revocation-checked by this component. A maliciously replaced external head can undermine the inclusion guarantee.
3. The nonce is checked against an **expected challenge supplied by the recipient**, but there is no durable used-nonce ledger in this build. Replay of a valid acceptance with the same nonce is possible unless the recipient enforces single-use challenges separately.
4. Recipient signature verifies possession of a key, not human acceptance, nor proof that the artifact was received across a real network.
5. The proof is a full chain of **row descriptors** only; full archived evidence is verified for the selected row, while original v198 source audit checks all archived evidence before export. A recipient who needs independent verification of every archived event must obtain the full evidence ledger, not rely on row digests alone.
6. No P.P. identifier issuance, production migration, external trust-root synchronization, merge or rollout is authorized.

## Regression
```sh
node --test tests/v199-inclusion-and-acceptance.test.js
```
Report exact commit and GitHub workflow run before claiming any PASS.
