# PALACO INDUSTRIE v194 — Independent Transparency Receipt & Publication Consistency Guard

**GO-13: DRAFT / HOLD / DENY.** No merge, authority grant, public deployment or production credential issuance.

## Evidence verification

The standalone `security/v194-independent-transparency-receipts.js` validates supplied, previously signed v193 checkpoint publications against two distinct independently trusted receipt chains. Each v194 receiver must provide a cryptographically pinned Ed25519 public key and a **separately authenticated final receipt digest**. The receiver keys must be distinct from one another and from *every historical* v193 checkpoint witness key.

`verifyTransparencyHandoff(bundle, history, registryId, initialPins, externalRosterTip, externalCheckpointTip, pinnedReceivers)` performs:

1. Full v193 historical witness succession and signed checkpoint publication verification against separately authenticated final v193 roster and checkpoint hashes.
2. Canonical domain-separated publication digests binding the complete v193 publisher attestations to the signed checkpoint.
3. Two separate receiver receipt chains, one per pinned receiver. Each signature commits to the exact registry identity, receiver identity, v191 incident sequence, publication digest and predecessor receipt-chain digest.
4. Comparison of both sequences to **every** verified publication (no gaps, extra receipts, replay, swapped receipts or cross-publication substitution).
5. Comparison of each final v194 receipt-chain digest against that receiver's independently authenticated terminal anchor.

The result is `INDEPENDENT_TRANSPARENCY_RECEIPTS_ONLY`, a **read-only evidence classification**, not authorization.

## Limitations

- Two independently pinned keys do **not** prove independent legal entities, organizational diversity, human review or genuine publication on a public transparency network.
- Signatures show that a receiver key attested to specified publication content. This module does not prove that the publication was available publicly, accepted into a remotely durable journal or distributed to third parties.
- Receipt chains and independently provided final digests are validated in memory. An independent durable append-only transparency service, network fetch, gossip, timestamp notarization, multi-region storage, signer revocation and automatic split-view discovery are **not implemented**.
- The verifier uses caller-supplied pins and external digests; these must be authenticated outside the evidence bundle. Never accept self-supplied terminal anchors as authority.
- v193 verification of historical checkpoint publications does not itself replay the v191 SQLite incident evidence archive. v191 audit and v192 database checks remain additional forensic gates.
- Test signing keys are ephemeral fixtures. No production authorization or identity issuance is performed.
- Untrusted JavaScript Proxy behavior and mutable input objects are not inside this module's runtime integrity guarantee. Evidence should enter through a separate trusted and strict parser.

## Validation

```sh
node --test tests/v194-independent-transparency-receipts.test.js
npm test
```

17 targeted regression tests cover two-receiver evidence, stale anchors, missing receipts, replay, signature forgery, key reuse, receiver impersonation, altered publication contents, swapped receipt order, unauthorized fields and accessor rejection. Verify the exact GitHub Actions commit before claiming final PASS.

**GO-13 stays DRAFT / HOLD / DENY.**
