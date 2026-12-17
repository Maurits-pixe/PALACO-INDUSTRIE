# PALACO INDUSTRIE v198 — Independent Recovery Publication Receipts & Cross-Witness Consistency

**GO-13: DRAFT / HOLD / DENY.** No production deployment, merge or authority grant.

## Independently pinned recovery publication receipts

`security/v198-independent-recovery-receipts.js` extends the complete v197 historical witness roster and v196 signed recovery checkpoint publication verification with **two separately signed, domain-separated Ed25519 recipient receipt chains**.

Every supplied v197 checkpoint publication is first reverified using the original external historical witness-roster tip and checkpoint terminal tip. A v198 publication fingerprint commits to the complete v197 publication statement and **both** original publisher signatures. Each recipient signs `[v198 domain, RECEIPT, archive identity, recipient identity, archive sequence, publication fingerprint, predecessor receipt digest]`. The verifier then requires an exact complete ordered receipt for **every** verified publication in **both** recipient chains, each anchored to a separately authenticated final receipt digest.

Receiver public keys must be canonical, individually pinned, distinct from each other and **distinct from every retired or currently active v197 witness key**. Missing, forged, duplicated, reordered, stale, mismatched and accessor-based evidence fails closed. Success is only `INDEPENDENT_RECOVERY_RECEIPTS_ONLY`, not authorization.

`detectRecoveryReceiptSplitView` independently validates **two** full publication-and-receipt histories against their own externally supplied terminal checkpoint and receipt anchors, then compares authenticated archive digests at shared sequence numbers. A disagreement yields `RECOVERY_RECEIPT_SPLIT_VIEW_DETECTED`; lack of an observed conflict yields `NO_RECOVERY_RECEIPT_CONFLICT_ONLY`. Neither result establishes global consensus or the correct branch.

## Security assumptions and limitations

- The operator must independently authenticate the historical v197 trust roster, both receiver identities/public keys, and each separately supplied receiver/checkpoint end anchor. Accepting self-declared anchors from untrusted evidence is insecure.
- Two different receiver keys do **not** prove two separate individuals or organizations, actual receipt delivery, review, reliable wall-clock timestamps, or absence of collusion.
- This module **does not** provide remote dissemination, durable public transparency storage, gossip, remote trust-anchor distribution, network acknowledgment or automatic discovery of unpublished split views. These are signed proof objects, not a live publication service.
- This verifier is memory-only. v195 SQLite archival and v196 forensic recovery remain separate checks; the module neither persists v198 receipts nor mutates an archive.
- Cross-view comparisons require both separately authenticated complete histories. The module does not adjudicate which side is authoritative.
- Inputs should be loaded with a trusted strict JSON parser. Hostile Proxies, runtime monkey-patching and concurrent in-process mutation are beyond this prototype's assured runtime boundary.
- Passing v198 verification does **not** authorize GO-13 release, access, issuance, merging or production deployment.

## Tests

```sh
node --test tests/v198-independent-recovery-receipts.test.js
npm test
```

19 new positive and adversarial tests cover independent receivers, each signed history, forged signatures, repeated/retired keys, replay and receipt order, missing and substituted receipts, forged historical roster endpoints, invalid checkpoint trust, accessor rejection and cross-view publication divergence.

**GO-13 remains DRAFT / HOLD / DENY.**
