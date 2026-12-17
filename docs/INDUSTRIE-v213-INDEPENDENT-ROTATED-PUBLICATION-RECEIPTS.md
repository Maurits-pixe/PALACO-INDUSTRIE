# PALACO INDUSTRIE v213 — Independent Rotated-Witness Publication Recovery Attestation & Historical External Receipt Chain

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout, restoration, trust grant, or issuance.

## Independent externally signed receipts for recomputed v212 evidence

`security/v213-independent-rotated-publication-receipts.js` recomputes the complete v212 read-only SQLite verification of the **v209 publication archive**, v211 rotated checkpoint witnesses, v210 publication archive checkpoints, v208 signed publication history, v207 rotated forensic evidence, v204 stored audit receipts and original v199 recovery records, before accepting any v213 receipt.

The domain-separated v213 report SHA-256 digest binds the exact archive identity, v209 archive head, v211 roster and checkpoint hashes, original recomputed forensic report hash, and verified publication/snapshot/checkpoint counts.

For each historical v213 receipt record, **two distinct independently pinned Ed25519 public keys** sign their own recipient-ID-bound message. Each receipt commits to the recomputed report digest and archive, roster and checkpoint trust endpoints and also links to the digest of the preceding full signed receipt. Sequence numbers must be contiguous from 1, every individual signature must verify, and the final signed receipt digest must match an **independently authenticated external terminal receipt anchor**.

The public key fingerprints of v213 recipients are checked against **all historical and current v211 checkpoint witness keys** and against one another. Receipt signer keys are not automatically screened against every lower-layer publisher or recovery-recipient key.

The positive verdict `INDEPENDENT_ROTATED_PUBLICATION_RECEIPTS_ONLY` means cryptographic and structural evidence consistency, not authorization.

`detectExternalReceiptSplitView(left,right)` independently replays **both entire v213 histories** using each branch's separately authenticated external trust endpoints. It compares verified v212 report, archive, roster and checkpoint hashes and returns `EXTERNAL_RECOVERY_RECEIPT_SPLIT_VIEW_DETECTED` if they differ. Distinct signed receipt bytes alone do not prove inconsistent forensic evidence.

## Limitations and security boundaries

- **No network delivery occurs.** A signed external receipt object is cryptographic evidence of possession of the signing key, **not proof** that a separate human or institution actually received or independently reviewed the underlying data.
- The module does not publish to a network, create a transparency ledger, guarantee off-host durability or establish a trusted timestamp.
- The v213 receipt chain attests **repeated confirmations of one fixed current v212 report**. Evolving v209 archive heads require independent authenticated report contexts and histories, not silent root substitution.
- The initial v211 public keys, all v199–v212 external trust anchors, and the final v213 receipt digest must be independently authenticated outside the suspect local archives. Self-sourced local hashes are not independent trust roots.
- Full verification requires read-only access to the existing v209, v204 and v199 SQLite databases. This is not a standalone portable/source-free proof archive.
- Two distinct Ed25519 public keys do not prove independent persons, organizational separation, compromise-free custody or a trusted wall-clock time.
- Strict JSON ingestion and trusted Node builtins are assumed. Hostile JS Proxy values, monkey-patched runtime functions and concurrent in-process mutation remain out of scope.
- None of the positive forensic or publication verdicts grants GO-13 release authority.

## Validation

```sh
node --test tests/v213-independent-rotated-publication-receipts.test.js
npm test
```

25 targeted positive/adversarial tests cover historical valid external receipt chains, forged and duplicated signatures, wrong external anchors, replay and truncation, changed report, archive, witness-roster, checkpoint or publication count bindings, source v209/v199 corruption, authority injection, accessors and independently authenticated branch comparisons.

**GO-13 remains DRAFT / HOLD / DENY.**
