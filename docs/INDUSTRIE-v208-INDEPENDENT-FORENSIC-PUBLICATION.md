# PALACO INDUSTRIE v208 — Independent Rotated-Witness Forensic Recovery Attestation & Historical Audit Publication

**GO-13: DRAFT / HOLD / DENY.** No production release, merge, restoration, trust grant or issuance.

## Fully replayed v207 forensic attestation

`security/v208-independent-forensic-publication.js` recomputes the **entire** v207 read-only forensic SQLite verification (v206 historical witness succession, v205 signed checkpoints, v204 stored audit snapshots, v203 signed auditor receipts, v202 and v199 recovery evidence) before accepting any v208 publication.

The domain-separated v208 report digest binds exact archive ID, v204 archive digest, v206 roster terminal digest, v205 terminal checkpoint digest, v202 recomputed forensic report digest, verified archive snapshot and checkpoint counts, and verified v203 audit entry count.

## Two independently authenticated signed publication receipts

Each historical v208 publication record contains a consecutive sequence beginning at 1, the **same current recomputed v207 forensic report digest** and all relevant external trust endpoints, plus a hash of the preceding independently signed publication record. Two independently pinned Ed25519 publication keys sign their own publisher-ID-separated attestation payloads. The verifier rejects keys reused by **any historically authorized v206 checkpoint witness**, invalid or duplicated publisher IDs, noncanonical signatures, report substitutions, timeline forks and missing records. The terminal publication digest must match an **independently authenticated external publication end anchor**.

`verifyForensicPublications` returns `INDEPENDENT_FORENSIC_PUBLICATION_EVIDENCE_ONLY` only after all v207 verification layers and every v208 signature agree.

`detectForensicPublicationSplitView` separately recomputes and authenticates **both** complete forensic/publication histories under independently supplied per-branch anchors, then compares their verified report hashes, archive heads, checkpoint heads and roster heads. A disagreement returns `FORENSIC_PUBLICATION_SPLIT_VIEW_DETECTED`. Different publication signatures alone do not prove a contradictory forensic history.

## Explicit limits

- **No network publication is performed**. "Publication" here means an offline, signed, externally verifiable publication *evidence object*; actual delivery or publication to third parties is not established.
- The module requires direct, read-only access to the v204 and underlying v199 SQLite databases. It is not a fully portable proof package independent of source databases.
- The currently supported v208 chain attests **repeated confirmations of one fixed current v207 report**, not historical changes between different archived v207 states. Evolving archive state needs a separate independently anchored chain or a future historical state-transition protocol.
- External initial key pins and v199–v208 trust anchors must be authenticated outside of the suspect evidence. A value copied from the suspect archive itself cannot serve as an independent anchor.
- Distinct keys do not prove independently acting organizations/humans, receipt of a transmission, trusted wall-clock timestamps, or uncompromised key custody. v208 keys are screened against historical v206 checkpoint witnesses, not automatically against every lower-layer auditor or recovery recipient key.
- Offline verification does not create global consensus, an external transparency network, durable third-party storage, or authority to release GO-13.
- Trusted strict JSON ingestion and Node runtime are assumed. Hostile JS Proxies, monkey-patched Node internals and concurrent mutation are outside the prototype's integrity assurance.

## Validation

```sh
node --test tests/v208-independent-forensic-publication.test.js
npm test
```

25 targeted tests cover valid independent publication proofs, historical replay and truncation, duplicate or untrusted publisher keys, forged signatures, inconsistent report/roster/checkpoint/archive anchors, modified v204/v199 snapshots, accessor/authority injection, and separately authenticated split-view comparisons.

**GO-13 remains DRAFT / HOLD / DENY.**
