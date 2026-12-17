# PALACO INDUSTRIE v212 — Rotated-Witness Publication Archive Recovery & Independent Historical Database Reconciliation

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout, restoration, trust grant, or issuance.

## Full SQLite evidence audit with historically rotated checkpoint witnesses

`security/v212-rotated-publication-archive-reconciliation.js` combines v211's historically authenticated publication checkpoint witness succession with full, read-only re-evaluation of the v209 publication archive and underlying v204/v199 evidence.

`verifyRotatedPublicationArchive(filename, archiveId, forensicFile, recoveryFile, handoffs, history, initialPins, externalRosterTip, externalCheckpointTip, externalArchiveHead)` first checks the four-party Ed25519 witness succession transitions, historical revocation-by-retirement, correct witness epoch for each v210 signed checkpoint, signed checkpoint predecessor continuity, and externally authenticated separate witness roster and checkpoint terminal digests.

The verifier opens the existing v209 SQLite archive **read-only**, validates SQLite integrity, archive and source database bindings, exact historical snapshot sequences, SHA-256 predecessor and original evidence byte integrity, and strict immutable-prefix extension of the v208 signed forensic publication history.

For each historical v209 snapshot, it reruns `verifyForensicPublications` and the complete v207→v199 evidence verification pipeline, including v206 witnesses, v204 stored signed forensic audit receipts, original recovery evidence and downstream independent recipient receipts. Each historical v211 checkpoint is matched to its exact v209 archived snapshot by archive digest, v208 publication chain tip, publication count, recomputed v207 report digest, and v204 forensic archive digest. The final checkpoint must match the independently authenticated current v209 terminal head.

The only positive verdict is `ROTATED_PUBLICATION_ARCHIVE_MATCH_ONLY` — verified evidence consistency, **never authorization**.

## Limitations and conditions

- Initial v211 witness keys and independently authenticated external terminal roster, checkpoint and v209 archive hashes must be anchored outside the suspected evidence/database. Self-derived hashes offer no independent trust.
- Signing key fingerprints and independent signatures do not establish independently acting people, organizations or secure real-world key custody.
- Historical witness rotation is authenticated cryptographically; trusted wall-clock revocation, online public transparency, distributed consensus and legal receipt are not implemented.
- This module opens **existing** v209, v204 and v199 SQLite databases in read-only verification paths. It is not a standalone portable/source-free proof archive; SQL read-only is not disk-level zero-write forensic acquisition.
- The prototype assumes trusted strict JSON ingestion, intact Node internals and no concurrent in-process mutation of evidence. Malicious JS proxies or monkey-patched runtime builtins are out of scope.
- Historical v209 publication records must retain fixed underlying v207 forensic context. A newly changing v209 evidence root must use a separate independently anchored publication chain.
- No network delivery, transfer protocol, restore operation, or GO-13 release authorization is included.

## Validation

```sh
node --test tests/v212-rotated-publication-archive-reconciliation.test.js
npm test
```

20 targeted adversarial and positive regressions cover signed witness rotation across two v209 snapshots, static witness compatibility, forged/retired signers, missing transition records, stale external hashes, changed signed publication tips, counts and forensic source digests, checkpoint forks, deleted/corrupted v209 records, tampered original v204 and v199 evidence, and missing source archives.

**GO-13 remains DRAFT / HOLD / DENY.**
