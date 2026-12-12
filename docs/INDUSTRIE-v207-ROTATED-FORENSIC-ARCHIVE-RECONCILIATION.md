# PALACO INDUSTRIE v207 — Rotated-Witness Forensic Archive Recovery & Independent Historical Database Reconciliation

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout, restoration, trust grant, or issuance.

## Independent forensic SQLite reconciliation after witness succession

`security/v207-rotated-forensic-archive-reconciliation.js` combines v206's independently authenticated historical witness-succession verification with complete, read-only re-evaluation of the v204 durable forensic audit archive and its v199 recovery source.

`verifyRotatedForensicArchive(filename, archiveId, recoveryFile, handoffs, history, initialPins, externalRosterTip, externalCheckpointTip, externalArchiveHead)` validates historical v206 four-signature witness transitions, retired witness exclusion, the historical v205 checkpoint chain, and two independent external terminal hashes (historical roster/checkpoints). It opens the existing v204 SQLite file read-only, verifies SQLite integrity, every immutable-at-API-level SHA-256 snapshot link, and every signed v203 audit receipt. Each signed audit receipt triggers the original v202 full forensic verification, which includes v201 historical checkpoint witnesses, v199 archive history, v197 publications and both independent v198 receipt chains.

Each signed historical v205 checkpoint is independently matched against its exact stored v204 sequence, archive SHA-256 digest, final dual-auditor v203 receipt-chain digest, signed audit entry count, and recomputed v202 report digest. The final checkpoint must bind the current externally authenticated v204 archive head. Missing or substituted evidence, forged historical attestations and stale external endpoints are rejected.

The only positive verdict is `ROTATED_FORENSIC_ARCHIVE_MATCH_ONLY`, which is **evidence classification, not authorization**.

## Limitations and required independent controls

- The initial v206 witness public keys and external roster, checkpoint and archive terminal digests must be authenticated outside of the local evidence sources. Copying these values from untrusted SQLite eliminates independent anti-rollback.
- This is a read-only **SQLite verification**, not zero-write disk forensics or portable source-free proof verification. Both original v204 and underlying v199 database files must be available to the verifier.
- Historical v206 witness succession is verified cryptographically, but four separate signatures do not establish four independent people/organizations, secure key custody, trusted time, or actual real-world witness revocation.
- Auditor identity and independence are pinned according to lower-layer policies. v207 does not independently prove a network delivery or publish an immutable global transparency entry.
- No network transparency log, external witness publication, off-host retention, cross-host consensus, restore operation, or deploy authorization is implemented.
- Strict JSON ingestion and trusted Node runtime are assumed. Hostile Proxies, monkey-patched Node internals and concurrent in-process mutation are beyond this prototype.
- The underlying v204 archive enforces one fixed v202 forensic report context throughout its signed receipt-extension history.

## Tests

```sh
node --test tests/v207-rotated-forensic-archive-reconciliation.test.js
npm test
```

18 regression tests cover two SQLite archive snapshots with independently approved witness rotation, no-rotation backward compatibility, stale external anchors, forged witness transition approval, retired signer misuse, altered v203 audit receipt tip, count, v202 report hash, v204 archive digest, v205 predecessor forks, deleted/corrupted historical v204 snapshots, tampered original v199 source records and absent databases.

**GO-13 remains DRAFT / HOLD / DENY.**
