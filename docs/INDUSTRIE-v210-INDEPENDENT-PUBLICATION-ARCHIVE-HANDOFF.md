# PALACO INDUSTRIE v210 — Independent Forensic Publication Archive Checkpoints & Historical Handoff

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout, restoration, trust grant, or issuance.

## Independent Ed25519 checkpoints for the v209 publication archive

`security/v210-independent-forensic-publication-archive-handoff.js` validates an externally anchored, domain-separated history of **two-witness Ed25519 signed checkpoints** of the v209 durable forensic publication archive.

Each signed checkpoint binds archive identity, v209 snapshot sequence, exact v209 SHA-256 archive digest, preceding signed v210 checkpoint digest, v208 signed publication receipt-chain tip, total verified publication count, recomputed v207 forensic report digest, and its v204 forensic archive digest.

Exactly two distinct externally pinned canonical Ed25519 checkpoint witness public keys must sign the canonical checkpoint payload. Checkpoint predecessor continuity is verified from the separately derived genesis. The final signed checkpoint digest must match an **independently authenticated external checkpoint endpoint**.

## Read-only full-history handoff

`verifyArchiveHandoff(filename, archiveId, forensicFile, recoveryFile, checkpoints, pins, externalCheckpointTip, externalArchiveHead)` opens the **existing** v209 SQLite publication archive read-only. It checks SQLite integrity, the binding to the original v204 and v199 source files, exact number and sequence of snapshots, original evidence serialization, SHA-256 predecessor continuity and fixed historical trust-root/publication-prefix extension.

For every v209 archived snapshot, it reruns `verifyForensicPublications`—thereby revalidating all v208 signed public publication evidence, the v207 rotated forensic archive check, v206 historical witness succession, v205 archive checkpoints, v204 audit snapshots, v203 auditor receipts, v202 recovery checks and the underlying v199 signed-recovery evidence. Each v210 checkpoint is compared against the exact v209 stored archive digest, v208 publication chain tip and publication count, v207 report digest, and v204 forensic source digest at its corresponding sequence. The terminal checkpoint must attest to the **current externally anchored** v209 archive head.

Only `INDEPENDENT_FORENSIC_PUBLICATION_ARCHIVE_HANDOFF_ONLY` denotes a cryptographically consistent read-only handoff. It grants no authorization.

## Trust boundaries and limitations

- Caller-supplied initial witness keys, terminal v210 checkpoint digest and v209 archive head must come from independently authenticated channels. A hash copied from the suspect database does **not** confer independent trust.
- Witness keys in v210 remain fixed across the full signed checkpoint history. Historical rotation and revocation for this latest checkpoint layer are future scope.
- The verifier requires local access to both v209 and its original v204/v199 SQLite source archives. It is **not** a standalone source-free transferable proof bundle.
- The module does not publish checkpoints, send or receive a network transfer, implement an external transparency log, prove actual third-party receipt, trusted wall-clock timestamps, organizational separation, or independent review by a human.
- A SQLite read-only connection is not equivalent to disk-level zero-write forensic imaging. Host filesystem and WAL controls remain necessary.
- The prototype expects strict JSON ingestion and a trusted Node runtime. Malicious JS Proxy values, monkey-patched Node internals and concurrent in-process mutation are beyond its guarantee.
- This module is **verification only** and cannot restore production databases or authorize GO-13 release.

## Validation

```sh
node --test tests/v210-independent-forensic-publication-archive-handoff.test.js
npm test
```

22 adversarial and positive regressions cover signed terminal snapshot handoff, multi-checkpoint continuation, forged/duplicate signatures and witness keys, historical checkpoint predecessor forks, external anchor rollback, audit/publication/report digest substitutions, deleted or modified v209 snapshots, original v204/v199 corruption, missing database files, and authority field/accessor injection.

**GO-13 remains DRAFT / HOLD / DENY.**
