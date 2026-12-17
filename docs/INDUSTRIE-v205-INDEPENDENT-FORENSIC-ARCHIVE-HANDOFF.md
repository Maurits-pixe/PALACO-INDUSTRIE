# PALACO INDUSTRIE v205 — Independent Forensic Archive Checkpoint & Dual-Auditor Evidence Handoff

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout, restoration, trust grant, or issuance.

## Independent signatures binding forensic archive and audit receipts

`security/v205-independent-forensic-archive-handoff.js` validates an externally anchored, domain-separated sequence of **two independently signed Ed25519 checkpoints** for the v204 durable forensic audit archive.

Each signed checkpoint commits to the exact forensic archive identity and v204 snapshot sequence, the archive SHA-256 chain digest, the previous v205 signed checkpoint digest, the **final v203 dual-auditor receipt-chain digest**, the verified audit entry count, and the digest of the independently recomputed v202 forensic report. Both archive witness signatures must verify under two distinct externally pinned canonical Ed25519 public keys. A separate externally authenticated terminal v205 checkpoint digest is mandatory.

## Independent offline forensic handoff

`verifyArchiveHandoff(filename, archiveId, recoveryFile, checkpoints, pins, externalCheckpointTip, externalArchiveHead)` opens the **existing** v204 SQLite audit archive read-only. It verifies database identity and the underlying v199 recovery-source file binding, SQLite integrity, every historical v204 snapshot, original evidence serialization and complete v204 SHA-256 predecessor chain.

For **each** historical v204 snapshot, it reruns `verifyForensicAuditReceipts`: this verifies both v203 independent signed auditor receipts, historical audit receipt continuity, and the **entire v202 rotated-witness forensic archive check**, including original v199 archived recovery evidence, v201 witness transitions and two v198 recipient receipt histories. The verifier also requires signed v205 checkpoints to match exactly their historical v204 archive digest, v203 audit terminal receipt tip, audit count and recomputed report digest. The final checkpoint must match the independently authenticated current v204 head.

The only positive verdict is `INDEPENDENT_FORENSIC_ARCHIVE_HANDOFF_ONLY`. It is forensic evidence consistency, not a deployment or restoration authorization.

## Trust boundaries and limitations

- The initial v205 checkpoint witness keys, terminal v205 checkpoint digest, terminal v204 archive digest, and all historical v199–v203 verification pins and external anchors must be obtained and authenticated **separately** from the untrusted v204 SQLite database.
- A key pair does not prove organizational independence, actual network delivery, trusted wall-clock timing, human review or any publishability of the checkpoint.
- v205 checkpoints have two fixed witness keys. Historical witness key rotation/revocation for this latest checkpoint layer is future work.
- The module does not publish checkpoints, deliver portable binary bundles, perform consensus, guarantee off-host durability or automatically reconcile global transparency split views. The signed handoff object and keys can be supplied separately, but the **v204 database and its v199 source must be locally accessible**, so this phase does not implement a standalone self-contained portable proof package.
- Full audit is read-only at the SQLite connection level, not proof of disk-level forensic zero-write acquisition; WAL sidecars and filesystem integrity depend on the host.
- Evidence is assumed to enter through a strict trusted JSON boundary. Hostile JS Proxies, monkey-patched Node builtins and concurrent in-process mutation are beyond this prototype.
- The v204 historical audit snapshots are expected to preserve one fixed v202 forensic report and fixed underlying trust roots. Changing the underlying recovery archive state requires a separately authenticated new chain.

## Tests

```sh
node --test tests/v205-independent-forensic-archive-handoff.test.js
npm test
```

20 targeted positive/adversarial tests cover valid independent dual-witness checkpoint histories, exact audit tip, count and report binding, forged witness signatures, reused key identities, fork/replay and missing terminal checkpoints, stale external anchors, deleted or altered v204 snapshots, tampered v199 source evidence, missing SQLite files, authority-field injection and accessors.

**GO-13 remains DRAFT / HOLD / DENY.**
