# PALACO INDUSTRIE v202 — Rotated-Witness Archive Recovery & Independent Forensic Reconciliation

**GO-13: DRAFT / HOLD / DENY.** No production recovery, merge, deployment, credential issuance or trust grant.

## Independent read-only recovery with rotated archive witnesses

`security/v202-rotated-witness-forensic-recovery.js` combines v201's independently anchored historical archive witness succession with a complete read-only forensic replay of the v199 durable recovery receipt archive. Verification requires independently authenticated initial v201 witness keys, terminal historical witness-roster digest, terminal v200 handoff checkpoint digest and final v199 archive digest.

`verifyRotatedArchiveRecovery(filename, archiveId, handoffs, history, initialPins, externalRosterTip, externalHandoffTip, externalArchiveHead)` first authenticates **every v201 witness transition** (two outgoing and two incoming Ed25519 signatures per succession), then checks each v200 handoff checkpoint signature against its exact historical witness epoch.

The verifier opens the existing v199 SQLite file using a read-only database connection, checks SQLite integrity, and replays all durable snapshots: complete SHA-256 chain, exact original snapshot bytes, archive identity, v197 witness/publication signatures, and both independent v198 recipient receipt histories. Every subsequent snapshot must strictly extend the historical signed publications and recipient receipts without rewriting previous evidence or changing historical underlying receipt keys. Each v201 historical handoff is matched to the exact v199 archived snapshot digest, v197 recovery checkpoint tip and the **two independently verified v198 recipient receipt heads** at its sequence.

No checkpoint may claim receipt evidence at uninitialized genesis. The terminal checkpoint must attest to the final archived state. Success returns `ROTATED_WITNESS_FORENSIC_MATCH_ONLY`, which is a read-only evidence classification, not authorization.

## Trust boundaries and remaining limitations

- Caller-supplied historical trust roots and final archive, roster and handoff anchors MUST be authenticated independently of the untrusted database. If an attacker can control the outside trusted anchors as well as local evidence, integrity guarantees do not hold.
- Historical v197 publication and v198 recipient keys contained in stored evidence are reverified cryptographically, but independent real-world custody/organizational separation is **not** established by this module.
- A four-signature rotation proves four separate private keys endorsed the transition, not that four independent people or institutions performed a review.
- This module **does not restore databases** or operate a network publisher, transparency log, external archive witness channel, independent root-distribution service or real-time fork-gossip service.
- It does not establish a trusted timestamp of a key transition, investigate historical key compromise, or prove that signed receipt content was actually delivered to an independent remote service.
- The verifier uses SQLite read-only transactions; this is not forensic disk-level zero-write imaging. SQLite WAL sidecars and filesystem integrity require operational controls.
- Evidence is assumed to enter through a trusted strict JSON ingestion boundary. Hostile Proxies, monkey-patched Node internals and concurrent in-process mutation are beyond this prototype.
- Archived v197 historical rosters and v198 receiver keys remain fixed between v199 snapshots; rotation of these lower-level parties requires its own historical extension protocol.

## Validation

```sh
node --test tests/v202-rotated-witness-forensic-recovery.test.js
npm test
```

16 new positive and adversarial tests cover two authenticated archive snapshots with an independent v201 witness rotation, no-rotation compatibility, stale external anchors, forged rotation signatures, truncated rosters, retired witness signatures, both receiver endpoint and recovery endpoint substitutions, forged archive digests, missing terminal checkpoints, changed/deleted v199 evidence, invalid checkpoint links, and missing databases.

**GO-13 remains DRAFT / HOLD / DENY.**
