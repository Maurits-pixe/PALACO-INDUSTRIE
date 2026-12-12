# PALACO INDUSTRIE v206 — Historical Forensic Checkpoint Witness Succession & Independent Handoff Reconciliation

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout, restoration, trust grant, or issuance.

## Historical Ed25519 archive-checkpoint witness succession

`security/v206-historical-forensic-checkpoint-witness.js` extends the **v205 signed forensic archive checkpoint protocol** with an independently authenticated historical witness register.

The initial exactly two Ed25519 witness public keys are separately pinned. Every roster transition includes a consecutive epoch, previous historical roster digest and two entirely new public keys. Exactly **two outgoing and two incoming independent witness signatures** must cover the same canonical domain-separated transition. A key ID or public-key fingerprint cannot be reused after retirement, and an external terminal roster digest must match the complete verified transition history.

Each existing v205 checkpoint is independently verified under the exact two authorized keys of its historical `rosterEpoch`. Handoff epoch rollback, checkpoint replay, invalid prior digest, forged signatures and retired signers are rejected. The complete signed checkpoint history must match an externally authenticated terminal v205 checkpoint digest.

`detectHistoricalHandoffSplitView` authenticates **two complete histories separately** against their own externally supplied terminal checkpoint digests, then compares signed evidence at shared v204 archive snapshot sequence numbers. Conflicts in **v204 archive digest, terminal v203 auditor receipt tip, signed audit-entry count or independently computed v202 report digest** return `FORENSIC_HANDOFF_SPLIT_VIEW_DETECTED`. Unobserved conflicts are classified as `NO_FORENSIC_HANDOFF_CONFLICT_ONLY`, which is not consensus or proof that no remote fork exists.

## Verification scope and limitations

- The v206 module checks in-memory signed v205 checkpoint objects, the historical Ed25519 witness roster, their predecessor continuity, and externally pinned final hashes. It **does not independently open** the v204 and v199 SQLite databases in this phase.
- A complete forensic investigation must additionally verify the underlying v205/v204/v203/v202 evidence against the independently authenticated archive head. The existing v205 database handoff verifier supports a fixed witness pair, so an integrated full-database check **across v206 witness rotations remains future work**.
- External roster and checkpoint hashes, plus the initial public keys, must be independently authenticated. If they originate solely from suspect evidence, neither historical anti-rollback nor independent root assurance can be claimed.
- Four cryptographic signatures do not establish four separate human reviewers, key custody protection, organizational independence, actual date of key compromise, a trusted timestamp or external publication.
- v206 does not provision witness keys, publish network attestations, distribute off-host trust anchors, operate gossip/consensus, or grant authorization.
- Inputs are expected from strict trusted JSON ingestion. Hostile Proxies, monkey-patched Node builtins and concurrent in-process mutation are beyond this prototype.
- Positive verdicts classify verified evidence only and **never authorize GO-13 release**.

## Regression scope

```sh
node --test tests/v206-historical-forensic-checkpoint-witness.test.js
npm test
```

25 targeted tests cover valid initial witness anchor, four-party signed succession, forged departing/incoming endorsements, retired key/identity reintroduction, missing historical roster evidence, changed predecessor hashes, forged and retired checkpoint signers, checkpoint and epoch rollback, external tip mismatch, divergent signed v204 archive digests, v203 audit tips and counts, recomputed v202 report mismatch, and strict shape rejection.

**GO-13 remains DRAFT / HOLD / DENY.**
