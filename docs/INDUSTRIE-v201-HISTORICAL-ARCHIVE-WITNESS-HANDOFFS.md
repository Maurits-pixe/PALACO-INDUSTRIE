# PALACO INDUSTRIE v201 — Historical Archive Witness Succession & Handoff Consistency

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout, restoration, trust grant, or issuance.

## Independent archive witness history

`security/v201-historical-archive-witness-handoffs.js` validates an externally authenticated historical Ed25519 witness-roster chain for the v200 recovery receipt archive handoff checkpoints. An initial pair of externally pinned public keys establishes the genesis roster digest. Each successive roster transition domain-separately commits to the archive identity, a strictly consecutive epoch, previous roster digest and the two incoming public keys. **Both outgoing and both incoming witnesses** must sign exactly the same transition; witness identities and public keys cannot be reused after retirement.

The authenticated terminal roster digest must be obtained independently from the supplied history. Falsified or missing transition attestations, repeated signer identities, signer substitution, wrong predecessor links, historical truncation and key reuse are denied.

## Signed handoffs under historical authorization

`verifyHistoricalHandoffs` verifies the original v200 checkpoint signatures against the exact two witnesses who were active at the specified roster epoch. It also checks complete v200 predecessor continuity, archive identity, monotonically increasing archive sequence and nondecreasing roster epochs. The final v200 checkpoint digest is compared against a separately authenticated external endpoint.

The result `HISTORICAL_ARCHIVE_HANDOFF_ONLY` means cryptographic evidence consistency, not release authorization. No new v200 checkpoint format or signing domain is introduced.

`detectHistoricalHandoffSplitView` authenticates two complete histories independently, then detects discrepancies at a shared archive sequence across the **archive digest, underlying recovery checkpoint end anchor, or either recipient receipt head**. It returns `HISTORICAL_HANDOFF_SPLIT_VIEW_DETECTED` for conflicting evidence, not a decision selecting one branch.

## Limits of this build phase

- The final roster and checkpoint hashes, plus the initial public keys, must be pinned via separately authenticated channels, not copied from the suspect evidence itself.
- Two different cryptographic keys do not establish two independent legal organizations or human reviewers. The code does not prove trustworthy key custody, actual time of revocation, compromise absence, or third-party publication.
- v201 is an **in-memory signed history verifier**. It does **not** independently open v199 SQLite and replay the v198 signed receipt archive. For end-to-end forensic reliance, independently audit the stored v199 archive with authenticated head and use v200's archive handoff verification when the same original witness roster applies. A unified database-handoff verifier with rotated witnesses is future scope.
- Earlier checkpoints signed before a verified transition remain historically valid as evidence. Retired keys are rejected for newer roster epochs; rollback to earlier epochs is denied.
- It does not publish checkpoints, manage external witnesses, contact a public transparency network, or generate external trust anchors.
- Input should pass a strict trusted JSON parser. Hostile JS Proxy values, monkey-patched crypto APIs and concurrent in-process mutation are beyond this prototype.
- No positive forensic verdict grants permission for merge, deployment, account issuance or GO-13 release.

## Validation

```sh
node --test tests/v201-historical-archive-witness-handoffs.test.js
npm test
```

21 regressions cover dual-old/dual-new four-signature succession, retired key and ID reuse, forged transition signatures, roster truncation, historical checkpoint signatures, wrong roster epochs, checkpoint forks, independent terminal anchors, and cross-view archive, recovery endpoint and recipient-head conflicts.

**GO-13 stays DRAFT / HOLD / DENY.**
