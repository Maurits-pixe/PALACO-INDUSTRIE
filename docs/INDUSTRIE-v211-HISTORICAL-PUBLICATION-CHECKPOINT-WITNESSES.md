# PALACO INDUSTRIE v211 — Historical Publication Checkpoint Witness Succession & Independent Split-View Reconciliation

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout, restoration, trust grant, or issuance.

## Historical Ed25519 publication checkpoint witness succession

`security/v211-historical-publication-checkpoint-witness.js` extends the **v210 signed publication archive checkpoint format** with a history of independently authenticated witness-key successions. It retains the v210 checkpoint payload exactly; each checkpoint is associated with its separately supplied signed-roster epoch.

Two starting Ed25519 witness public keys must be independently pinned. Every roster rotation requires a canonical transition binding the archive ID, a consecutive epoch, previous historical roster digest and two entirely new Ed25519 public keys. Exactly **two departing and two incoming distinct keys** must sign each rotation, and no retired ID or key fingerprint may ever be reintroduced. An independently authenticated external terminal roster digest is mandatory.

The verifier checks **all historical v210 checkpoint signatures under the two keys valid for their epoch**, with monotonic witness epochs, increasing archive snapshot sequence numbers, unbroken signed checkpoint predecessor hashes and an independently authenticated terminal v210 checkpoint digest. A checkpoint signed by a retired or unknown key fails.

The independent split-view function separately verifies **two complete historical signed checkpoint histories** against their own externally supplied terminal digests. It compares records at the same v209 archive snapshot sequence and reports `PUBLICATION_HANDOFF_SPLIT_VIEW_DETECTED` if any of the v209 archive digest, v208 signed publication receipt tip, signed publication count, recomputed v207 forensic report digest or underlying v204 forensic archive digest differ. Matching observed records return `NO_PUBLICATION_HANDOFF_CONFLICT_ONLY`. These verdicts describe **observed** evidence, not proof of global consensus.

## Limitations and required independent controls

- This v211 module authenticates the **in-memory signed witness roster and v210 checkpoint histories**. It does **not** open SQLite or reverify the actual v209/v204/v199 archived data. For comprehensive handoff validation, perform a separate v210 read-only database check. **Full v209 database replay across v211 rotated keys remains future scope**, because v210's existing standalone validator assumes a fixed witness pair.
- The initial root keys, final roster hash and both independent terminal checkpoint hashes must be authenticated outside of any suspect local database or provided untrusted evidence. Self-supplied values are not independent trust anchors.
- Cryptographic signature uniqueness is not evidence that four separate organizations or humans acted independently, that historic key compromise is impossible or that retirement happened at an independently established time.
- v211 does not publish checkpoints, issue keys, send external transfers, run a global transparency network or guarantee off-host durability.
- Strict JSON ingestion and a trusted Node runtime are assumed. Hostile Proxies, monkey-patched Node internals and concurrent in-process mutation are out of scope.
- This module **never grants GO-13 release authority**.

## Regression tests

```sh
node --test tests/v211-historical-publication-checkpoint-witness.test.js
npm test
```

27 targeted tests cover valid initial witness anchoring, signed four-party succession, forged departing/incoming endorsements, retired signer/key-ID reintroduction, missing roster history, rollback and signature substitution, invalid witness epochs, mismatched independent terminal anchors, publication/count/forensic archive/report divergence, and strict shape rejection.

**GO-13 remains DRAFT / HOLD / DENY.**
