# PALACO INDUSTRIE v192 — Independent Incident Checkpoint Witness & Split-View Registry Guard

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout, release decision, delegated authority, or external key issuance.

## New independent checkpoint protocol

`security/v192-independent-checkpoint-witness.js` adds a separately signed v192 checkpoint history on top of v191's durable local SQLite incident register. Each checkpoint commits to the register identity, v191 sequence, v191 register digest and previous v192 checkpoint digest, domain-separated with `PALACO-INDUSTRIE/v192/incident-checkpoint-witness/1`. Every checkpoint requires **two signatures from different, independently pinned Ed25519 public keys**, and the final signed checkpoint digest must match an **externally authenticated terminal anchor**.

The verifier rejects missing or duplicate witness identities, witness key reuse, invalid signatures, malformed/accessor-based evidence, rollback, record substitution, altered predecessor checkpoint digests, and an endpoint that does not match the independently supplied final checkpoint anchor.

`verifyCheckpointAgainstRegistry` opens an existing v191 SQLite file read-only, checks SQLite integrity, recomputes **all** stored v191 incident-chain hashes and evidence-archive digests, checks every signed checkpoint against the incident digest at its sequence, and requires a signed checkpoint at the current persisted head. The final output is only `CHECKPOINT_REGISTRY_MATCH_ONLY`.

`detectCheckpointSplitView` independently validates *both* checkpoint histories against their separately authenticated terminal tips. If they contain different register digests at the **same sequence**, the result is `CHECKPOINT_SPLIT_VIEW_DETECTED`. Otherwise the result is `NO_COMMON_CHECKPOINT_CONFLICT_ONLY`. These verdicts are evidence classifications, not authorization or consensus.

## Assumptions and limitations

- The checkpoint signing private keys, witness identities, approved governance, and independent final anchors must be established outside the received evidence. Test keys are ephemeral fixtures. Two distinct keys do not prove two independent organizations.
- The module does not publish checkpoints, deliver transparency gossip, monitor unseen split views, or maintain a durable independent external witness ledger. Conflicts can only be detected when both differently signed histories and independently authenticated tips have been collected.
- Signed checkpoint records attest to a *registry digest*; the local audit verifies SQLite row-chain consistency and archive-byte hashes but does not independently re-run **every v190 investigator/reviewer signature**. That fuller incident evidence revalidation is available via v191's `audit`, which also requires independent authenticated head input. Both controls are required for an end-to-end forensic review.
- This module uses a read-only SQLite connection and cannot authorize incident acceptance or mutation. WAL/SHM filesystem handling and physical storage integrity require deployment-specific assurances.
- The checkpoint sequence may have gaps (periodic sampling), but each checkpoint must follow an earlier checkpoint digest, progress monotonically, and bind to the exact recorded v191 sequence.
- Independent anchoring of the signed final checkpoint digest is mandatory to resist attacker-controlled truncation, substitution and rollback.
- This is a standalone local proof-of-concept; durability under abrupt power loss, multi-host consistency, cross-signing policies, signer revocation and active transparency distribution still need further work.

## Validation

```sh
node --test tests/v192-independent-checkpoint-witness.test.js
npm test
```

20 new regressions test genesis binding, dual witness signatures, monotone checkpoints, forged witnesses, wrong registry identities, rollback/fork, authenticated tip mismatch, conflicting signed heads, missing files and local tampering. Confirm actual GitHub Actions results for the exact last commit.

**GO-13 stays DRAFT / HOLD / DENY.**
