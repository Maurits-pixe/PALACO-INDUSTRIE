# PALACO INDUSTRIE v198 — Durable Split-View Conflict Evidence & Recipient-Bound Offline Handoff

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout or P.P. issuance.

## Evidence contract
- `security/v198-durable-conflict-handoff.js` verifies two complete v197 signed witness histories against caller-supplied independent witness keys and independently pinned genesis and latest history anchors.
- An incident is eligible for archival only if **distinct witnesses have authenticated conflicting policy digests for the same epoch**. Merely different epochs are not incidents.
- The SQLite register uses WAL, synchronous FULL, BEGIN IMMEDIATE and atomic head compare-and-swap to append one conflict, full JSON evidence archive and SHA-256 linkage. Incident identity is derived from the witness pair, epoch and signed history heads. Replays and stale predecessors are denied.
- `audit(authenticatedHead)` checks the database integrity, exact externally provided head, complete hash chain and re-verifies archived signatures and conflicting claims.
- `exportHandoff(sequence,recipientId,authenticatedHead)` creates a bounded recipient-labelled offline archive; `verifyHandoff(...)` checks its evidence bytes, signed witness histories, identity and external-head equality.
- All successful verdicts include `authorization: DENY`.

## Unresolved security boundaries
The handoff does **not** contain an independently authenticated inclusion proof binding its selected row to the claimed registry head; a recipient must verify the full register or obtain a separate signed inclusion/consistency proof before relying on register inclusion. `recipientId` is an explicit label, not a recipient's cryptographic signature or identity authentication. External witness keys and head pins remain independent caller inputs; neither a live witness publication network nor a remote trust anchor source has been established. Matching histories do not prove global visibility or freshness. Actual power-loss durability, cross-host consensus, privileged database replacement and in-process JS object mutation are outside the tested scope. No authorization, credential, account or P.P. identifier is issued.

## Test command
```sh
node --test tests/v198-durable-conflict-handoff.test.js
```
