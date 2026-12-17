# PALACO INDUSTRIE v193 — Historical Witness Roster & Checkpoint Publication Guard

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout, release authorization or external key issuance.

## Independent roster succession

`security/v193-historical-witness-publication.js` validates an externally anchored, domain-separated historical witness roster for the v192 checkpoint protocol. Its initial two public keys and final roster digest MUST be independently authenticated by the caller.

Every roster rotation commits to the previous roster digest, registry identity, consecutive roster epoch and two incoming Ed25519 witness public keys. **Both outgoing and both incoming witnesses** must sign precisely the same transition. Retired witness IDs and public keys cannot be reintroduced at later epochs. Repeated, forged, missing or substituted signatures, gaps and truncated histories are denied.

## Historical checkpoint publication

Checkpoint publications carry the active roster epoch, that epoch's roster digest, the complete v192 checkpoint record with its two witness signatures, and **two additional signatures by the active witnesses** over a domain-separated v193 publication statement. Published checkpoint sequence must increase, its predecessor checkpoint digest must match the preceding v192 checkpoint, and the roster epoch must not roll back. The final checkpoint digest and final roster digest must match separately authenticated caller-supplied anchors.

`verifyCheckpointPublications` returns `SIGNED_HISTORICAL_PUBLICATIONS_ONLY` or fails closed. `detectPublishedSplitView` separately validates two histories and returns `PUBLISHED_SPLIT_VIEW_DETECTED` if they conflict on a shared incident-register sequence. It never grants authority or merges diverging branches.

## Operational limitations

- This module **verifies supplied signed publication objects**. It does NOT run a network publisher, transparency log, dissemination channel, continuous gossip service, globally visible historical archive or independently managed trust-anchor service. A publication record can remain unpublished to the outside world.
- A four-signature rotation proves control of four distinct keys, not independent human identity, governance consent, organizational separation or compromise-free custody. The initial pinned keys and external terminal anchors remain mandatory.
- The module supports complete historical roster chains, but does not independently prove a trustworthy wall-clock time at which a rotation occurred, retroactive key compromise, or a full revocation policy beyond prohibiting key reuse.
- It does not open or independently re-verify the v191 SQLite incident evidence. v191 audit and v192 registry checks are separate prerequisites for end-to-end forensic reliance.
- Signature validation and hash-chain consistency do not establish authorization to release, merge, issue credentials, or mutate production.
- Untrusted JavaScript Proxy values and runtime prototype monkey-patching are outside this draft's assured boundary. Materialize records through a trusted parser first.

## Verification

```sh
node --test tests/v193-historical-witness-publication.test.js
npm test
```

20 targeted positive and adversarial tests cover four-signature roster succession, retired key/ID reuse, roster truncation, forged signatures, checkpoint publication under historical and current rosters, old-key rejection, epoch rollback, substituted publication signatures, and two independently anchored conflicting histories.

**GO-13 stays DRAFT / HOLD / DENY.**
