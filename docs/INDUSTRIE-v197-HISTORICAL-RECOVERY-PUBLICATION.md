# PALACO INDUSTRIE v197 — Historical Recovery Witness Succession & External Checkpoint Publication

**GO-13: DRAFT / HOLD / DENY.** This module is read-only evidence verification, not production release authorization.

## New capabilities

`security/v197-historical-recovery-publication.js` extends the signed v196 recovery checkpoint protocol with an independently authenticated **historical witness roster** and verification of separately signed checkpoint-publication statements.

Every witness succession event is domain-separated and cryptographically binds the archive identity, a consecutive rotation epoch, the previous roster digest, and the incoming pair of witness keys. **Both outgoing and both incoming Ed25519 witnesses must sign the same transition**. Retired key fingerprints and witness identities cannot be reused. Historical roster histories must match a caller-authenticated *final roster digest* independent of their own contents.

Recovery checkpoint-publication evidence includes the roster epoch and its digest, an intact pair of v196 checkpoint signatures, and two additional signatures of the *active historical witness pair* binding the checkpoint digest to the archive and roster epoch. Signed checkpoint sequence must increase, predecessor links must match, and witness epochs cannot move backward. The last checkpoint digest must match a separately authenticated external checkpoint endpoint.

`verifyRecoveryPublications` returns `HISTORICAL_RECOVERY_PUBLICATIONS_ONLY` or denies; `detectRecoveryPublicationSplitView` verifies two histories against separately authenticated final endpoints and returns `RECOVERY_PUBLICATION_SPLIT_VIEW_DETECTED` if two archive digests differ at a common sequence.

## Trust boundaries and remaining limitations

- Historical signing keys and final roster/checkpoint trust anchors must be obtained independently of the untrusted publication evidence. Trust anchor distribution, revocation of compromised current keys, custody controls, and independent human review are not implemented. Two distinct keys do not prove separate administrators.
- A signed checkpoint-publication statement is **not proof** that any network publication occurred. The module does not operate a live transparency endpoint, independent archive witness service, durable off-host ledger, peer gossip or availability monitoring.
- The verifier validates supplied signed v196 checkpoints and historical roster transitions but does **not** open and audit v195 SQLite. Combine with v196 read-only archive recovery verification for a complete forensic investigation; integration across a rotated roster remains future work.
- No verified UTC signing time, timestamp authority proof, historical revocation date or non-collusion guarantee is established.
- Only parsed evidence from a trusted strict JSON ingestion boundary is supported. Hostile Proxies and process-global runtime tampering are out of scope.
- Valid signature histories never grant admission, credentials, deployment or GO-13 release authority.

## CI test scope

```sh
node --test tests/v197-historical-recovery-publication.test.js
npm test
```

20 new regressions test genesis binding, dual-old/dual-new succession signatures, forged rotations, retired ID/key reuse, rollback and missing roster history, historical publisher and checkpoint signatures, old-key rejection, forged publication statements, external endpoint truncation, cross-view split publication detection, and accessor rejection.

**GO-13 remains DRAFT / HOLD / DENY. No merge or deployment.**
