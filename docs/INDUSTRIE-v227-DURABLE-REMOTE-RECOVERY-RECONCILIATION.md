# PALACO INDUSTRIE v227 — Durable Remote Recovery Receipt Reconciliation

**GO-13: DRAFT / HOLD / DENY.** No production release, merge, external network publication or P.P. issue.

## Offline recovery of burned v226 challenges
- `security/v227-remote-recovery-reconciliation.js` accepts manually supplied, fully Ed25519-signed v226 retrieval envelopes for **previously reserved UNCERTAIN challenges**. It does not import any HTTP client or retry a network operation.
- Both the original v225 witness receipt signature and the additional v226 challenge-specific retrieval signature are verified, bound to the exact original burned challenge, source witness ID, publication ID, receipt digest and previously verified v224–v215 evidence chain.
- If the exact same signed v225 receipt packet was successfully committed before a crash, v227 verifies the earlier v225 event and attaches it to the reconciliation without duplicate publication or duplicate witness receipt insertion. Where no such signed event was present, the verified packet can be locally admitted through v225's original fail-closed receipt rules. A later interruption cannot be automatically replayed.
- If a **different, validly signed v225 packet for the same publication ID** already exists in the v225 history, v227 retains the original event, the conflicting packet and its nonce-bound v226 signature. It persists a v227 quarantine and a separately bound SHA-256 `v227_conflicts` marker in the same SQLite transaction, blocking further reconciliation. Conflicts are not adjudicated or released by this module.
- Each completed reconciliation is appended to the SHA-256-linked `v227_reconciliations` ledger and is committed with its corresponding v226 journal outcome in the same SQLite transaction. The independent latest v227 head includes both the recovery chain head and a conflict fingerprint, allowing detection of deleted or modified conflict quarantine where authentic external head custody exists.
- Historical audits reverify every v225 and v226 signature, exact challenge/source/packet bindings, continuity of v225 event references, v226 journal cross-table evidence, v227 recovery hash chain, external latest anchor and signed conflict quarantine. Distinct signed source receipts can contribute to the existing v225 quorum only when each separately passes full cryptographic verification.
- Every outcome has `authorization: DENY`; v212 non-replay, v214 incident quarantine and prior v221/v225 conflict quarantine remain in force.

## Explicit limitations
- v227 is **offline-only** and operates on a caller-supplied signed envelope. No independent live witness server, physical disk custody proof, independently distributed trust anchor, time source or revocation distribution is implemented.
- As in v221, v225 local receipt insertion and v227 recovery journal completion are separate SQLite transactions. A crash between them leaves UNCERTAIN but the identical signed v225 evidence can be attached without repeating the network call. No unsafe automatic replay.
- Separately configured signer/TLS keys do not prove separate institutions. Historical rollback protection depends on independently authenticated retained v227/v225/... pins; a privileged SQLite writer controlling all local state and pins remains a threat.
- The fail-closed conflict marker and quarantine are locally stored in the same SQLite database. Their removal is detectable relative to an authenticated externally retained v227 head, but cannot independently prove which of two signed remote claims corresponds to true remote durability.

## Verification
```sh
node --test tests/v227-remote-recovery-reconciliation.test.js
```
Only declare tests PASS after exact GitHub Actions validation on the final committed head.
