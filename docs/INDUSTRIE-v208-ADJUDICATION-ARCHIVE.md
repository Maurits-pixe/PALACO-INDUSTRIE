# PALACO INDUSTRIE v208 — Adjudication Archive Continuity & Externally Signed Head

**GO-13: DRAFT / HOLD / DENY.** No deployment, merge, or P.P. issuance.

## Evidence contract
- `security/v208-adjudication-archive.js` extends the v207 reviewer-attested adjudication registry with a sequence-numbered, SHA-256 linked archive in SQLite. An append demands an exact previously reviewed v207 request, the independently pinned v207 review digest and the expected previous archive head.
- Each archived link binds registry ID, sequence, predecessor digest, request ID, reviewer-attested v207 digest and the SHA-256 digest of the signed v207 reviewer receipts. The append commits transactionally with a unique request ID and sequence; failed predecessor-CAS or duplicate requests leave no new entry.
- `audit` replays the *entire* archive, checks contiguous sequence and each original v207 review and its two independent reviewer signatures, and compares the resulting head against an **externally provided** latest checkpoint.
- The latest checkpoint must carry two or more Ed25519 signatures by distinct, independently trusted witness keys, binding registry ID, sequence and final digest. Key-material reuse across witness identities and substituted signatures are rejected.
- All successful verdicts remain `authorization: DENY`. There is no execution, v206 recovery finalization or authorization.

## Trust boundaries and limitations
- The v208 archive is **append-only by its API**, not physically immutable: privileged SQLite clients can modify records or even drop tables. External checkpoint pins must be stored and authenticated outside the SQLite host to detect truncation or rollback. The test harness creates ephemeral local witness keys; no production witness network, independent live publication channel or external consensus is implemented.
- `append` creates a local archive row but does **not** atomically publish a signed external checkpoint; audit requires externally acquired signed evidence. Without such externally held pins, a privileged writer can replace both local archive and locally controlled pins.
- The signed checkpoint verifies signers' possession of the supplied Ed25519 keys; trusted identity, key provenance, revocation freshness and the independence of human organizations are not demonstrated.
- The local SQLite database is not an immutable event store, and the archive has no separate authenticated external replica. OS-managed exclusive writer permissions, power-loss survival, current trusted time and distributed consensus are not established.
- The archive proves a signed **review sequence and current retained evidence**, not what an interrupted transaction originally did.

## Verification
```sh
node --test tests/v208-adjudication-archive.test.js
```
Only report PASS after a verified exact GitHub Actions run on the committed head.
