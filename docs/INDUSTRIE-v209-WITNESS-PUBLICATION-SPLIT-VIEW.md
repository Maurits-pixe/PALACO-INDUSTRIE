# PALACO INDUSTRIE v209 — Independent Witness Publication Intake & Split-View Quarantine

**GO-13: DRAFT / HOLD / DENY.** No production deployment, merge, P.P. issue or authorization.

## New evidence boundary
- `security/v209-witness-publication.js` accepts **offline-provided** Ed25519-signed publication receipts from individually named witnesses. Each receipt cryptographically binds the archive register ID, witness ID, monotonic archive sequence, SHA-256 head digest and unique publication ID in a v209 domain-separated message.
- The module persists authenticated receipts in `v209_publications` with uniquely registered publication IDs. Public keys must be distinct across all trusted witness identities. Duplicate or forged receipts are refused.
- Authenticated contradictory heads at the **same sequence** from separate witnesses trigger `SPLIT_VIEW_SAME_SEQUENCE`. A witness signing two different heads for one sequence triggers `WITNESS_EQUIVOCATION`. A witness presenting a lower sequence than its previously accepted head triggers `WITNESS_ROLLBACK`.
- Those conflicts are recorded in `v209_conflicts`, and the registry enters durable `QUARANTINED` state. Subsequent receipt intake and reconciliation are refused. There is deliberately **no automatic release or privileged override method**.
- A successful `reconcile` replays the full v208 archive against an independently supplied **two-signature v208 latest-head checkpoint**, independently re-verifies every stored v209 publication receipt and insists on **two distinct witnesses** reporting that exact archive sequence and head. All successful verdicts remain `authorization: DENY`.

## Important limitations
1. This is a **signed offline publication receipt intake protocol, not an external publication transport**. No live witness HTTPS endpoint, independent archive host, durable third-party receipt handoff or network monitoring is implemented. An unreceived conflict cannot be detected locally.
2. Quarantine evidence is stored in privileged-writable SQLite tables. Privileged actors can delete/modify data unless independently retained external evidence, OS access control or remote archival services constrain them.
3. `reconcile` checks the supplied latest external checkpoint and attested witness receipts but does not independently prove their publication time, independently distribute trusted roots, enforce key revocation or establish organization-level independence.
4. v209 does not repair forks, re-execute broker operations, transition v206 recovery states, grant access or issue P.P. identities. A separate human-governed investigation and independently attested correction procedure would be required.
5. The v208 archive remains append-only by API, not tamper-proof against unrestricted SQLite/OS writers. Test fixtures generate ephemeral local keys, rather than authentic remote witness attestations.

## Regression tests
```sh
node --test tests/v209-witness-publication.test.js
```
Only declare tests PASS after verifying an exact GitHub Actions run on the committed head.
