# PALACO INDUSTRIE v203 — SQLite Writer Boundary for Signed Snapshot Reconciliation

**GO-13: DRAFT / HOLD / DENY.** Local, evidence-only prototype. No merge, production rollout or P.P. issuance.

## Implemented
- `security/v203-sqlite-writer-boundary.js` installs three persistent SQLite triggers against `v200_challenges` after the v202 gate verifies an **independently signed and anchored** v201 baseline.
- `INSERT` requires a durable `v202_barrier` row in `PENDING` state with matching `pending_op='issue'` and exact nonce. The inserted record must initially be pending with no receipt signature.
- `UPDATE` requires `pending_op='consume'`, exact nonce and a `PENDING → CONSUMED` transition. The existing challenge identity, incident, proof bytes, recipient trust fields and original nonce must remain unchanged.
- `DELETE` of challenge rows always fails.
- These SQLite triggers persist across connection reopen. They are enforced for SQL submitted via the existing `v200` API as well as ordinary direct `INSERT/UPDATE/DELETE` statements, **unless the actor can modify the database schema or barrier state**.
- Normal `v202` guarded consumption and issuance still work. Following each operation, the gate stays `PENDING` until the next two-signature v201 snapshot is verified.

## Critical trust and enforcement limits
- **Embedded SQLite is not a database with independent per-user SQL privileges.** A process with unrestricted access to the database can DROP TRIGGER, update the `v202_barrier` row, tamper with files, or change the schema. Thus v203 does not prove a security boundary against a privileged process, a compromised application, or unrestricted database connections.
- During an authentic `PENDING` operation, another unrestricted SQL writer could submit the *same* nonce and matching operation while that marker exists. These triggers enforce operation shape but do not distinguish authorized program identity. Actual capability isolation requires OS filesystem controls, a broker/service owning exclusive database write authority, and independent identities/keys.
- `auditWriterBoundary` currently checks the required trigger **names**, not immutable signed SQL definition hashes. This is diagnostic evidence, not proof the trigger bodies have not been replaced by a privileged actor.
- v203 does not distribute trust keys, publish externally signed snapshots, enforce independent trust-root freshness, or provide distributed consensus. No production authorization is granted.

## Validation
```sh
node --test tests/v203-sqlite-writer-boundary.test.js
```
Only claim PASS after confirming exact GitHub Actions run and commit.
