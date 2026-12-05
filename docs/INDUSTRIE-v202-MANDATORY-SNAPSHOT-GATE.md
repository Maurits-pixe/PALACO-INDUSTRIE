# PALACO INDUSTRIE v202 — Mandatory Signed Snapshot Reconciliation Barrier

**GO-13: DRAFT / HOLD / DENY.** This module is a non-production local gate, not a live publication network.

## Control contract
- `security/v202-mandatory-snapshot-gate.js` wraps specifically routed v200 `issue` and `consume` operations with an independently attested v201 nonce-state baseline. The caller must pass the externally pinned full v201 signed history and trusted witness policy.
- Before a v200 transition, the gate audits the current SQLite nonce register against its last separately attested snapshot and uses a durable, exclusive SQL `BEGIN IMMEDIATE` transaction to move its barrier into `PENDING`, recording a deterministic event ID, operation and nonce.
- The v200 transition runs **after** the durable marker has committed. This intentionally creates a fail-closed pending state, even when the operation fails or the process stops. Another guarded transition is refused while the marker remains pending.
- `reconcile` requires one, and only one, additional independently double-Ed25519-signed v201 snapshot. Its predecessor head, event ID and snapshot digest must match the pending marker and the actual v200 state; the full v200 history is reverified. A durable CAS commits the new anchor and sets the barrier back to `READY`.
- Malformed, stale, forged, truncated or wrong-event snapshots do not clear quarantine. Reopen/restart preserves pending status.
- All successful evidence verdicts retain `authorization: DENY`.

## Important limitations
1. The underlying v200 `issue` and `consume` methods are still directly callable; **v202 is mandatory only for callers routed exclusively through this wrapper**. Direct calls can bypass a pending barrier, although subsequent guarded calls detect snapshot divergence. A complete deployment requires capability isolation or a database-enforced policy boundary for every writer.
2. There is **no atomic distributed commit with external witnesses**. The first SQLite transaction creates a pending marker; v200 then executes in its separate transaction. There is an intentional outage/availability tradeoff: interrupted or failed attempts remain quarantined until independently signed evidence of the resulting state arrives.
3. Independent witnesses do not automatically sign, transmit or publish snapshots here. External signing, pinned trust-key distribution, availability, revocation and latest-head consistency are unimplemented.
4. Trust origin and externally supplied genesis/latest head are assumed separately authenticated. Physical power-loss survival, privileged DB changes and distributed consensus are not established by unit tests.
5. The barrier keeps one active operation at a time, and cannot grant P.P. identifiers, production authorization or public access.

## Tests
```sh
node --test tests/v202-mandatory-snapshot-gate.test.js
```
Only declare tests PASS after verifying an exact GitHub Actions run and commit.
