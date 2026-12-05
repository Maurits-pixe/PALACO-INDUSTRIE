# PALACO INDUSTRIE v195 — Durable Transparency Receipt Register & Independent Publication Audit

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout or changes to authorization.

## New local archive

`security/v195-durable-transparency-archive.js` stores complete, signed v194 transparency evidence as validated JSON snapshots in a WAL SQLite database with `synchronous=FULL`, under a monotonically increasing SHA-256 chain. Creation requires a caller-authenticated genesis digest of the explicitly chosen archive identity. Every append checks an independently authenticated previous archive digest inside `BEGIN IMMEDIATE`, validates the **whole** v194 evidence against v193 checkpoint and historical roster signatures and both independently supplied receiver end anchors, then stores the snapshot and advances the archive head in the same transaction. On failure it rolls back.

Snapshots are append-only under the application's API. Later snapshots must strictly extend each prior signed publication history and **both** receiver receipt histories byte-for-byte, without changing original witness rosters or receiver public keys. Previously accepted archive snapshots remain auditable after reopening the file. The API does not sign, publish or grant any authority.

`audit(externallyAuthenticatedArchiveHead)` runs a SQLite integrity check, verifies the complete internal SHA-256 snapshot chain and persisted archive bytes, re-verifies every v194 signature and historical publication, checks strict prefix continuity across every snapshot, and compares the archive head with a **separately authenticated final anchor**. Output `INDEPENDENT_TRANSPARENCY_AUDIT_ONLY` means evidence-consistency verification only.

## Explicit limitations

- An archive snapshot includes caller-supplied historical trust metadata. The archive independently checks hashes against the externally supplied tip, but neither proves the independent authenticity of archived reviewer/observer keys nor protects against compromise of the outside anchor service. Use independently authenticated root, roster and receiver key pins.
- This is a **single-node** SQLite prototype, not a distributed transparency service or a public online publication ledger. Physical filesystem compromise, power failure durability experiments, cross-host replication and external evidence distribution are not implemented.
- For v195, witness roster history is kept unchanged between archive snapshots. Future roster succession would require a separately designed authenticated prefix proof before accepting new roster history.
- Locally stored JSON is limited to 4 MB per complete snapshot; the module does not support incremental streaming of arbitrarily long registries.
- Caller evidence must pass a trusted strict JSON parser. Hostile Proxy/getter objects and concurrent input mutation are not part of this module's runtime integrity assurance.
- A successfully verified receipt means the key signed a receipt; it does not prove a separate person or organization actually accepted or examined the publication.
- Read-only `audit` SQL is not a forensic zero-write filesystem acquisition; WAL sidecars and database storage controls depend on deployment.
- No merge, issuance, production deployment, or release authority follows from a PASS.

## Verification

```sh
node --test tests/v195-durable-transparency-archive.test.js
npm test
```

15 new focused regressions cover bootstrap anchoring, transactional storage, durable reopen, successful strict signed-history extension, anti-replay, stale head rejection, failed-write rollback, external head verification, and physical row corruption detection.

**GO-13 stays DRAFT / HOLD / DENY.**
