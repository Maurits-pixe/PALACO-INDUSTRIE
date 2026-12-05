# PALACO INDUSTRIE v191 — Durable Incident Registry & Anti-Replay Evidence Continuity

**GO-13: DRAFT / HOLD / DENY.** No production deployment, merge, or authorization grant.

## Transactional incident ledger

`security/v191-durable-incident-registry.js` extends the standalone v190 signed split-view verification with local SQLite persistence. It requires the complete signed evidence bundle and externally pinned trust material. Each `append(bundle, trust, authenticatedPreviousHead)` first executes v190 cryptographic verification and then, inside one SQLite `BEGIN IMMEDIATE` transaction:

1. Verify the persisted registry head matches the **separately authenticated prior head**;
2. Insert exactly one incident bound to its original reviewer-signed evidence, observer ID, first divergent epoch, previous chain digest and evidence-archive SHA-256;
3. Insert both signed reviewer receipt records under foreign-key constraints;
4. Conditionally replace the registry head; on any exception, roll back **all** entries.

The incident digest is unique, as is the observer/first-divergent-epoch pair. The register is initialized only once through `bootstrap(authenticatedGenesisDigest)`, with a separately verified digest of `[v191 domain, GENESIS, registryId]`. This digest is deterministic, so the caller MUST authenticate the expected registry identity and genesis digest through an independent governance channel. The caller must likewise obtain each accepted head digest independently; reading a head from this database alone does not provide external authenticity.

`audit(authenticatedHeadDigest)` traverses every incident row under one read transaction, checks SQLite integrity, recomputes the chain and evidence hashes, **re-verifies archived v190 signatures with their recorded trust material**, and compares both receipt rows to the evidence archive. A successful result is only `EXTERNAL_ANCHOR_AUDIT_ONLY`.

## Security and operations limits

- The SQLite backend uses WAL and `synchronous=FULL` for local transaction durability. Crash and power-loss tests, archive export and remote replication are not implemented. This is not a distributed/Byzantine consensus service or public transparency log.
- The archived trust metadata is **historical context**, not itself proof of independently authenticated origins. An external trusted head helps detect altered history; independent historical reviewer and observer authorization must be established through outside governance, including rotation and revocation.
- The register is not physically immutable to a privileged filesystem/SQLite attacker. An attacker able to replace both the database and external anchors can defeat local anti-rollback.
- On-disk WAL/SHM files and filesystem directory ownership require secure deployment configuration. SQLite may create local sidecars during read transactions; `audit` is read-only at the application SQL layer, not a forensic zero-write acquisition mechanism.
- The append proof and subsequent JSON archive are separately read from ordinary JS objects. Untrusted JavaScript Proxy objects, in-process concurrent object mutations and monkey-patched Node builtins are outside this draft's assured boundary. Copy and validate from a trusted parser before invoking.
- Two different reviewer key signatures do not establish human independence or real review approval. Signatures and incident records are **evidence only**, not GO authority.
- Multiple conflicting incidents for one observer and the same divergent epoch are intentionally denied as competing claims. Resolving such conflicts requires independent incident governance rather than overwrite.
- v180 integration remains unverified; this is a standalone local prototype.

## Validation

```sh
node --test tests/v191-durable-incident-registry.test.js
npm test
```

18 targeted tests cover durable reopen, duplicate incidents, stale heads, multi-handle races, atomic failed handoffs, missing reviewer rows, forged archive bytes, tampered signatures, forked digest chains, registry identity conflicts, and strict bootstrap anchoring.

**GO-13 remains DRAFT / HOLD / DENY.**
