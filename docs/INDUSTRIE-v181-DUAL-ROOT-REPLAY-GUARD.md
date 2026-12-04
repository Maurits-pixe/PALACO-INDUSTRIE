# PALACO INDUSTRIE v181 — Dual-Root Snapshot Replay Guard (DRAFT)

**Status:** DRAFT / GO-13 HOLD / DENY. No merge, production rollout, credential issuance, or grant of authority.

## Scope

Standalone CommonJS validator in `security/v181-dual-root-continuity.js`. This v181 candidate is NOT claimed as an integration with the reported v180 implementation: the v180 baseline commit/path was not confirmed in this repository at the time of this change.

The candidate binds the **state root**, **evidence root**, monotonic **sequence**, and **predecessor digest** into a SHA-256 digest using domain-separated deterministic JSON encoding. It checks both snapshots independently, requires a separately supplied trusted predecessor digest, and enforces sequence +1 and predecessor digest linkage. Refuses malformed shapes and fields, replay, rollback, skipped sequences, swapped or modified roots, and forged links.

## API

```js
const { snapshotDigest, verifySnapshot, verifyHandoff } =
  require("../security/v181-dual-root-continuity");
const result = verifyHandoff(previousSnapshot, currentSnapshot, authenticatedPreviousDigest);
```

Snapshots have exactly five properties: `sequence` (nonnegative safe integer), `stateRoot`, `evidenceRoot`, `previousDigest`, and `digest` (each a lowercase 64-character hexadecimal string).

The result verdict is **CONTINUITY_ONLY**. This function does **not** authenticate signatures or signers, prove external root correctness, enforce authorization, give database durability, or execute a handoff. The trust-anchor input **must** be obtained from a separate authenticated and approved trust path. A caller must not derive its anchor from the untrusted handoff itself.

## Tests

```sh
node --test tests/v181-dual-root-continuity.test.js
```

20 regression cases are included. Local tests and GitHub CI must be executed and observed before reporting a PASS; the historical v180 32/32 and 136/136 claims are not substituted for v181 results.

## Integration gate

Before integration, identify and validate the actual v180 source commit and two-root schema, adapt v181 to the existing signed canonical format, evaluate independent signatures and key rotations, verify durable anti-replay state across restarts and concurrent writers, and run combined regression/CI. No change in GO-13 until authorized governance review.
