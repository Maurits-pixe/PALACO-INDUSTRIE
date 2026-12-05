# PALACO INDUSTRIE v185 — Signed Recovery Evidence & Historical Root Verification

**Status: GO-13 DRAFT / HOLD / DENY.** No merge, production rollout, release decision or delegated authority.

## Scope

Standalone `security/v185-signed-history-verifier.js` validates an externally signed, canonical list of **all historical v181 snapshots** against the v183 SQLite ledger. Each snapshot contains both `stateRoot` and `evidenceRoot`, sequence, predecessor digest and its own v181 SHA-256 digest. The payload is domain-separated `PALACO-INDUSTRIE/v185/signed-history/1` and Ed25519-verified against an **independently trusted public key supplied by the caller**. This module contains no private keys.

Verification is fail-closed and read-only:
1. Strict envelope schema, 64-byte canonical base64 Ed25519 signature, and bounded nonempty snapshot history.
2. Rehash every historical dual-root snapshot; check every predecessor link and consecutive sequence through v181.
3. Verify the detached Ed25519 signature over canonical, domain-separated history bytes.
4. Open existing v183 SQLite database read-only, run SQLite integrity check, compare signed final snapshot to all checkpoint columns.
5. Under one read transaction, compare every v183 receipt to its matching signed predecessor/successor digest and sequence; reject surplus, missing or different receipts.
6. Return only `SIGNED_HISTORY_MATCH_ONLY`, never authorization.

`historyPayload(snapshots)` constructs the deterministic bytes to be signed by an independent custodian; `verifySignedHistory(dbPath, envelope, trustedPublicKey)` performs verification. Signature issuance is external and **not** authorized by this draft.

## Security and evidence limits

- Ed25519 signature validity authenticates only to the caller-supplied key. Independent key provenance, signer governance, revocation status, timestamp validity, key rotation, anti-equivocation and secure capture/issuance of original historical roots are not established in this module.
- This format proves that the provided historical roots were signed and that the signed digest chain matches the stored receipts and current checkpoint. It does **not** prove that the claimed roots correctly represent external reality.
- In-memory evidence objects must originate from a trusted process boundary; hostile Proxy objects, monkey-patched Node built-ins and filesystem modification by privileged attackers remain outside this prototype's threat model.
- SQLite snapshot reads may involve WAL/SHM filesystem activity. This is not a forensic zero-write filesystem acquisition tool; create protected independent evidence copies before forensic use.
- v183 bootstrap and operational writes are unchanged. This verification is separate and cannot authorize transfers.
- The reported v180 baseline commit/source remains unidentified in this repository; no v180 integration is claimed.

## Validation

```sh
node --test tests/v185-signed-history-verifier.test.js
npm test
```

18 targeted tests cover valid genesis/multi-step histories, signature/key substitution, altered roots, signed competing histories, missing/forged receipts, malformed evidence, accessor rejection, restart/reopen and absence of application-level writes. Combined regression and exact-commit GitHub CI status must be verified before reporting PASS.

**GO-13 stays DRAFT / HOLD / DENY.**
