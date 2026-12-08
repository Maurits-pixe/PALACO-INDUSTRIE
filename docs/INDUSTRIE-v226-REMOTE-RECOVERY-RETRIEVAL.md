# PALACO INDUSTRIE v226 — Independent Remote Recovery Checkpoint Receipt Retrieval

**GO-13: DRAFT / HOLD / DENY.** No production release, external publication, identity issuance or merge.

## Signed read-only retrieval
- `security/v226-remote-recovery-retrieval.js` adds a new read-only HTTPS `GET /v1/recovery/receipts/{publicationId}?challenge={64-char-hex}` client with mutual TLS, trusted CA, pinned leaf SPKI SHA-256, strict HTTP 200 and JSON MIME, no redirects and a bounded response (32 KiB) and timeout (100–10000 ms).
- A *fresh cryptographically random 256-bit challenge* is generated internally using `randomBytes(32)` for each retrieval. The challenge, exact configured witness, publication ID and TLS key pin are durably registered as `UNCERTAIN` **before the first network request**. The same source/publication pair cannot be automatically retried; a transport failure or interrupted readback remains indeterminate and requires a separately reviewed recovery procedure.
- A successful response must contain the original separately signed v225 receipt and a second Ed25519-signed, domain-separated v226 proof of retrieval committing to the full packet hash, serving witness identity, publication ID and challenge. Both signatures must be valid; an unrelated source, stale challenge, tampered packet or invalid proof is denied.
- Configured independent witness IDs must use distinct pinned TLS keys. Distinct TLS keys attest endpoint identities only; separate physical infrastructure, secure custody and institutional independence are not established.
- The verifier first checks the entire v224/v223/v222/v221/v219 checkpoint evidence and all externally supplied latest heads. Valid readback evidence is then passed to the existing v225 journal. A contradictory valid signed checkpoint hash or signer generation produces permanent local v225 split-view quarantine and blocks later lookups. The complete signed readback proof is stored and independently auditable against its exact v225 event.
- All successful results retain explicit `authorization: DENY`. The original v212 uncertain outbound state and v214 incident quarantine stay intact.

## Known limitations
- All external witness tests run against local HTTPS fixtures or controlled signed stubs, **not remotely administered production witnesses**. Remote disk durability, external latest-head publication, independent key custody and remotely operated trust roots are not proven.
- The v226 readback journal is updated after v225 receipt storage in a separate SQLite transaction. If a crash happens between these operations, v226 remains UNCERTAIN even if v225 already contains the signed receipt. Never blindly replay; add an independently auditable reconciliation layer before any manual recovery.
- Local SQL custody remains vulnerable to privileged writers absent authenticated independent anchors. An apparently valid signature does not establish trusted time, key revocation distribution, ownership separation or physically durable witness storage.
- No network write, P.P. issue, quarantine release, production deployment, merge or authorization.

## Verification
```sh
node --test tests/v226-remote-recovery-retrieval.test.js
```
Only declare tests PASS after exact GitHub Actions validation on the final commit.
