# PALACO INDUSTRIE v212 — Durable Outbound Witness Delivery Journal

**Status: GO-13 DRAFT / HOLD / DENY.** This is evidence-only transport recovery; no merge, rollout or P.P. issue.

## New control
- `security/v212-witness-delivery-journal.js` reserves each outbound witness publication ID in a durable SQLite `v212_attempts` table **before** sending any HTTPS publication. The domain-separated v210 request hash, witness identity, register ID, sequence and head digest are bound to that ID.
- Once an ID has been reserved, the API **never sends it again**, even after a timeout, network failure or process restart. A failed transfer remains `UNCERTAIN`: the remote witness may have stored it, rejected it, or processed it without the client receiving a response.
- Existing v211 mutual TLS plus v209 Ed25519 publication signature and v211 independently signed storage claim are required on the normal delivery path. Only after both signed messages have been locally persisted may `reconcileLocal` set `LOCAL_VERIFIED`.
- Recovery inspects local v209 and v211 records without performing a network write. Outcomes are `OUTBOUND_DELIVERY_INDETERMINATE`, `PARTIAL_LOCAL_RECEIPT_ONLY`, and `LOCAL_SIGNED_CLAIM_VERIFIED`. It checks the original archived request digest and receipt identity, signature and binding, and fully audits the v211 signed claim before returning local verification.
- Existing durable split-view quarantine always refuses new publication reservations. Every outcome preserves `authorization: DENY`.

## Important limitations
- A local journal entry proves that an ID was reserved, **not** that any bytes were sent over the network. A signed local storage claim verifies the asserted witness statement, **not** actual external disk durability, public publication or independent third-party storage.
- The outbound journal and v209/v211 records are stored in the same privileged-writable SQLite file. Unrestricted database writers can alter or remove them; production needs exclusive OS-managed access and independently anchored/off-host evidence.
- This module **deliberately lacks automatic retry**, even if the operation is fully indeterminate. A separately authenticated, non-mutating remote status query, signed independent remote answer and human-governed consistency evaluation are needed before deciding how to proceed.
- The original v211 two-transaction v209/v211 commit boundary remains. v212 makes such partial states recognizable but does not make the legacy writer transaction atomic or prove crash consistency under physical power loss.
- Witness endpoint and signing roots need independently authenticated provisioning and revocation policy; HSM-backed key custody and actually independent remote witness infrastructure remain unimplemented.
- No production issuance, authorization, merge or deployment occurs.

## Test command
```sh
node --test tests/v212-witness-delivery-journal.test.js
```
Only declare tests PASS after verifying an exact GitHub Actions run and commit.
