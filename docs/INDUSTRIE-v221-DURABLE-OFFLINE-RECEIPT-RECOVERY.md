# PALACO INDUSTRIE v221 — Durable Offline Recovery & Cross-Source Evidence Reconciliation

**GO-13: DRAFT / HOLD / DENY.** No release, merge, external production publication or P.P. issue.

## New recovery boundary
- `security/v221-durable-receipt-recovery.js` exclusively inspects **already burned v220 readback challenges**. It accepts a manually provided, complete and independently signed v220 witness envelope. No HTTP client or retry is called by v221.
- The module re-verifies the receipt's v219 Ed25519 signature plus a separate challenge-specific v220 Ed25519 retrieval signature, binds both to the original pending source/publication ID and checks the v215-v218 checkpoint chain and historically independent witness keys.
- Where v219 already contains the **byte-exact same receipt packet** from before a crash, v221 verifies the existing event hash and connects that event to a new local recovery record **without duplicating the receipt**. When no v219 event exists, it can record the signed packet using the original v219 mechanism (local evidence ingestion only).
- If an already committed v219 event contains a *different but genuinely signed* receipt packet for the same publication ID, the new remote envelope and old signed packet are retained under persistent local `v221_quarantine`. Reconciliation and further recovery are denied. A conflict is not automatically adjudicated or released.
- Recovered records are SHA-256 linked in `v221_recoveries`, bound to the exact original burned challenge, source, packet, proof, v219 event hash and predecessor. The original v220 `UNCERTAIN` row and the v221 archive are updated together in SQLite after existing signed evidence is validated. Audits reverify all signatures, cross-table pointers and a caller-supplied latest v221 head.
- v221 does **not** release the existing v214 incident quarantine, retry an uncertain v212 outbound publication, authorize a P.P. issue or claim that a remote witness physically stored anything. All verdicts are `authorization: DENY`.

## Important limitations
- Signed recovery evidence is **explicitly supplied offline by a caller** and is not fetched by v221; the caller must establish independent custody and authenticity of any out-of-band delivery. Without a signed proof for the originally burned challenge, the outcome stays UNCERTAIN.
- The v219 event creation and v221 recovery commit are **two separate SQLite transactions**. Failure between them is addressed by byte-exact receipt detection and idempotent reconciliation; they are not one atomic multi-stage transaction.
- A local privileged writer could rewrite both journals and caller-supplied anchors. Historical rollback detection requires genuinely independent, immutable, authenticated latest external pins.
- Conflicts do not prove which signed witness view is true. Current singleton v221 quarantine stops further recovery. No institutional key independence, production remote service, externally proven durable storage, trusted timestamp service or revocation distribution is implemented.
- This module does not automatically retry readback, repeat publication, or resolve conflicting signatures.

## Regression
```sh
node --test tests/v221-durable-receipt-recovery.test.js
```
Only declare tests PASS after exact GitHub Actions validation on the final commit.
