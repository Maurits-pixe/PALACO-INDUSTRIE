# PALACO INDUSTRIE v197 — Signed Witness Receipt Continuity & Offline Gossip Evidence Comparison

**GO-13: DRAFT / HOLD / DENY.** No production merge, no deployment, no P.P. issuance.

## Evidence contract
- `security/v197-witness-receipt-continuity.js` validates an append-only, signed *per-witness* observation chain. Each entry binds a domain, registry, witness, sequence, predecessor digest, and the complete v196 publication tuple (epoch, policy head and publication channel).
- Every entry must be signed by the specified witness's **externally supplied trusted Ed25519 public key**. The report itself must independently pass the v196 two-signature publication check and include that witness.
- `verifyHistory(history, trust, pin)` recomputes all sequence links, validates all receipts, and compares the genesis and exact latest chain head to the **separately authenticated** caller-supplied pin. A shorter or substituted ledger cannot pass against a genuine latest pin.
- `compareHistories()` rejects two independently validated witness histories presenting different policy digests at the **same epoch**; for different epochs, it reports only a comparison and never infers freshness.
- All successful verdicts include `authorization: DENY`.

## Explicit boundaries
- **There is no actual gossip transport or network dissemination in this draft**. These are portable input records, supplied for independent/offline comparison.
- A malicious issuer controlling the externally pinned witness key set and both latest heads defeats this trust model. Publication activity, real-world independence, trusted time, consistency of different epochs, peer identity, key revocation freshness and immutable external storage remain unproven.
- The verifier validates historical chains but does not keep a durable distributed incident or receipt archive. No live credentials, P.P. numbers, production databases or accounts are changed.

## Validation
```sh
node --test tests/v197-witness-receipt-continuity.test.js
```
Only claim PASS after confirming the exact GitHub Actions run and commit.
