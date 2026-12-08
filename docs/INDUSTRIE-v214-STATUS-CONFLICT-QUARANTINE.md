# PALACO INDUSTRIE v214 — Signed Remote Status Conflict Quarantine

**GO-13: DRAFT / HOLD / DENY.** Evidence-only candidate, no merge, P.P. issue or deployment.

## Security guarantees by design
- `security/v214-status-conflict-quarantine.js` wraps the v213 authenticated mTLS signed remote-status inquiry. Every new status is independently verified against its exact durable v212 outbound request ID/hash, witness ID and one-time challenge **before** it is compared or stored.
- The module detects signed contradictions between `FOUND_CLAIM` and `NOT_FOUND_CLAIM`, two `FOUND_CLAIM` answers with different receipt digests, `NOT_FOUND_CLAIM` contradicting a previously stored signed v209 receipt, and `FOUND_CLAIM` whose receipt digest conflicts with a signed v209 receipt.
- `UNKNOWN_CLAIM` and identical repeated status *content* with fresh challenges do not themselves establish a conflict.
- On conflict, `v214_incidents` stores both complete signed evidence envelopes, a reason, sequence, predecessor digest and SHA-256 linked incident head **in the same SQLite transaction** that sets the `v209_conflicts` quarantine flag. The v213 challenge remains burned and its outgoing request is not repeated. The original v212 attempt is not altered.
- A separate `audit(externalHead, trust)` recomputes all incident links and re-verifies both conflicting evidence signatures and exact v212 request binding. The provided latest incident head is compared as an **external pin supplied by the caller**, not self-authorized. The audit refuses missing quarantine state when an incident exists.
- Any successful verdict is only evidence and carries `authorization: DENY`.

## Limitations
- `v214_incidents` is a local SQLite append-only-by-API history, not physically immutable. Privileged database writers can alter or remove both the incidents and quarantine. Archive history is rollback-detectable only if an independently authenticated and stored latest external head is retained elsewhere.
- v214 does **not** make its incident-chain head independently signed, published or witnessed. That is a separate external trust and custody task.
- This module's fail-closed wrapper must be used for status inquiries needing durable conflict detection. Calling v213's lower-level `inquire` directly continues to reject inconsistent status but does not automatically invoke v214 quarantine.
- Signed contradictory statuses prove a conflict between attested views, not which view is true. They are never authority to retry a witness publication or issue identities.
- There is no independent operated witness server, trusted key revocation service or OS-level exclusive SQLite writer and no guarantee of physical power-loss durability. External witness deployments and key custody remain open.
- No automatic quarantine release, production rollout, merge or P.P. authorization.

## Regression
```sh
node --test tests/v214-status-conflict-quarantine.test.js
```
Only declare tests PASS after exact GitHub Actions commit-level validation.
