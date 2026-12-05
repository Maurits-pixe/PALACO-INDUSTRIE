# PALACO INDUSTRIE v196 — Independently Witnessed Policy Publication & Split-View Quarantine

**GO-13: DRAFT / HOLD / DENY.** No production deployment, merge or P.P. issuance.

## Evidence contract
- `security/v196-independent-publication.js` validates publication reports with at least two distinct Ed25519 witness signatures over a domain-separated exact tuple: registry ID, policy epoch, policy head digest, and publication channel ID.
- Witness keys come from a separately provided pinned trust profile, not from the untrusted publication report. Duplicate key material under multiple witness identities, replay across domains or channels, and malformed/noncanonical signatures are denied.
- `comparePublishedViews()` compares two fully validated reports. Two different signed policy-head digests at the **same epoch** yield `DENY: SIGNED_SPLIT_VIEW_SAME_EPOCH`. Different epochs yield `DIFFERENT_EPOCHS_NO_FRESHNESS_CLAIM`, not a silent promotion.
- A separately supplied minimum trusted publication epoch+digest prevents rollback below that floor or a conflicting publication at the floor epoch.
- `auditPublishedPolicy()` independently replays the pinned v195 succession history and compares the report to the exact latest policy head/epoch.

## Critical limits
- A local caller must authenticate witness key material and floor via an **independent governance channel**. Neither network retrieval nor witness service nor real-world witness independence is implemented.
- Publication reports are evidence provided to the verifier, not proof the report was actually made public or witnessed through independent transport channels. No gossip network, transparency log, witnessed time, remote fetch, freshness guarantee, or consistency proof across different epochs is claimed.
- The verifier reports conflicts without automatically selecting one disputed branch. Retained evidence and external incident escalation are required operational controls.
- No real PALACO P.P. issued credentials, accounts, authorization, production database or permission states are touched. This is a standalone candidate.

## Targeted test command
```sh
node --test tests/v196-independent-publication.test.js
```
