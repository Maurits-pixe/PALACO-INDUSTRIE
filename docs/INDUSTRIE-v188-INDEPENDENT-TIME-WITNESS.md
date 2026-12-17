# PALACO INDUSTRIE v188 — Independent Time Witness & Cross-Register Chronology Guard

**GO-13: DRAFT / HOLD / DENY.** This is an evidence verifier only. No merge, issuance, deployment, release authority or production trust grants.

## Verification contract

`security/v188-independent-time-witness.js` validates a third, **independently pinned Ed25519 time-witness key** over a strict one-to-one sequence of signed time statements for v187 witness epochs.

Each statement commits to:
- Strictly increasing logical epoch and claimed Unix timestamp in milliseconds;
- Exact v187 epoch **event-chain digest** derived from the verified policy history;
- An independently anchored v186 signer-succession terminal digest;
- The previous v188 statement digest and canonical time witness signature.

The verifier first calls v187 `verifyEpochPolicy`, which also validates the v186 signer succession chain, independently trusted founder fingerprint, v187 witness key, and v187 terminal digest. The time witness must be cryptographically distinct from the v187 policy witness. The v188 chain must match a separately authenticated final digest and independently trusted minimum/maximum time bounds. The verifier rejects missing stamps, epoch gaps, non-monotonic timestamps, forks, altered event binding, key substitution and signature mismatches.

A successful read-only check returns `CROSS_REGISTER_TIME_EVIDENCE_ONLY`, never authorization. Test private keys are ephemeral fixtures.

## Critical trust limits

- A signed timestamp is a **witness statement about a time**, *not proof of independently accurate UTC*. Authentic time requires externally audited clock sources, timestamp protocol assurance, anti-backdating controls and identity/governance of the time authority. Neither `Date.now()` nor a self-asserted signing time is trusted here.
- The v186 succession *terminal digest* is bound, but v186 rotations **do not contain independently verified timestamps**. Consequently v188 cannot yet infer that a v187 event preceded/followed a particular signer rotation in real time. This is a cross-register commitment to the succession version, not a fully authenticated chronology between individual succession transitions.
- The independently authenticated terminal time digest and supplied clock bounds **must not be copied from untrusted evidence**. The design has no external root distribution protocol, transparency service, historical cross-observer comparison or anti-equivocation guarantee.
- This module is a pure verifier, not a time-issuing service and not a production authority. It does not update SQLite, issue certificates or perform signing.
- A malicious time authority with its private key can produce a signed lie; cryptographic verification alone cannot detect dishonest clock values. Independence of keys does not establish independence of people/organizations.

## Targeted tests

```sh
node --test tests/v188-independent-time-witness.test.js
npm test
```

20 new tests exercise successful empty and multi-event chains, strict clock order, invalid bounds, key substitution, time signature forgery, missing/truncated histories, witness event substitution, succession anchor mismatch, and dynamic-accessor rejection.

Keep **GO-13 DRAFT / HOLD / DENY** until independent external evidence requirements and integration gates are satisfied.
