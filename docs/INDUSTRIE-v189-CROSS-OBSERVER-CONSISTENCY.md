# PALACO INDUSTRIE v189 — Cross-Observer Time Consistency & Equivocation Detection

**GO-13: DRAFT / HOLD / DENY.** No merge, authority grant, production deployment or issuance.

## Evidence contract

`security/v189-multi-observer-consistency.js` extends the existing v186→v187→v188 trust chain with independently pinned multiple-time-witness verification. An evidence bundle contains two or more named v188 timelines. Every participant requires an **external pinned** Ed25519 public key and **independently authenticated end digest**; these anchors are supplied separately from the evidence bundle. Two identical public keys cannot count as two witnesses, and neither can use the v187 policy-witness key.

`verifyObserverQuorum(bundle, policy, register, root, successionTip, policyWitnessPem, policyWitnessTip, pinnedObservers, bounds, maximumSkewMs)` independently runs the *complete* v188 verifier for each witness before comparing observations. It demands an exact observer roster, matching signed event identities and succession anchor per epoch, and a per-epoch difference in claimed Unix time no greater than the caller's independently accepted skew (0 to 24 h). A successful response is exclusively `MULTI_OBSERVER_CONSISTENCY_ONLY` and is not an authorization or clock certificate.

`detectObserverEquivocation(left, right, ..., pinLeft, pinRight, bounds)` verifies two complete signed timelines against **separate authenticated tips** for the *same* independently pinned witness key and ID. Divergent signed statements for the same epoch yield `OBSERVER_EQUIVOCATION_DETECTED`; identical views yield `SAME_OBSERVER_VIEW_ONLY`. This is a read-only detection mechanism, not a distributed conflict registry or proof-publication system.

## Explicit limitations

- Two keys do not prove independent operators, trusted clocks, UTC correctness, or freedom from collusion. Independent *organizational* provenance and externally authenticated time bounds and end tips must be established out of band.
- This is a **strict agreement policy**: significant but honest clock skew produces DENY. It does not derive consensus time, average witnesses, elect majorities, or determine which observer was correct.
- Equivocation can be detected only when both competing views and each corresponding trusted end anchor have been supplied. It cannot discover unseen conflicting views and does not provide a public transparency log, gossip transport, anti-censorship, or independent certification of timestamps.
- v186 succession transitions are still not independently time-stamped. Binding v188 claims to the v186 end digest does not prove causal clock ordering of signer rotations.
- These checks are isolated verification components and are not integrated with a production release/identity authority.
- Trust anchors MUST NOT be copied from untrusted evidence. GO-13 remains HOLD/DENY throughout.

## Regression scope

```sh
node --test tests/v189-multi-observer-consistency.test.js
npm test
```

19 new positive/negative tests include matching independent witnesses, accepted vs divergent skew, duplicate keys and identities, signer substitution, stale tips, forged timestamps, multi-epoch consistency, same-signer signed split views, accessor rejection and unauthenticated roster changes.

**No merge; no production rollout; no authorization change.**
