# PALACO INDUSTRIE v190 — Signed Equivocation Incident & Evidence Handoff

**GO-13: DRAFT / HOLD / DENY.** No merge, release, production authority, external signing or deployment.

## Scope

`security/v190-signed-equivocation-handoff.js` validates an externally signed, transferable conflict-evidence record and two independent reviewer acknowledgements. A *valid incident* requires **both** complete v188 time histories from the **same externally pinned observer**, independently authenticated end digest for each view, and successful v189 detection of `OBSERVER_EQUIVOCATION_DETECTED`. A dispute or unsigned claim is not enough.

The incident record commits to a domain-separated v190 payload with the observer identity, exact first divergent epoch, both trusted time tips, and canonical SHA-256 digests of the two historical signed timelines. An independently pinned investigator Ed25519 public key must verify the record signature.

After verifying the incident, the module verifies **exactly two** receipt signatures over `[v190 domain, 'RECEIPT', incident digest, reviewer ID]`. The independent reviewer roster and public keys are supplied separately from the evidence; reviewer keys must be distinct from each other, from the investigator, the policy witness and the conflicted time observer. This prevents a reviewer receipt for a different incident being accepted as evidence for this one.

The read-only success verdict is `SIGNED_EQUIVOCATION_HANDOFF_ONLY` with incident digest, observer identity, divergent epoch and receipt count. It **does not authorize remediation or deployment**.

## Mandatory independent evidence

The caller must independently authenticate the v186 founder trust root and succession tip, v187 policy witness and policy tip, both v188 time tips, the investigator public key and the pair of reviewer public keys. Private keys used in local regression fixtures are ephemeral and are not release credentials.

## Limitations

- Two independently signed receipts prove signatures from two distinct keys, **not** human identity, organizational independence, governance approval or that reviewers examined evidence.
- The module verifies a supplied incident rather than persisting an append-only, globally observable incident ledger. Durable anti-replay, cross-run incident uniqueness, independent transparency publication, investigator/reviewer revocation, hardware key custody and evidence retention are not implemented. A future release needs an append-only durable register with authenticated external heads.
- v188 claimed Unix time is not automatically an independently accurate UTC time.
- The conflicted observer's competing, authentic signed timelines and both separately authenticated time tips are required. The verifier cannot discover an unpublished split view.
- External input must be collected via a trusted parser; adversarial JavaScript Proxy objects and hostile runtime monkey-patching are outside this module's evidence threat model.
- The output is evidence-only. All GO-13 deployment and merge gates remain closed.

## Regression validation

```sh
node --test tests/v190-signed-equivocation-handoff.test.js
npm test
```

18 tests cover valid independent double receipt, conflicting publications, forged signatures, mismatched tips/digests, missing and duplicate receipts, key reuse and untrusted reviewer identity, replayed receipts, hostile extra fields and accessors. GitHub CI PASS must be confirmed for the final commit, not assumed.

**GO-13 DRAFT / HOLD / DENY — no merge, no production rollout.**
