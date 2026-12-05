# PALACO INDUSTRIE v203 — Independent Forensic Recovery Attestation & Historical Audit Receipt Chain

**GO-13: DRAFT / HOLD / DENY.** This is forensic verification only. No merge, production rollout, restoration, trust grant, or issuance.

## Independent forensic report verification

`security/v203-independent-forensic-audit-receipts.js` recomputes the **entire** v202 rotated-witness forensic archive recovery audit before evaluating any v203 audit signatures. The independent v202 verification includes authenticated historical v201 witness succession, every v199 SQLite archive snapshot and SHA-256 predecessor, original v197 recovery publications, and both v198 recipient receipt histories. The v202 successful report is canonically domain-separated and hashed, binding archive ID, v199 archive digest, v201 roster digest, v200 handoff checkpoint digest, counts, and both final recipient receipt heads.

## Two separately signed historical audit receipts per record

Every v203 audit record binds domain, archive identity, a consecutive audit sequence starting at 1, the **exact recomputed** v202 forensic report digest, and its preceding v203 audit chain digest. Two independently pinned Ed25519 auditors each sign their own auditor-ID-bound receipt. A canonical signed audit entry is hashed into the next chain link. The final v203 audit digest must match an **independently authenticated external audit end anchor**.

The two auditor keys must be distinct from each other and from **every retired or currently active v201 archive checkpoint witness key**. Reject wrong external audit anchors, missing or duplicate audit receipts, repeated audit sequences, broken predecessor chains, forged audit signatures, archived receipt tampering, or mismatching forensic report digests.

`verifyForensicAuditReceipts(filename, archiveId, handoffs, history, initialWitnessPins, externalRosterTip, externalHandoffTip, externalArchiveHead, auditEntries, auditorPins, externalAuditTip)` returns `INDEPENDENT_FORENSIC_AUDIT_RECEIPTS_ONLY` only after all layers match.

## Limits

- An audit receipt proves possession of a signing key, **not** independent review by a human/organization, real-world receipt of evidence, publication, trusted time, or unalterable off-host retention.
- The verifier validates **supplied** audit entries and the external terminal anchor. v203 does not persist these audit receipts, run an external transparency service or monitor third-party disclosure.
- Each audit record in this version attests to the same **current recomputed** v202 report. It is not a time series of different historical archive states. Signing a new archive state requires a new audit chain and an independently pinned new end anchor.
- Auditor public-key identities and roster/checkpoint/archive/audit terminal hashes must be authenticated outside of the evidence provided to this verifier. Without that separation, local self-authentication cannot prevent rollback.
- Auditor key isolation is enforced against v201 historical checkpoint witnesses, not automatically against every v197 recovery publisher or v198 recipient public key contained in local archive evidence. Deployments must also independently verify organizational separation.
- Read-only SQLite verification does not imply zero-write forensic acquisition; SQLite journal/WAL and filesystem security depend on the host. This prototype does not restore production data.
- Strict JSON ingestion is assumed. Hostile JS Proxies, monkey-patched Node builtins and concurrent mutation of in-process evidence are outside this module's runtime integrity assurance.
- No positive forensic result grants release authority.

## Tests

```sh
node --test tests/v203-independent-forensic-audit-receipts.test.js
npm test
```

19 new positive and adversarial regressions exercise exact report binding, dual-auditor receipts, chronological continuity, replay, swapped/missing/forged receipt evidence, retired witness keys, wrong external anchors, tampered v199 rows, forged witness rosters, extra fields and accessors.

**GO-13 remains DRAFT / HOLD / DENY.**
