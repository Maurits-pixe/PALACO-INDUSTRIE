# PALACO INDUSTRIE v229 — Reconciliation Checkpoint Witness Succession & Historical Signer Continuity

**GO-13: DRAFT / HOLD / DENY.** No release, merge, production rollout or identity issue.

## Historical Ed25519 witness succession
- `security/v229-reconciliation-witness-succession.js` introduces a separately SHA-256 linked, domain-separated historical witness succession ledger over **existing authenticated v228 reconciliation checkpoints**.
- Every transition binds the exact externally pinned v228 revision/head, the prior v229 transition hash, the v228 signed reconciliation-conflict fingerprint and both canonical outgoing and incoming Ed25519 witness roster fingerprints.
- Each handover requires **two distinct outgoing Ed25519 signatures and two distinct incoming Ed25519 signatures**, followed by a separate **two-signature incoming generation attestation** cryptographically binding the transition and previously signed v228 checkpoint.
- Retired witness IDs and public keys cannot be reintroduced in subsequent generations. Newly rotating v229 signers are rejected if they overlap original v225 publication witnesses or older signer generations v219/v216/v217/v222/v223.
- Historical transitions are verified with the **original generation's trust keys**. Each prior signed attestation must be valid before a further rotation is considered. The exact previously signed v228 checkpoint and conflict marker must survive. Transitions and their attestations are inserted together with SQLite `BEGIN IMMEDIATE`.
- Auditing requires the latest externally retained v229 succession head and exact v228 checkpoint head, then checks the signed v228/v227/v226/v225 histories and existing quarantine. All verdicts retain `authorization: DENY`.

## Important limitations
- v229 provides **successor witness attestations of previously issued v228 checkpoints**. The pre-existing v228 issuance format still uses the original v228 signer roster; issuance of new v228 checkpoints under the rotated roster is NOT enabled in this phase.
- Cryptographic key separation does not prove different organizations, independently operated external witness servers, protected off-host signing keys, trusted time or immutable remote storage.
- Signed v229 histories and their external anchors remain locally supplied. Privileged writers controlling local SQLite and all trusted latest heads can defeat locally reconstructed anti-rollback.
- Signer retirement is enforced within the authenticated v229 progression, not by a deployed worldwide CRL/OCSP mechanism.
- No network retry, conflict adjudication, P.P. issue, merge or deployment. v212 uncertainty and v214/v221/v225/v227 conflict quarantines remain.

## Regression
```sh
node --test tests/v229-reconciliation-witness-succession.test.js
```

Declare tests PASS only after exact GitHub Actions validation of the final commit.
