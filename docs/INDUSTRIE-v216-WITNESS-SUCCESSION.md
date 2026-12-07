# PALACO INDUSTRIE v216 — Independent Historical Checkpoint Witness Succession

**GO-13: DRAFT / HOLD / DENY.** No production deployment, merge or P.P. issue.

## New authenticated handover contract
- `security/v216-witness-succession.js` adds a separately SHA-256 linked **witness-trust succession register** for v215 signed incident checkpoints, binding checkpoint register identity, exact latest already-verified v215 checkpoint hash/revision, predecessor succession hash, and canonical old/new trust-roster hashes.
- A handover requires **at least two distinct Ed25519 signatures from outgoing trusted witnesses and two from incoming trusted witnesses**, over the exact same domain-separated succession bytes. Duplicate witness IDs, reused public-key material and modified handover fields are rejected.
- After an authenticated succession, old witness key fingerprints are placed into a retired set during historical replay. New roster keys and witness identities cannot reuse outgoing keys or IDs. Every stored transition is revalidated against its predecessor and both signature quorums.
- The append uses SQLite `BEGIN IMMEDIATE`, verifies an independently supplied predecessor pin and replays the v215 signed incident checkpoint to check current consistency.
- A full audit requires two separately supplied external pins: the latest succession register revision/hash and the latest v215 incident checkpoint revision/hash. It replays both local histories, including v214 signed conflict evidence and preserved quarantine.
- No successful result authorizes a remote publication retry or identity issuance. All verdicts explicitly retain `authorization: DENY`.

## Important scope constraints
- This v216 increment permits **one authenticated initial old-to-new signer transition**. A second rotation is deliberately denied because the v215 checkpoint format and audit do not yet bind a per-epoch signer roster. Claiming arbitrary future rotations without that integration would incorrectly validate later checkpoints under the original keys.
- After the first rotation, new signer identities are recorded and old keys retired for roster purposes. Integration of the new roster into actual future v215 checkpoint signing and historical per-revision checkpoint validation remains unfinished.
- The provided latest succession and checkpoint pins must be independently authenticated, stored and retained outside the privileged SQLite writer. Local data alone does not stop privileged rollback.
- The Ed25519 keys used by tests are ephemeral. There are no independent remote signing services, production secure key stores, trusted time checks, revocation distribution service or external publication mechanisms.
- A cryptographic handover proves possession of the supplied keys, not institutional independence or physical remote-storage durability.

## Verification
```sh
node --test tests/v216-witness-succession.test.js
```
Only declare tests PASS after confirming an exact GitHub Actions run on the committed head.
