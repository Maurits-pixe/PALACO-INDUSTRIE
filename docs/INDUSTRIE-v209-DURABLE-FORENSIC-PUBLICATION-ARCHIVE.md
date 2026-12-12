# PALACO INDUSTRIE v209 — Durable Independent Forensic Publication Archive & External Evidence Reconciliation

**GO-13: DRAFT / HOLD / DENY.** No merge, production rollout, restoration, trust grant, or issuance.

## Local transactional archive of signed v208 publication history

`security/v209-durable-forensic-publication-archive.js` adds a **separate local SQLite evidence archive** to v208's independently signed publication proof history.

`bootstrap(externallyAuthenticatedGenesis)` validates a domain-separated genesis SHA-256 anchor and refuses already initialized or orphaned state.

`append(evidence, externallyAuthenticatedPreviousHead)` **re-verifies every v208 publication signature and complete v207 forensic result first**. It then obtains a SQLite `BEGIN IMMEDIATE` transaction, compares the supplied independently authenticated previous archive digest to the persisted head, enforces an immutable prefix of original publication objects and fixed historical forensic trust roots, and inserts a SHA-256-linked snapshot while performing a transactional compare-and-swap head update. The journal mode is WAL with `synchronous=FULL`; failed checks roll back.

`audit(externallyAuthenticatedArchiveHead)` performs a consistent SQLite read transaction, checks SQLite integrity, full sequential snapshot counts, stored evidence bytes and their SHA-256 predecessor chain, exact historical signed-publication extension and full **re-execution of the v208→v207→v206→v205→v204→v203→v202→v199 verification pipeline**, including the underlying v199 recovery receipts and v204 forensic audit archive. Every snapshot must remain independently valid against its stored but separately sourced pins and external anchor values. The last archive hash is compared to the independently authenticated final v209 head. A successful result is `INDEPENDENT_DURABLE_FORENSIC_PUBLICATION_AUDIT_ONLY`.

## Important trust boundaries

- **Locally stored heads are not independently authenticated.** Callers must obtain the genesis, every CAS predecessor and terminal v209 audit hash through independent channels. The module cannot prove that the claimed external source is truly trustworthy.
- Historical v208 signed publication entries are append-only under this prototype's API. Root values, publisher identities and keys, and original v207 report context are immutable between snapshots; any new forensic archive state requires a separately authenticated publication history.
- **No external publication or delivery is implemented**. The signatures certify bytes, not independent review by people or institutions, receipt by a third party, global transparency, trusted time or external legal authority.
- v209 is a single-node SQLite WAL archive, not tamper-proof external evidence storage. Read-only SQL transactions do not establish disk-level zero-write forensic acquisition.
- v209 reopens existing v204 and v199 source archives for forensic checks, so it is not a standalone portable/source-free proof archive.
- Evidence per complete snapshot is bounded to 4,000,000 UTF-8 bytes and strict JSON structure. Malicious JS Proxy inputs, monkey-patched Node internals and concurrent mutation of in-process objects remain outside this prototype.
- The verifier rejects stale CAS attempts and corrupted snapshots, but does not implement network consensus, key escrow, public witness distribution, off-host immutable publication, or recovery operations.
- No positive forensic verdict grants permission for GO-13 release.

## Validation

```sh
node --test tests/v209-durable-forensic-publication-archive.test.js
npm test
```

20 targeted tests cover valid independent publication persistence, reopens and complete forensic replays, strict chronological extension, replay and stale-CAS denial, competing writers, invalid signatures and terminal tips, publisher and roster substitution, tampered or removed v209 snapshots, altered v204 or v199 source evidence, wrong final archive anchors, filename aliasing and repeat bootstrap.

**GO-13 remains DRAFT / HOLD / DENY.**
