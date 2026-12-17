"use strict";
const { DatabaseSync } = require("node:sqlite");
const fs = require("node:fs");
const path = require("node:path");
const { verifyHandoff, verifySnapshot } = require("./v181-dual-root-continuity");

// This module proves local atomic DB state transitions only; NOT signer authority.
const HEX = /^[0-9a-f]{64}$/;
const DOMAIN = "PALACO-INDUSTRIE/v183/atomic-receipt/1";
function deny(message) { throw new Error("DENY: " + message); }
function snapshotColumns(snapshot) {
  verifySnapshot(snapshot);
  return [snapshot.sequence, snapshot.stateRoot, snapshot.evidenceRoot,
    snapshot.previousDigest, snapshot.digest];
}
function snapshotFromRow(row) {
  if (!row) deny("missing checkpoint");
  const s = {sequence: row.sequence, stateRoot: row.state_root,
    evidenceRoot: row.evidence_root, previousDigest: row.previous_digest, digest: row.digest};
  verifySnapshot(s);
  return s;
}
function assertDbPath(filename) {
  if (typeof filename !== "string" || !path.isAbsolute(filename) || filename === ":memory:") {
    throw new TypeError("DENY: a trusted absolute database path is required");
  }
  const directory = path.dirname(filename);
  if (fs.realpathSync.native(directory) !== directory) deny("database directory must be canonical");
  const parent = fs.lstatSync(directory);
  if (!parent.isDirectory() || parent.isSymbolicLink()) deny("unsafe database directory");
  try {
    const stat = fs.lstatSync(filename);
    if (!stat.isFile() || stat.isSymbolicLink()) deny("unsafe database file");
  } catch (e) { if (e.code !== "ENOENT") throw e; }
  return filename;
}
class TransactionalReplayLedger {
  constructor(filename) {
    this.db = new DatabaseSync(assertDbPath(filename), {timeout: 3000});
    try {
      this.db.exec("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;");
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS v183_checkpoint (
          id INTEGER PRIMARY KEY CHECK(id=1),
          sequence INTEGER NOT NULL CHECK(sequence>=0),
          state_root TEXT NOT NULL, evidence_root TEXT NOT NULL,
          previous_digest TEXT NOT NULL, digest TEXT NOT NULL UNIQUE
        );
        CREATE TABLE IF NOT EXISTS v183_receipt (
          previous_digest TEXT PRIMARY KEY,
          current_digest TEXT NOT NULL UNIQUE,
          sequence INTEGER NOT NULL UNIQUE CHECK(sequence>0),
          domain TEXT NOT NULL CHECK(domain='PALACO-INDUSTRIE/v183/atomic-receipt/1')
        );
      `);
    } catch (e) { this.db.close(); throw e; }
  }
  close() { this.db.close(); }
  #getHeadRow() { return this.db.prepare("SELECT * FROM v183_checkpoint WHERE id=1").get(); }
  head() {
    const row = this.#getHeadRow();
    return row ? Object.freeze(snapshotFromRow(row)) : null;
  }
  receipt(predecessorDigest) {
    if (typeof predecessorDigest !== "string" || !HEX.test(predecessorDigest)) {
      throw new TypeError("DENY: invalid predecessor digest");
    }
    const row = this.db.prepare("SELECT * FROM v183_receipt WHERE previous_digest=?").get(predecessorDigest);
    return row ? Object.freeze({previousDigest:row.previous_digest,currentDigest:row.current_digest,
      sequence:row.sequence,domain:row.domain}) : null;
  }
  // Authenticated bootstrap anchor must be independently established by caller.
  bootstrap(initial, authenticatedAnchor) {
    const values = snapshotColumns(initial);
    if (authenticatedAnchor !== initial.digest || typeof authenticatedAnchor !== "string" ||
        !HEX.test(authenticatedAnchor)) deny("untrusted bootstrap anchor");
    this.db.exec("BEGIN IMMEDIATE");
    try {
      if (this.#getHeadRow()) deny("already bootstrapped");
      const existing = this.db.prepare("SELECT COUNT(*) AS n FROM v183_receipt").get();
      if (existing.n !== 0) deny("orphaned receipts");
      this.db.prepare(`INSERT INTO v183_checkpoint
        (id,sequence,state_root,evidence_root,previous_digest,digest)
        VALUES (1,?,?,?,?,?)`).run(...values);
      this.db.exec("COMMIT");
      return Object.freeze({verdict:"BOOTSTRAP_RECORDED_ONLY",digest:initial.digest});
    } catch(e) { this.db.exec("ROLLBACK"); throw e; }
  }
  commit(previous, current, authenticatedAnchor) {
    const checked = verifyHandoff(previous, current, authenticatedAnchor);
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const head = snapshotFromRow(this.#getHeadRow());
      if (head.digest !== previous.digest || head.sequence !== previous.sequence ||
          head.stateRoot !== previous.stateRoot || head.evidenceRoot !== previous.evidenceRoot ||
          head.previousDigest !== previous.previousDigest) deny("persisted head mismatch");
      if (this.receipt(previous.digest)) deny("predecessor already consumed");
      this.db.prepare(`INSERT INTO v183_receipt
        (previous_digest,current_digest,sequence,domain) VALUES (?,?,?,?)`)
        .run(previous.digest, current.digest, current.sequence, DOMAIN);
      const info = this.db.prepare(`UPDATE v183_checkpoint SET
        sequence=?,state_root=?,evidence_root=?,previous_digest=?,digest=?
        WHERE id=1 AND digest=? AND sequence=?`).run(
          ...snapshotColumns(current), previous.digest, previous.sequence);
      if (info.changes !== 1) deny("conditional checkpoint update failed");
      this.db.exec("COMMIT");
      return Object.freeze({verdict:"ATOMIC_LOCAL_COMMIT_ONLY",sequence:checked.sequence,
        digest:checked.digest,previousDigest:previous.digest});
    } catch(e) { this.db.exec("ROLLBACK"); throw e; }
  }
}
module.exports = { TransactionalReplayLedger };
