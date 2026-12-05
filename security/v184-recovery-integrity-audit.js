"use strict";

const { DatabaseSync } = require("node:sqlite");
const fs = require("node:fs");
const path = require("node:path");
const { verifySnapshot } = require("./v181-dual-root-continuity");

const HEX = /^[0-9a-f]{64}$/;
const DOMAIN = "PALACO-INDUSTRIE/v183/atomic-receipt/1";
function deny(reason) { throw new Error("DENY: " + reason); }
function digest(value, label) {
  if (typeof value !== "string" || !HEX.test(value)) deny("invalid " + label);
}
function natural(value, label) {
  if (!Number.isSafeInteger(value) || value < 0) deny("invalid " + label);
}
function dbPath(filename) {
  if (typeof filename !== "string" || !path.isAbsolute(filename)) deny("absolute database path required");
  const directory = path.dirname(filename);
  if (fs.realpathSync.native(directory) !== directory) deny("noncanonical database directory");
  const parent = fs.lstatSync(directory);
  const stat = fs.lstatSync(filename);
  if (!parent.isDirectory() || parent.isSymbolicLink() ||
      !stat.isFile() || stat.isSymbolicLink()) deny("unsafe database path");
  return filename;
}
function headSnapshot(row) {
  if (!row) deny("checkpoint missing");
  const snapshot = {
    sequence: row.sequence,
    stateRoot: row.state_root,
    evidenceRoot: row.evidence_root,
    previousDigest: row.previous_digest,
    digest: row.digest
  };
  verifySnapshot(snapshot);
  return snapshot;
}
/**
 * Independent, logical read-only audit of a v183 local SQLite database.
 * The initial digest/sequence and expected head MUST come from independently
 * authenticated evidence. This does not authenticate those inputs itself.
 * Full intermediate snapshot roots are not stored in v183 receipts, so this
 * validates receipt sequence/linkage, not historical root contents.
 */
function auditRecovery(filename, anchors) {
  if (anchors === null || typeof anchors !== "object" || Array.isArray(anchors) ||
      Object.keys(anchors).sort().join(",") !==
      ["initialDigest", "initialSequence", "expectedHeadDigest"].sort().join(",")) {
    deny("three externally authenticated anchors required");
  }
  digest(anchors.initialDigest, "initial digest");
  digest(anchors.expectedHeadDigest, "expected head digest");
  natural(anchors.initialSequence, "initial sequence");
  const db = new DatabaseSync(dbPath(filename), {readOnly: true, timeout: 3000});
  let begun = false;
  try {
    db.exec("BEGIN");
    begun = true;
    const checks = db.prepare("PRAGMA integrity_check").all();
    if (checks.length !== 1 || checks[0].integrity_check !== "ok") deny("SQLite integrity check failed");
    const heads = db.prepare("SELECT * FROM v183_checkpoint").all();
    if (heads.length !== 1 || heads[0].id !== 1) deny("invalid checkpoint cardinality");
    const head = headSnapshot(heads[0]);
    if (head.digest !== anchors.expectedHeadDigest) deny("checkpoint differs from authenticated head");
    const rows = db.prepare("SELECT * FROM v183_receipt ORDER BY sequence ASC").all();
    if (!Number.isSafeInteger(rows.length) ||
        rows.length > Number.MAX_SAFE_INTEGER - anchors.initialSequence) deny("sequence overflow");
    let last = anchors.initialDigest;
    let sequence = anchors.initialSequence;
    const seenPredecessors = new Set(), seenSuccessors = new Set();
    for (const row of rows) {
      digest(row.previous_digest, "receipt predecessor");
      digest(row.current_digest, "receipt successor");
      natural(row.sequence, "receipt sequence");
      if (row.domain !== DOMAIN) deny("receipt domain mismatch");
      if (seenPredecessors.has(row.previous_digest) || seenSuccessors.has(row.current_digest)) {
        deny("duplicate receipt");
      }
      if (row.sequence !== sequence + 1) deny("receipt sequence gap, replay or rollback");
      if (row.previous_digest !== last) deny("receipt history fork or missing link");
      seenPredecessors.add(row.previous_digest);
      seenSuccessors.add(row.current_digest);
      last = row.current_digest;
      sequence = row.sequence;
    }
    if (head.sequence !== sequence || head.digest !== last) deny("head/receipt history mismatch");
    if (rows.length === 0) {
      if (head.digest !== anchors.initialDigest) deny("unexplained checkpoint transition");
    } else if (head.previousDigest !== rows[rows.length - 1].previous_digest) {
      deny("head predecessor differs from final receipt");
    }
    db.exec("COMMIT");
    begun = false;
    return Object.freeze({
      verdict: "LOGICAL_RECOVERY_AUDIT_ONLY",
      sequence: head.sequence,
      digest: head.digest,
      receiptsChecked: rows.length
    });
  } finally {
    if (begun) {
      try { db.exec("ROLLBACK"); } catch { /* preserve original failure */ }
    }
    db.close();
  }
}
module.exports = { auditRecovery };
