"use strict";

const { DatabaseSync } = require("node:sqlite");
const { createPublicKey, verify } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { verifySnapshot, verifyHandoff } = require("./v181-dual-root-continuity");

const DOMAIN = "PALACO-INDUSTRIE/v185/signed-history/1";
const RECEIPT_DOMAIN = "PALACO-INDUSTRIE/v183/atomic-receipt/1";
const HEX = /^[0-9a-f]{64}$/;
const BASE64_SIG = /^(?:[A-Za-z0-9+/]{4}){21}[A-Za-z0-9+/]{2}==$/;
function deny(reason) { throw new Error("DENY: " + reason); }
function exact(record, fields) {
  if (!record || typeof record !== "object" || Array.isArray(record) ||
      (Object.getPrototypeOf(record) !== Object.prototype && Object.getPrototypeOf(record) !== null) ||
      Object.keys(record).sort().join(",") !== fields.slice().sort().join(",")) {
    deny("malformed evidence shape");
  }
  for (const field of fields) {
    const descriptor = Object.getOwnPropertyDescriptor(record, field);
    if (!descriptor || !Object.prototype.hasOwnProperty.call(descriptor, "value")) {
      deny("accessor evidence fields forbidden");
    }
  }
}
function copySnapshot(snapshot) {
  exact(snapshot, ["sequence", "stateRoot", "evidenceRoot", "previousDigest", "digest"]);
  verifySnapshot(snapshot);
  return Object.freeze({
    sequence: snapshot.sequence, stateRoot: snapshot.stateRoot,
    evidenceRoot: snapshot.evidenceRoot, previousDigest: snapshot.previousDigest,
    digest: snapshot.digest
  });
}
function inspectEnvelope(envelope) {
  exact(envelope, ["domain", "snapshots", "signature"]);
  if (envelope.domain !== DOMAIN || !Array.isArray(envelope.snapshots) ||
      envelope.snapshots.length < 1 || envelope.snapshots.length > 10000) {
    deny("domain or history length invalid");
  }
  if (typeof envelope.signature !== "string" ||
      !BASE64_SIG.test(envelope.signature) ||
      Buffer.from(envelope.signature, "base64").length !== 64) {
    deny("invalid Ed25519 signature encoding");
  }
  const snapshots = envelope.snapshots.map(copySnapshot);
  for (let i = 1; i < snapshots.length; i++) {
    verifyHandoff(snapshots[i - 1], snapshots[i], snapshots[i - 1].digest);
  }
  return snapshots;
}
function encodeHistory(snapshots) {
  return Buffer.from(JSON.stringify([DOMAIN, snapshots.map(s => [
    s.sequence, s.stateRoot, s.evidenceRoot, s.previousDigest, s.digest
  ])]), "utf8");
}
// Signing is performed by an independent custodian; this module never holds
// private keys and never derives its trust anchor from the evidence.
function historyPayload(snapshots) {
  if (!Array.isArray(snapshots) || snapshots.length < 1 || snapshots.length > 10000) {
    deny("invalid snapshot list");
  }
  const items = snapshots.map(copySnapshot);
  for (let i = 1; i < items.length; i++) {
    verifyHandoff(items[i - 1], items[i], items[i - 1].digest);
  }
  return encodeHistory(items);
}
function assertDbPath(filename) {
  if (typeof filename !== "string" || !path.isAbsolute(filename)) deny("absolute database path required");
  const directory = path.dirname(filename);
  if (fs.realpathSync.native(directory) !== directory) deny("database directory not canonical");
  const parent = fs.lstatSync(directory), file = fs.lstatSync(filename);
  if (!parent.isDirectory() || parent.isSymbolicLink() ||
      !file.isFile() || file.isSymbolicLink()) deny("unsafe database path");
  return filename;
}
function verifySignedHistory(filename, envelope, trustedPublicKey) {
  const snapshots = inspectEnvelope(envelope);
  let key;
  try {
    // Node's createPublicKey() expects private-key input when given a
    // KeyObject. Already-public KeyObjects must be used directly.
    key = trustedPublicKey && trustedPublicKey.type === "public" ?
      trustedPublicKey : createPublicKey(trustedPublicKey);
  } catch { deny("trusted public key invalid"); }
  if (key.type !== "public" || key.asymmetricKeyType !== "ed25519") {
    deny("Ed25519 public key required");
  }
  if (!verify(null, encodeHistory(snapshots), key, Buffer.from(envelope.signature, "base64"))) {
    deny("historical signature mismatch");
  }
  const db = new DatabaseSync(assertDbPath(filename), {readOnly: true, timeout: 3000});
  let active = false;
  try {
    db.exec("BEGIN"); active = true;
    const checks = db.prepare("PRAGMA integrity_check").all();
    if (checks.length !== 1 || checks[0].integrity_check !== "ok") deny("SQLite integrity check failed");
    const heads = db.prepare("SELECT * FROM v183_checkpoint").all();
    if (heads.length !== 1 || heads[0].id !== 1) deny("checkpoint cardinality invalid");
    const actualHead = heads[0], signedHead = snapshots[snapshots.length - 1];
    if (actualHead.sequence !== signedHead.sequence ||
        actualHead.state_root !== signedHead.stateRoot ||
        actualHead.evidence_root !== signedHead.evidenceRoot ||
        actualHead.previous_digest !== signedHead.previousDigest ||
        actualHead.digest !== signedHead.digest) deny("signed head differs from checkpoint");
    const rows = db.prepare("SELECT * FROM v183_receipt ORDER BY sequence ASC").all();
    if (rows.length !== snapshots.length - 1) deny("missing or surplus historical receipts");
    for (let i = 0; i < rows.length; i++) {
      const row = rows[i], prev = snapshots[i], next = snapshots[i + 1];
      if (row.domain !== RECEIPT_DOMAIN || row.previous_digest !== prev.digest ||
          row.current_digest !== next.digest || row.sequence !== next.sequence) {
        deny("historical receipt does not match signed dual roots");
      }
    }
    db.exec("COMMIT"); active = false;
    return Object.freeze({
      verdict: "SIGNED_HISTORY_MATCH_ONLY",
      sequence: signedHead.sequence,
      digest: signedHead.digest,
      historicalRootsChecked: snapshots.length,
      receiptsChecked: rows.length
    });
  } finally {
    if (active) {
      try { db.exec("ROLLBACK"); } catch { /* preserve original error */ }
    }
    db.close();
  }
}
module.exports = { historyPayload, verifySignedHistory };
