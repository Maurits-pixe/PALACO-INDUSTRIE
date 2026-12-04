"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { verifyHandoff } = require("./v181-dual-root-continuity");

// v182 is an irreversible LOCAL replay claim, not a transaction around external
// state, signature verification, signer authorization, or trusted-anchor creation.
// A claim can be abandoned, but never removed automatically.
const DOMAIN = "PALACO-INDUSTRIE/v182/replay-claim/1";
const HEX = /^[0-9a-f]{64}$/;

function assertDirectory(directory) {
  if (typeof directory !== "string" || !path.isAbsolute(directory)) {
    throw new TypeError("DENY: directory must be an absolute trusted path");
  }
  const stat = fs.lstatSync(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    throw new Error("DENY: replay directory must be an existing real directory");
  }
  // Existing on-disk records MUST be retained across restarts. Never auto-mkdir.
  if (fs.realpathSync.native(directory) !== path.resolve(directory)) {
    throw new Error("DENY: replay directory path must not use symlinks");
  }
  return directory;
}

function claimPath(directory, predecessorDigest) {
  if (typeof predecessorDigest !== "string" || !HEX.test(predecessorDigest)) {
    throw new TypeError("DENY: invalid predecessor digest");
  }
  return path.join(directory, "v182-" + predecessorDigest + ".claim");
}

function readClaim(directory, predecessorDigest) {
  const fullPath = claimPath(assertDirectory(directory), predecessorDigest);
  // lstat first to reject symlinks; local state directory must have protected
  // ownership/permissions and must never be writable by untrusted actors.
  const stat = fs.lstatSync(fullPath);
  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw new Error("DENY: replay claim is not a regular file");
  }
  const raw = fs.readFileSync(fullPath, "utf8");
  if (Buffer.byteLength(raw, "utf8") > 2048) {
    throw new Error("DENY: malformed replay claim");
  }
  let record;
  try { record = JSON.parse(raw); }
  catch { throw new Error("DENY: incomplete replay claim"); }
  if (record === null || typeof record !== "object" || Array.isArray(record) ||
      Object.keys(record).sort().join(",") !==
      ["currentDigest", "domain", "previousDigest", "sequence"].sort().join(",") ||
      record.domain !== DOMAIN || record.previousDigest !== predecessorDigest ||
      typeof record.currentDigest !== "string" || !HEX.test(record.currentDigest) ||
      !Number.isSafeInteger(record.sequence) || record.sequence < 1) {
    throw new Error("DENY: replay claim contents invalid");
  }
  return Object.freeze(record);
}

function claimHandoff(directory, previous, current, authenticatedPreviousDigest) {
  // Verify first; claim only after all v181 continuity checks have succeeded.
  const checked = verifyHandoff(previous, current, authenticatedPreviousDigest);
  const root = assertDirectory(directory);
  const fullPath = claimPath(root, previous.digest);
  const record = JSON.stringify({
    domain: DOMAIN,
    previousDigest: previous.digest,
    currentDigest: current.digest,
    sequence: current.sequence
  }) + "\n";
  let fd;
  try {
    // O_EXCL|O_CREAT serializes concurrent writers for the same predecessor
    // on a supported local filesystem. No overwrite, retry, or auto-removal.
    fd = fs.openSync(fullPath, fs.constants.O_WRONLY | fs.constants.O_CREAT |
      fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0), 0o600);
    const bytes = Buffer.from(record, "utf8");
    let offset = 0;
    while (offset < bytes.length) {
      const n = fs.writeSync(fd, bytes, offset, bytes.length - offset, offset);
      if (n <= 0) throw new Error("DENY: replay claim write made no progress");
      offset += n;
    }
    fs.fsyncSync(fd);
  } catch (error) {
    // Intentionally leave partial records in place; uncertainty is DENY.
    if (error && error.code === "EEXIST") throw new Error("DENY: predecessor already claimed");
    throw error;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
  // Persist directory entry where supported; no success until persisted.
  const dirFd = fs.openSync(root, fs.constants.O_RDONLY | (fs.constants.O_DIRECTORY || 0));
  try { fs.fsyncSync(dirFd); }
  finally { fs.closeSync(dirFd); }
  return Object.freeze({
    verdict: "LOCAL_CLAIM_ONLY",
    sequence: checked.sequence,
    digest: checked.digest,
    previousDigest: previous.digest
  });
}

module.exports = { claimHandoff, readClaim };
