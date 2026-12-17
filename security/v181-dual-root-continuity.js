"use strict";

const { createHash, timingSafeEqual } = require("node:crypto");

const DOMAIN = "PALACO-INDUSTRIE/v181/dual-root-snapshot/1";
const FIELDS = ["sequence", "stateRoot", "evidenceRoot", "previousDigest", "digest"];
const HEX = /^[0-9a-f]{64}$/;

function assertHex(value, name) {
  if (typeof value !== "string" || !HEX.test(value)) {
    throw new TypeError(name + " must be 64 lowercase hex characters");
  }
}

function assertSnapshot(snapshot) {
  if (snapshot === null || typeof snapshot !== "object" || Array.isArray(snapshot)) {
    throw new TypeError("snapshot must be a plain record");
  }
  if (Object.getPrototypeOf(snapshot) !== Object.prototype &&
      Object.getPrototypeOf(snapshot) !== null) {
    throw new TypeError("snapshot prototype is not permitted");
  }
  if (Object.keys(snapshot).length !== FIELDS.length ||
      FIELDS.some((key) => !Object.prototype.hasOwnProperty.call(snapshot, key))) {
    throw new TypeError("snapshot fields must match the v181 contract exactly");
  }
  // Require ordinary own data descriptors: getters/setters can change the
  // observed root, sequence, or digest between validation and hashing.
  for (const key of FIELDS) {
    const descriptor = Object.getOwnPropertyDescriptor(snapshot, key);
    if (!descriptor || !Object.prototype.hasOwnProperty.call(descriptor, "value")) {
      throw new TypeError("DENY: snapshot accessors are forbidden");
    }
  }
  if (!Number.isSafeInteger(snapshot.sequence) || snapshot.sequence < 0) {
    throw new TypeError("sequence must be a nonnegative safe integer");
  }
  for (const key of ["stateRoot", "evidenceRoot", "previousDigest", "digest"]) {
    assertHex(snapshot[key], key);
  }
}

function snapshotDigest({ sequence, stateRoot, evidenceRoot, previousDigest }) {
  if (!Number.isSafeInteger(sequence) || sequence < 0) {
    throw new TypeError("invalid sequence");
  }
  for (const [key, value] of Object.entries({ stateRoot, evidenceRoot, previousDigest })) {
    assertHex(value, key);
  }
  const bytes = JSON.stringify([DOMAIN, sequence, stateRoot, evidenceRoot, previousDigest]);
  return createHash("sha256").update(bytes, "utf8").digest("hex");
}

function equalDigests(a, b) {
  assertHex(a, "digest a");
  assertHex(b, "digest b");
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

function verifySnapshot(snapshot) {
  assertSnapshot(snapshot);
  if (!equalDigests(snapshot.digest, snapshotDigest(snapshot))) {
    throw new Error("DENY: snapshot digest mismatch");
  }
  return true;
}

/**
 * This is a digest-continuity validator, NOT a signature or authorization verifier.
 * trustedPreviousDigest must originate from a separately authenticated trust anchor.
 */
function verifyHandoff(previous, current, trustedPreviousDigest) {
  assertHex(trustedPreviousDigest, "trustedPreviousDigest");
  verifySnapshot(previous);
  verifySnapshot(current);
  if (!equalDigests(previous.digest, trustedPreviousDigest)) {
    throw new Error("DENY: predecessor is not the trusted anchor");
  }
  if (previous.sequence === Number.MAX_SAFE_INTEGER ||
      current.sequence !== previous.sequence + 1) {
    throw new Error("DENY: rollback, replay, or sequence gap");
  }
  if (!equalDigests(current.previousDigest, previous.digest)) {
    throw new Error("DENY: broken predecessor link");
  }
  return Object.freeze({
    verdict: "CONTINUITY_ONLY",
    sequence: current.sequence,
    digest: current.digest,
    stateRoot: current.stateRoot,
    evidenceRoot: current.evidenceRoot
  });
}

module.exports = { snapshotDigest, verifySnapshot, verifyHandoff };
