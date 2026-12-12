"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { snapshotDigest, verifySnapshot, verifyHandoff } = require("../security/v181-dual-root-continuity");

const ROOT_A = "a".repeat(64), ROOT_B = "b".repeat(64);
const ROOT_C = "c".repeat(64), ROOT_D = "d".repeat(64);
const ZERO = "0".repeat(64);

function snapshot(sequence, stateRoot, evidenceRoot, previousDigest) {
  const values = { sequence, stateRoot, evidenceRoot, previousDigest };
  return { ...values, digest: snapshotDigest(values) };
}
function pair() {
  const previous = snapshot(10, ROOT_A, ROOT_B, ZERO);
  const current = snapshot(11, ROOT_C, ROOT_D, previous.digest);
  return { previous, current };
}
function denied(fn, pattern) { assert.throws(fn, pattern); }

test("v181 valid linked dual-root snapshots", () => {
  const { previous, current } = pair();
  const result = verifyHandoff(previous, current, previous.digest);
  assert.equal(result.verdict, "CONTINUITY_ONLY");
  assert.equal(result.sequence, 11);
  assert.equal(Object.isFrozen(result), true);
});
test("v181 verifies a valid individual snapshot", () => {
  assert.equal(verifySnapshot(pair().current), true);
});
test("v181 changed state root rejected", () => {
  const { previous, current } = pair();
  current.stateRoot = ROOT_A;
  denied(() => verifyHandoff(previous, current, previous.digest), /digest mismatch/);
});
test("v181 changed evidence root rejected", () => {
  const { previous, current } = pair();
  current.evidenceRoot = ROOT_B;
  denied(() => verifyHandoff(previous, current, previous.digest), /digest mismatch/);
});
test("v181 changed sequence rejected", () => {
  const { previous, current } = pair();
  current.sequence = 12;
  denied(() => verifyHandoff(previous, current, previous.digest), /digest mismatch/);
});
test("v181 changed previous digest rejected", () => {
  const { previous, current } = pair();
  current.previousDigest = ZERO;
  denied(() => verifyHandoff(previous, current, previous.digest), /digest mismatch/);
});
test("v181 wrong trusted anchor rejected", () => {
  const { previous, current } = pair();
  denied(() => verifyHandoff(previous, current, ROOT_A), /trusted anchor/);
});
test("v181 replay rejected even when correctly rehashed", () => {
  const { previous } = pair();
  const replay = snapshot(10, ROOT_C, ROOT_D, previous.digest);
  denied(() => verifyHandoff(previous, replay, previous.digest), /rollback, replay/);
});
test("v181 rollback rejected even when correctly rehashed", () => {
  const { previous } = pair();
  const rollback = snapshot(9, ROOT_C, ROOT_D, previous.digest);
  denied(() => verifyHandoff(previous, rollback, previous.digest), /rollback, replay/);
});
test("v181 skipped sequence rejected", () => {
  const { previous } = pair();
  const skipped = snapshot(12, ROOT_C, ROOT_D, previous.digest);
  denied(() => verifyHandoff(previous, skipped, previous.digest), /rollback, replay/);
});
test("v181 forged predecessor link rejected with recomputed digest", () => {
  const { previous } = pair();
  const forged = snapshot(11, ROOT_C, ROOT_D, ZERO);
  denied(() => verifyHandoff(previous, forged, previous.digest), /broken predecessor/);
});
test("v181 unknown fields fail closed", () => {
  const { current } = pair();
  denied(() => verifySnapshot({ ...current, authority: "GRANTED" }), /fields/);
});
test("v181 missing fields fail closed", () => {
  const { current } = pair();
  delete current.stateRoot;
  denied(() => verifySnapshot(current), /fields/);
});
test("v181 arrays fail closed", () => denied(() => verifySnapshot([]), /plain record/));
test("v181 non-plain prototype rejected", () => {
  const { current } = pair();
  denied(() => verifySnapshot(Object.assign(Object.create({ elevated: true }), current)), /prototype/);
});
test("v181 uppercase digest rejected", () => {
  const { current } = pair();
  current.digest = current.digest.toUpperCase();
  denied(() => verifySnapshot(current), /lowercase hex/);
});
test("v181 non-integer sequences rejected", () => {
  denied(() => snapshot(1.25, ROOT_A, ROOT_B, ZERO), /invalid sequence/);
});
test("v181 numeric overflow rejected", () => {
  denied(() => snapshot(Number.MAX_SAFE_INTEGER + 1, ROOT_A, ROOT_B, ZERO), /invalid sequence/);
});
test("v181 counter overflow denied", () => {
  const previous = snapshot(Number.MAX_SAFE_INTEGER, ROOT_A, ROOT_B, ZERO);
  const current = snapshot(Number.MAX_SAFE_INTEGER, ROOT_C, ROOT_D, previous.digest);
  denied(() => verifyHandoff(previous, current, previous.digest), /rollback, replay/);
});
test("v181 invalid trusted anchor rejected", () => {
  const { previous, current } = pair();
  denied(() => verifyHandoff(previous, current, "not-a-digest"), /trustedPreviousDigest/);
});

test("v181 dynamic state-root getter rejected before invocation", () => {
  const { current } = pair();
  let called = 0;
  Object.defineProperty(current, "stateRoot", {
    enumerable: true, configurable: true,
    get() { called++; return called % 2 ? ROOT_C : ROOT_A; }
  });
  denied(() => verifySnapshot(current), /accessors are forbidden/);
  assert.equal(called, 0);
});
test("v181 digest getter rejected before invocation", () => {
  const { current } = pair();
  let called = 0;
  const digest = current.digest;
  Object.defineProperty(current, "digest", {
    enumerable: true, configurable: true,
    get() { called++; return digest; }
  });
  denied(() => verifySnapshot(current), /accessors are forbidden/);
  assert.equal(called, 0);
});
test("v181 sequence setter rejected", () => {
  const { current } = pair();
  let value = current.sequence;
  Object.defineProperty(current, "sequence", {
    enumerable: true, configurable: true,
    get() { return value; },
    set(next) { value = next; }
  });
  denied(() => verifySnapshot(current), /accessors are forbidden/);
});
