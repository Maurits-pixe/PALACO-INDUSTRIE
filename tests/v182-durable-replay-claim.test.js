"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { snapshotDigest } = require("../security/v181-dual-root-continuity");
const { claimHandoff, readClaim } = require("../security/v182-durable-replay-claim");

const A = "a".repeat(64), B = "b".repeat(64), C = "c".repeat(64),
  D = "d".repeat(64), ZERO = "0".repeat(64);
function make(sequence, stateRoot, evidenceRoot, previousDigest) {
  const values = { sequence, stateRoot, evidenceRoot, previousDigest };
  return { ...values, digest: snapshotDigest(values) };
}
function pair() {
  const previous = make(20, A, B, ZERO);
  const current = make(21, C, D, previous.digest);
  return { previous, current };
}
function temp(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "palaco-v182-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
test("v182 persists a validated claim and reads after reopen", t => {
  const dir = temp(t), { previous, current } = pair();
  const result = claimHandoff(dir, previous, current, previous.digest);
  assert.equal(result.verdict, "LOCAL_CLAIM_ONLY");
  assert.equal(readClaim(dir, previous.digest).currentDigest, current.digest);
});
test("v182 refuses identical replay after claim", t => {
  const dir = temp(t), { previous, current } = pair();
  claimHandoff(dir, previous, current, previous.digest);
  assert.throws(() => claimHandoff(dir, previous, current, previous.digest), /already claimed/);
});
test("v182 refuses competing successor with identical predecessor", t => {
  const dir = temp(t), { previous, current } = pair();
  claimHandoff(dir, previous, current, previous.digest);
  const competing = make(21, B, C, previous.digest);
  assert.throws(() => claimHandoff(dir, previous, competing, previous.digest), /already claimed/);
});
test("v182 allows a fresh successor of claimed successor", t => {
  const dir = temp(t), { previous, current } = pair();
  claimHandoff(dir, previous, current, previous.digest);
  const next = make(22, A, D, current.digest);
  assert.equal(claimHandoff(dir, current, next, current.digest).sequence, 22);
});
test("v182 refuses malformed handoff without creating claim", t => {
  const dir = temp(t), { previous, current } = pair();
  current.stateRoot = A;
  assert.throws(() => claimHandoff(dir, previous, current, previous.digest), /digest mismatch/);
  assert.equal(fs.readdirSync(dir).length, 0);
});
test("v182 rejects untrusted anchor without side effects", t => {
  const dir = temp(t), { previous, current } = pair();
  assert.throws(() => claimHandoff(dir, previous, current, A), /trusted anchor/);
  assert.equal(fs.readdirSync(dir).length, 0);
});
test("v182 malformed preexisting marker blocks claim", t => {
  const dir = temp(t), { previous, current } = pair();
  fs.writeFileSync(path.join(dir, "v182-" + previous.digest + ".claim"), "partial");
  assert.throws(() => claimHandoff(dir, previous, current, previous.digest), /already claimed/);
  assert.throws(() => readClaim(dir, previous.digest), /incomplete/);
});
test("v182 refuses a nonexistent storage root", t => {
  const dir = temp(t), { previous, current } = pair();
  assert.throws(() => claimHandoff(path.join(dir, "missing"), previous, current, previous.digest), /ENOENT/);
});
test("v182 refuses relative storage roots", () => {
  const { previous, current } = pair();
  assert.throws(() => claimHandoff("relative", previous, current, previous.digest), /absolute/);
});
test("v182 refuses symlinked storage root", t => {
  const dir = temp(t), link = path.join(os.tmpdir(), "palaco-v182-link-" + process.pid + "-" + Date.now());
  fs.symlinkSync(dir, link);
  t.after(() => fs.unlinkSync(link));
  const { previous, current } = pair();
  assert.throws(() => claimHandoff(link, previous, current, previous.digest), /real directory/);
});
test("v182 claim file has owner-only creation permissions", t => {
  if (process.platform === "win32") return t.skip("POSIX mode assertions");
  const dir = temp(t), { previous, current } = pair();
  claimHandoff(dir, previous, current, previous.digest);
  const mode = fs.statSync(path.join(dir, "v182-" + previous.digest + ".claim")).mode & 0o777;
  assert.equal(mode, 0o600);
});
test("v182 claim content tampering is refused on read", t => {
  const dir = temp(t), { previous, current } = pair();
  claimHandoff(dir, previous, current, previous.digest);
  const filename = path.join(dir, "v182-" + previous.digest + ".claim");
  fs.writeFileSync(filename, "{}");
  assert.throws(() => readClaim(dir, previous.digest), /contents invalid/);
});
test("v182 does not trust symlinked claim files", t => {
  const dir = temp(t), { previous, current } = pair();
  const target = path.join(dir, "target");
  fs.writeFileSync(target, "{}");
  fs.symlinkSync(target, path.join(dir, "v182-" + previous.digest + ".claim"));
  assert.throws(() => readClaim(dir, previous.digest), /regular file/);
  assert.throws(() => claimHandoff(dir, previous, current, previous.digest), /already claimed/);
});
function contender(dir, previous, current) {
  return new Promise((resolve, reject) => {
    const code = [
      "const m=require(" + JSON.stringify(require.resolve("../security/v182-durable-replay-claim")) + ");",
      "const [dir,p,c]=JSON.parse(process.argv[1]);",
      "try {m.claimHandoff(dir,p,c,p.digest);process.stdout.write('CLAIMED')} catch(e) {process.stdout.write('DENIED');}"
    ].join("");
    const child = spawn(process.execPath, ["-e", code, JSON.stringify([dir, previous, current])], { stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "", stderr = "";
    child.stdout.on("data", chunk => { stdout += chunk; });
    child.stderr.on("data", chunk => { stderr += chunk; });
    child.on("error", reject);
    child.on("close", code => {
      if (code !== 0 || stderr) return reject(new Error("child failed: " + stderr));
      resolve(stdout);
    });
  });
}
test("v182 concurrent independent processes admit exactly one claim", async t => {
  const dir = temp(t), { previous, current } = pair();
  const attempts = await Promise.all(Array.from({ length: 6 }, () => contender(dir, previous, current)));
  assert.equal(attempts.filter(x => x === "CLAIMED").length, 1);
  assert.equal(attempts.filter(x => x === "DENIED").length, 5);
  assert.equal(readClaim(dir, previous.digest).currentDigest, current.digest);
});
test("v182 invalid predecessor digest rejected", t => {
  const dir = temp(t);
  assert.throws(() => readClaim(dir, "../../escape"), /invalid predecessor digest/);
});
