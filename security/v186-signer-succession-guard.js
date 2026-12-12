"use strict";

const { createHash, createPublicKey, verify } = require("node:crypto");
const { verifySignedHistory } = require("./v185-signed-history-verifier");

const DOMAIN = "PALACO-INDUSTRIE/v186/trusted-signer-succession/1";
const ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX = /^[0-9a-f]{64}$/;
function deny(reason) { throw new Error("DENY: " + reason); }
function exact(value, fields) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) ||
      Object.keys(value).sort().join(",") !== fields.slice().sort().join(",")) deny("malformed succession schema");
  for (const field of fields) {
    const descriptor = Object.getOwnPropertyDescriptor(value, field);
    if (!descriptor || !Object.prototype.hasOwnProperty.call(descriptor, "value")) {
      deny("accessor fields forbidden");
    }
  }
}
function keyFromPem(pem) {
  if (typeof pem !== "string" || pem.length > 2000 ||
      !pem.includes("-----BEGIN PUBLIC KEY-----")) deny("invalid public key PEM");
  let key;
  try { key = createPublicKey(pem); } catch { deny("invalid public key PEM"); }
  if (key.type !== "public" || key.asymmetricKeyType !== "ed25519") deny("Ed25519 public key required");
  const canonical = key.export({type: "spki", format: "pem"}).toString();
  if (canonical !== pem) deny("noncanonical public key PEM");
  return key;
}
function fingerprint(pem) {
  const key = keyFromPem(pem);
  return createHash("sha256").update(key.export({type:"spki", format:"der"})).digest("hex");
}
function sigBytes(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/]{86}==$/.test(value)) {
    deny("malformed Ed25519 signature");
  }
  const bytes = Buffer.from(value, "base64");
  if (bytes.length !== 64 || bytes.toString("base64") !== value) deny("noncanonical Ed25519 signature");
  return bytes;
}
function transitionPayload(epoch, from, to, previousDigest, nextFingerprint) {
  if (!Number.isSafeInteger(epoch) || epoch < 1 || !ID.test(from) || !ID.test(to) ||
      !HEX.test(previousDigest) || !HEX.test(nextFingerprint)) deny("invalid transition");
  return Buffer.from(JSON.stringify([DOMAIN, epoch, from, to, previousDigest, nextFingerprint]), "utf8");
}
function stateDigest(initialId, initialFingerprint, events) {
  return createHash("sha256").update(JSON.stringify([
    DOMAIN, initialId, initialFingerprint, events
  ])).digest("hex");
}
/**
 * Verify a succession chain rooted in an independently trusted founder key.
 * Every rotation is signed by BOTH incumbent and successor.
 * The separately authenticated final digest prevents register truncation/rollback.
 */
function verifySuccession(register, trustedRoot, trustedFinalDigest) {
  exact(register, ["domain","initialId","initialPublicKeyPem","transitions"]);
  exact(trustedRoot, ["initialId","initialFingerprint"]);
  if (register.domain !== DOMAIN || !ID.test(register.initialId) ||
      trustedRoot.initialId !== register.initialId) deny("founder identity mismatch");
  const initialFp = fingerprint(register.initialPublicKeyPem);
  if (trustedRoot.initialFingerprint !== initialFp) deny("founder key mismatch");
  if (typeof trustedFinalDigest !== "string" || !HEX.test(trustedFinalDigest)) {
    deny("authenticated end anchor required");
  }
  if (!Array.isArray(register.transitions) || register.transitions.length > 10000) {
    deny("invalid transition history");
  }
  const usedIds = new Set([register.initialId]);
  const usedKeys = new Set([initialFp]);
  let previousDigest = stateDigest(register.initialId,initialFp,[]);
  let activeId = register.initialId, activeKey = keyFromPem(register.initialPublicKeyPem);
  const eventHashes = [];
  for (let i=0;i<register.transitions.length;i++) {
    const t=register.transitions[i];
    exact(t,["epoch","from","to","toPublicKeyPem","previousDigest","oldSignature","newSignature"]);
    if (t.epoch !== i+1 || t.from !== activeId || !ID.test(t.to) ||
        usedIds.has(t.to)) deny("invalid signer succession or replay");
    if (t.previousDigest !== previousDigest) deny("succession rollback or fork");
    const nextKey=keyFromPem(t.toPublicKeyPem);
    const nextFp=fingerprint(t.toPublicKeyPem);
    if (usedKeys.has(nextFp)) deny("revoked signer key reused");
    const payload=transitionPayload(t.epoch,t.from,t.to,t.previousDigest,nextFp);
    if (!verify(null,payload,activeKey,sigBytes(t.oldSignature)) ||
        !verify(null,payload,nextKey,sigBytes(t.newSignature))) {
      deny("dual governance signature mismatch");
    }
    const eventHash=createHash("sha256").update(payload).update(sigBytes(t.oldSignature))
      .update(sigBytes(t.newSignature)).digest("hex");
    eventHashes.push(eventHash);
    previousDigest=stateDigest(register.initialId,initialFp,eventHashes);
    usedIds.add(t.to);usedKeys.add(nextFp);
    activeId=t.to;activeKey=nextKey;
  }
  if (previousDigest !== trustedFinalDigest) deny("succession end anchor mismatch");
  return Object.freeze({verdict:"SUCCESSION_CHAIN_ONLY",activeId,
    activeFingerprint:fingerprint(activeKey.export({type:"spki",format:"pem"}).toString()),
    transitionsChecked:eventHashes.length,activePublicKey:activeKey,registerDigest:previousDigest});
}
function verifyCurrentSignerHistory(filename,envelope,register,trustedRoot,trustedFinalDigest) {
  const status=verifySuccession(register,trustedRoot,trustedFinalDigest);
  const history=verifySignedHistory(filename,envelope,status.activePublicKey);
  return Object.freeze({verdict:"CURRENT_SIGNER_HISTORY_MATCH_ONLY",
    signerId:status.activeId,registerDigest:status.registerDigest,
    historicalRootsChecked:history.historicalRootsChecked,
    receiptsChecked:history.receiptsChecked});
}
module.exports={DOMAIN,fingerprint,transitionPayload,stateDigest,verifySuccession,verifyCurrentSignerHistory};
