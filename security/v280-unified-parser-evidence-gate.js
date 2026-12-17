"use strict";
const {createHash}=require("node:crypto");
const {auditSnapshot: captureVerifiedSource}=require("./v276-constitutional-source-integrity-gate");
const {audit: auditAst,requestedConfigurationDigest}=require("./v280-static-ast-import-audit");
const {audit: auditProvenance}=require("./v278-independent-parser-provenance");
const DOMAIN="PALACO-INDUSTRIE/v280/unified-parser-evidence/1";
const hash=x=>createHash("sha256").update(x).digest("hex");
function deny(s){throw Error("DENY: "+s);}
// Host adapter is trusted to return data, not independently authenticated execution.
// Verify the signed claim first; do not evaluate the supplied parser artifact.
function audit(root,manifest,sources,manifestPin,parse,reports,reportPin,parserBytes,configurationBytes,expectedParserDigest,expectedConfigurationDigest,pins,witnessPin,claim){
 // Capture caller inventory once; both downstream verifiers independently validate the same detached data.
 const verified=captureVerifiedSource(root,manifest,sources,manifestPin);
 const signed=auditProvenance(root,verified.manifest,verified.sources,manifestPin,reports,reportPin,parserBytes,configurationBytes,expectedParserDigest,expectedConfigurationDigest,pins,witnessPin,claim);
 // Reject incompatible signed configuration before invoking the host adapter.
 if(signed.configurationDigest!==requestedConfigurationDigest())deny("parser evidence convergence mismatch: incompatible configuration");
 const observed=auditAst(root,verified.manifest,verified.sources,manifestPin,parse);
 if(signed.manifestDigest!==observed.manifestDigest||signed.reportDigest!==observed.adapterEvidenceDigest||signed.configurationDigest!==observed.requestedParserConfigurationDigest||signed.parserReportsChecked!==observed.astReportsChecked)deny("parser evidence convergence mismatch");
 return Object.freeze({
  verdict:"SIGNED_CLAIM_AND_HOST_ADAPTER_CONSISTENCY_ONLY",
  manifestDigest:observed.manifestDigest,
  adapterEvidenceDigest:observed.adapterEvidenceDigest,
  configurationBoundReportDigest:observed.configurationBoundReportDigest,
  parserClaimDigest:signed.parserClaimDigest,
  convergenceDigest:hash(JSON.stringify([DOMAIN,observed.manifestDigest,observed.configurationBoundReportDigest,observed.adapterEvidenceDigest,signed.parserClaimDigest])),
  parserWitnessSignaturesChecked:signed.parserWitnessSignaturesChecked,
  parserReportsChecked:signed.parserReportsChecked,
  signedClaimsMatchAdapterReport:true,
  parserProvenanceVerified:false,
  actualImportsIndependentlyParsed:false,
  parserConfigurationExecutionVerified:false,
  externalAnchorIndependentlyAuthenticated:false,
  runtimeModuleIntegrityVerified:false,
  authorization:"DENY",executionAllowed:false,releaseAllowed:false
 });
}
module.exports={DOMAIN,audit};
