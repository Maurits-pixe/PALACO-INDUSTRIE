"use strict";
const {DurableCustodyChallengeRegistry}=require("./v222-durable-custody-challenge-registry");
const {NetworkIncidentRegistry}=require("./v227-durable-network-incident-registry");
function recordRejectedTransport(registry,incidentRegistry,challenge,externalHead,externalCount){
 if(!(registry instanceof DurableCustodyChallengeRegistry)||!(incidentRegistry instanceof NetworkIncidentRegistry))throw new Error("DENY: invalid incident registries");
 const bound=registry.assertRejected(challenge);
 return incidentRegistry.append(challenge.nonce,bound,"TRANSPORT_REJECTED",externalHead,externalCount);
}
module.exports={recordRejectedTransport};
