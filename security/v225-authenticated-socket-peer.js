"use strict";
const {isPublicIPv4}=require("./v224-network-egress-guard");
function assertSocketPeer(socket,expectedAddress){
 if(!isPublicIPv4(expectedAddress)||!socket||socket.encrypted!==true||socket.authorized!==true||socket.remoteFamily!=="IPv4"||socket.remoteAddress!==expectedAddress)throw new Error("DENY: authenticated socket peer mismatch");
 const protocol=socket.getProtocol();
 if(protocol!=="TLSv1.2"&&protocol!=="TLSv1.3")throw new Error("DENY: unexpected TLS protocol");
 return true;
}
module.exports={assertSocketPeer};
