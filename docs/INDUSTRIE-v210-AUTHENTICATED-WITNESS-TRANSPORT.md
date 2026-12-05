# PALACO INDUSTRIE v210 — Authenticated HTTPS Witness Transport

**GO-13: DRAFT / HOLD / DENY.** No production deployment, merge or P.P. issue.

## Technical boundary
- `security/v210-https-witness-transport.js` transmits the exact domain-separated archive head publication request to a configured independent HTTPS endpoint `/v1/witness/publish`. URLs must use HTTPS and cannot carry credentials, query strings, fragments or an unexpected path.
- The transport uses Node.js built-in `https.request` with `rejectUnauthorized: true`, an explicitly supplied PEM CA certificate, and a **SHA-256 pin over the peer leaf certificate SPKI**. A valid certificate chain alone is insufficient if the configured SPKI pin differs.
- Redirect status codes and non-200 responses are refused; the MIME type must be exactly `application/json`. Response size is capped at 64 KiB; the request size and timeout are bounded. The client does not intentionally follow redirects, use proxy configuration or issue repeated requests.
- A response must contain the previously defined **v209 Ed25519 witness-signed receipt** matching the configured witness ID and **exact** request register, archive sequence, head hash and publication ID.
- Only a fully validated receipt enters the durable v209 publication registry, which keeps its existing permanent split-view quarantine and anti-replay policy. `publishHead` never authorizes or issues credentials.
- The automated v210 regressions include real loopback HTTPS servers with one self-signed local CA identity trusted for the test and checks for correct and incorrect leaf SPKI pins. These tests are not evidence of deployment to independent external witness servers.

## Limitations
- **No external witness infrastructure or independently administered organization was deployed.** This is a genuine HTTPS-capable client and offline-compatible protocol, not an assurance of independently operated durable third-party receipt storage. Real witness endpoints, identities, CA anchors and independently obtained SPKI pins must be provisioned and reviewed separately.
- A valid signed response proves a configured Ed25519 witness key attested that exact receipt. It does not prove remote write durability, third-party key custody, human review, certificate freshness beyond the TLS handshake, certificate revocation beyond normal TLS validation, independent public publication, trusted time or consensus.
- The current client does not sign the outgoing publication request or authenticate itself with a client certificate; the witness sees a TLS request but **not a mutually authenticated requester identity**. Deployment requires client authentication, endpoint allowlisting governance, exact freshness/replay controls server-side and independently retained receipt handoffs.
- The mock transport injection used by tests supports negative protocol tests but is not a production security boundary. Only the real HTTPS path checks live certificate identity and SPKI. Unrestricted code can replace configuration or send callbacks; client credentials and pins must be protected by OS-managed policies.
- A network failure can leave an uncertain publication state at the remote endpoint; the client deliberately does not retry automatically. Remote idempotency, recovery after timeouts, certificate rotation and split-view gossip require additional controls.
- No production P.P. issue, merge, or authorization. All returned verdicts retain `authorization: DENY`.

## Regression
```sh
node --test tests/v210-https-witness-transport.test.js
```
Only report PASS after confirming the exact GitHub Actions run and commit.
