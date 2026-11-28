---
status: accepted
---

# Use Substrate's identity model, not SPIRE

Identities are SPIFFE-shaped, but we do not run SPIRE. Components get certificates through the Kubernetes PodCertificate API from our own signer, and a small identity service mints Sandbox Certificates and Sandbox Tokens and serves the OIDC discovery document, as Substrate does. This avoids operating a SPIRE server and agents, and keeps the issuance checks (is this Sandbox's pod on the calling node, does the unique ID match) in code we control.

## Consequences

- Requires Kubernetes 1.37, where PodCertificateRequest and ClusterTrustBundle are GA (`certificates.k8s.io/v1`) and need no feature gates. The signer must use v1's `stubPKCS10Request`; Substrate's signer reads the older v1beta1 fields (P0.5).
- We own the signing keys, their rotation, and the public JWKS endpoint AWS reads.
- Unlike Substrate, the Egress Gateway must check the Sandbox's unique ID from the certificate on every connection. Substrate documents this check and does not implement it.
- No SPIFFE federation or Workload API. Nothing in the Guest ever needs one.
