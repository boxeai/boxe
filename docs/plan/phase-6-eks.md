# Phase 6: EKS

Outcome: what the local setup cannot prove is proven on EKS with a real AWS account. Starts only when the user asks for it; it costs money.

## P6.1 EKS cluster and node groups

Deliver: infrastructure code for EKS 1.37 or later with a sandbox node group on an Intel family that supports nested virtualisation (CPU option set in the launch template), the VPC CNI without security groups for pods, IMDS hop limit 1, Kata installed.

Done when a Kata pod runs dockerd on a sandbox node and PodCertificates are served.

## P6.2 Suite on EKS

Decide the ingress limit for external clients together with D60's public-trust question once the listener's exposure and source-IP preservation are known (D67): if per-hostname minting survives on the external path, a per-source limit on new names is required before the hostname scheme is called stable.

The gate's VM-RAM secret scan finds Guest memory through QEMU's `/dev/hugepages` mapping; with Cloud Hypervisor it needs another way to locate Guest RAM.

Done when the full end-to-end suite and the threat-model matrix pass on EKS, with particular attention to the P0.4 checks under the VPC CNI. Any difference from kind is written up in `docs/findings/P6.2.md`.

## P6.3 Real IRSA-style flow

Deliver: the issuer's discovery document and JWKS published to a public HTTPS URL; an IAM OIDC provider; a role whose trust policy matches one namespace's Sandboxes.

Done when:
- A Guest lists a bucket through the gateway using credentials AWS issued for that Sandbox's token.
- A Sandbox in another namespace naming the same role is refused by AWS.
- CloudTrail shows the Sandbox name as the session name.
- Key rotation on the issuer is exercised once with AWS still accepting tokens.


## Carried from P3.G

The real-AWS gate must show what the simulator could not (`docs/findings/P3.G.md`): AWS's own trust-policy evaluation, its OIDC provider fetch rules (TLS trust, JWKS caching, algorithms), the public issuer URL, CloudTrail records of the role sessions, and real credential lifetimes.
