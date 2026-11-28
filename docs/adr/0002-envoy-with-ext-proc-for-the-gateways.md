---
status: accepted
---

# Build the gateways on Envoy with a Go ext_proc, not a custom proxy

A single Go proxy would be fewer moving parts at our scale. We chose Envoy with a Go `ext_proc` and a certificate minter anyway, for three reasons: the most dangerous bugs in a MITM proxy are HTTP parsing disagreements with the upstream, and Envoy's codec is hardened against them; ate-gress is already an Envoy `ext_proc` with a fuzzed path matcher and policy test tooling; and Substrate's Apache-2.0 egress gateway (Envoy config, certificate minting over SDS, server-name chain selection) can be forked.

## Consequences

- Envoy does not remove the hard part. Authentication, policy, credential fetching and SigV4 signing all live in our `ext_proc`.
- Envoy cannot mint MITM certificates itself, so the egress gateway is three processes: Envoy, the `ext_proc`, and the minter.
- SigV4 for services that send no payload hash header needs the request body, so the `ext_proc` must switch to buffered-body mode for those requests, with a size cap.
