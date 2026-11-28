---
status: accepted
---

# Build the gateways on Envoy with a Go ext_proc, not a custom proxy

A single Go proxy would be fewer moving parts at our scale. We chose Envoy with a Go `ext_proc` and a certificate minter anyway, for three reasons: the most dangerous bugs in a MITM proxy are HTTP parsing disagreements with the upstream, and Envoy's codec is hardened against them; ate-gress is already an Envoy `ext_proc` with a fuzzed path matcher and policy test tooling; and Substrate's Apache-2.0 egress gateway (Envoy config, certificate minting over SDS, server-name chain selection) can be forked.

## Consequences

- Envoy does not remove the hard part. Authentication, policy, credential fetching and SigV4 signing all live in our `ext_proc`.
- Envoy cannot mint MITM certificates itself, so the egress gateway is Envoy plus the `ext_proc`, the minter and (since P0.6) an xDS server.
- SigV4 for services that send no payload hash header needs the request body, so the `ext_proc` must switch to buffered-body mode for those requests, with a size cap.
- Proven in P0.6 on stock Envoy 1.39.5 (Substrate's pin). Per-Sandbox, per-server-name chain selection works with nested `filter_chain_matcher` (transport protocol, then policy ID from filter state, then server name), so Substrate's Rust dynamic module is not needed. The price is an xDS server: each policy change regenerates the internal listener's matcher and is pushed over LDS. P1.9 checked that such an update does not drain open tunnels: Envoy applies a matcher-only change in place and keeps every connection on an unchanged chain (a change to a chain itself drains it). The gateway therefore keeps every chain fixed and the Rust module is not needed. The xDS server lives in `boxe-extproc` (`docs/findings/P1.9.md`).
- Wildcard server names are RE2 `safe_regex` predicates (P1.9), not `domain_matcher`, which Envoy marks as work in progress. The Envoy version stays pinned anyway.

