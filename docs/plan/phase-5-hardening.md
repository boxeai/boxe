# Phase 5: hardening

Outcome: the threat model is tested, not asserted.

## P5.1 Threat-model test matrix

Deliver: one end-to-end test per row of the threat table in architecture section 11, named after the row, and a document mapping each row and each residual risk to its test or to "accepted, untested" with the reason.

Done when every row has a passing test that fails if its mitigation is removed (shown once per test by disabling the mitigation), and the mapping has no empty cell.

Also (P2.G, D59): a reflecting allowed route, asserted as a documented residual risk. A credential rule allows a route on an upstream that echoes request headers, and the test shows the Guest does see the secret there, so the mapping records it as accepted with the advice in architecture section 6. The same test shows `TRACE` and `CONNECT` on that rule are refused.

## P5.2 Failure modes

Also (D67): a cold hostname during a flood sent straight at the ingress listener is refused during the flood and succeeds within 1/rate seconds after it, with hostnames in use unaffected throughout; alerts and a runbook on `rate_limited` and `cap_reached` refusals and on live leaves nearing the cap; guidance for raising `--new-name-rate` and `--max-leaves` together.

Done when tests show the fail-closed result for each: Egress Gateway down; `ext_proc` down; certificate minter down; identity service down past certificate expiry; Credential Provider down; node agent killed and restarted; Kubernetes API unreachable from each component; policy deleted while connections are open; a node reboot with Sandboxes on it. For each, the test also records how long recovery takes once the component returns.

## P5.3 Fuzzing

Deliver: fuzz targets for the path matcher, policy compiler, SigV4 parser, DNS relay message handling and certificate extension parser, run in CI on a schedule.

Done when each target has run for an hour without a crash and any finding has a regression test.

## P5.4 Install and user docs

Deliver: a single install path (chart or manifests) for a cluster that already has Kata and agent-sandbox; a getting-started guide ending with a harness calling a model API through a policy; a policy cookbook with tested examples (model API, GitHub read-only, Git over smart HTTP read-only (the receive-pack advertisement is allowed, as a read of ref names and object IDs, which may be more than a clone lists; the push is denied at its POST, D58), package registries, S3 single bucket, sandbox-to-sandbox); an operator guide for key rotation.

Done when a fresh kind cluster reaches the end of the getting-started guide by following it literally.
