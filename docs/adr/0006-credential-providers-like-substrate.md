---
status: accepted
---

# Credentials are named by URI and resolved by pluggable providers, as in Substrate

Until now an Egress Policy rule named a Secret directly (`credential.header.secretRef: {name, key}`). It could reach only Secrets in its own namespace that carried an opt-in label. boxe shipped exactly two providers, `k8s` and `aws`. That works, but every new secret store means changing the API and the gateway. The access rule ("same namespace, labelled") lives in the provider's code rather than in anything an admin can see or change, and a whole org cannot share one key.

Agent Substrate solves this with credential URIs and provider plugins (`docs/guides/egress-credential-injection.md` there). A rule names `ate-secret://<provider>/<path>`. The host picks a provider registered with the gateway, and that provider decides, by its own default-deny policy, whether the verified caller may have the credential. boxe adopts the same model. Decided 2026-11-29 (Q40–Q46, recorded as D90–D96).

## Decision

- **D90: URIs and a provider registry.** Rules name credentials as `boxe-secret://<provider>/<path>`. The URI host selects a provider registered at install time in `boxe-system/boxe-install`, which lists each provider's name, address and SPIFFE ID. The gateway dials each provider over mTLS and pins its SPIFFE ID. A URI that names no registered provider fails closed. The bundled Kubernetes provider is `k8s.boxe.dev`, with path `<namespace>/<secret>/<key>`.
- **D91: The provider decides access.**
  - **Grant table.** The k8s provider enforces a default-deny grant table, mapping a Sandbox's namespace to the Secret namespaces it may read. Admins edit it, and it grants nothing by default, not even the Sandbox's own namespace. The provider watches it, so it takes effect without a restart.
  - **Opt-in label.** A Secret must still carry the label `boxe.dev/credential: "true"`. Writing a policy therefore never reaches an unlabelled Secret, even in a granted namespace (D11 kept).
- **D92: `replaceHeaders`.** `effects.replaceHeaders` is a list of `{header, prefix, credentialUri | sandboxJwt}`. A header is replaced only when the request carries it. Every existing rule is kept:
  - a repeated header is refused (D54);
  - no credential on TRACE or CONNECT (D59);
  - the 60 KiB header limit;
  - two rules that put different credentials on the same host conflict (ADR 0004).
- **D93: AWS SigV4.** The effect `resignAwsSigV4: {credentialUri}` uses the same scheme:
  - `boxe-secret://aws.boxe.dev/role/<role-arn>` for the role flow;
  - a `k8s.boxe.dev` URI for static keys.

  A second RPC, `FetchAWSCredentials`, returns structured credentials. Each provider declares the RPCs it serves.
- **D94: `sandboxJwt`.** A `replaceHeaders` entry may set `sandboxJwt: {audiences, expirationSeconds}` (300–3600 s) instead of `credentialUri`. The gateway then injects a Sandbox Token for the calling Sandbox, for any upstream that trusts the boxe issuer. Sandbox-to-sandbox `sandboxToken` stays its own effect, because it also changes delivery (D61, D65, D67). Audiences reserved for it stay refused here.
- **D95: In place.** v1alpha1 is unreleased, so the API changes in place, with no compatibility fields. This takes `SchemaRevision` 6, so D82's non-pruning schema moves to revision 7.
- **D96: Plugin API.** The provider proto mirrors Substrate's shape: `uri`, the Sandbox's verified SPIFFE ID, and opaque bytes. A Substrate provider therefore ports with a rename. boxe's `ErrorInfo` reasons and value checks stay as they are: printable ASCII, 16 KiB, never trimmed.

## Considered options

- **A separate `CredentialBinding` object** that selects Sandboxes and hosts, joined with the policy at the gateway. Rejected: it is a second object choosing what leaves a Sandbox. It brings back the class of gap ADR 0004 closed, where two objects disagree about one host.
- **Keep `secretRef`, add more providers by name.** Rejected: every store would still need an API field, and the access rule would stay invisible.

## Consequences

- Third-party providers (Vault, cloud secret managers) plug in with no gateway or API change.
- Access to a Secret now needs two things: a grant from an admin for the Sandbox's namespace, and the label on the Secret from its owner. Writing a policy is not enough.
- An install upgraded from an earlier build needs a grant for each namespace that used credentials. Until then those requests are refused with 403.
- `examples/`, the cookbook, the contracts and the credential e2e suites are rewritten to the new shape.
