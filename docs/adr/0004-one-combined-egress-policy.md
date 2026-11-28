---
status: accepted
---

# One Egress Policy object holds hosts, routes and credentials

With Substrate plus ate-gress, host verdicts and credentials live in Substrate's `EgressPolicy` and method/path rules live in a separate `EgressRoutePolicy`, so a passthrough rule in the first silently removes a host from the second. Since boxe owns the whole gateway, one namespaced `EgressPolicy` carries the host verdict, the routes and the credential effect together, selects Sandboxes by label, and combines with other policies as a union of allow rules. ate-gress's matching engine runs inside the single `ext_proc`, as code copied into boxe.

## Consequences

- ate-gress remains a separate project for Substrate users. boxe copies the pieces it needs rather than importing them (decided in P2.1): both projects have the same owner, ate-gress keeps them under `internal/`, and its policy and `ctl` packages are written against its own `EgressRoutePolicy` and Substrate actor identities, so an exported API would mostly be adapters. Copied files carry an MIT header naming their source file and ate-gress version, and are listed in `NOTICE`.
- `internal/pathmatch` is a verbatim copy of ate-gress v0.1.1 (templates, canonical-path check, covers). Route compilation and method sets from ate-gress's `internal/policy` are ported in P2.2, and the `ategressctl` test-file format, `explain` and `lint` in P2.6, each adapted to boxe's types.
- Fixes found in either copy have to be carried to the other by hand. ate-gress's `pathmatch` tests are copied with the code, so a fix ported with its test shows up as a test in both.
- Conflicting rules for the same host across policies (different credentials, or inspect versus passthrough) cannot be merged, so they are rejected and the host is denied.
- Anyone who can label a Sandbox in a namespace chooses its policy. This is acceptable only because Team members are trusted.
