---
status: accepted
---

# One Egress Policy object holds hosts, routes and credentials

With Substrate plus ate-gress, host verdicts and credentials live in Substrate's `EgressPolicy` and method/path rules live in a separate `EgressRoutePolicy`, so a passthrough rule in the first silently removes a host from the second. Since boxe owns the whole gateway, one namespaced `EgressPolicy` carries the host verdict, the routes and the credential effect together, selects Sandboxes by label, and combines with other policies as a union of allow rules. ate-gress's matching engine is used as a library inside the single `ext_proc`.

## Consequences

- ate-gress remains a separate project for Substrate users; boxe depends on its `pathmatch` and policy packages, which must become importable.
- Conflicting rules for the same host across policies (different credentials, or inspect versus passthrough) cannot be merged, so they are rejected and the host is denied.
- Anyone who can label a Sandbox in a namespace chooses its policy. This is acceptable only because Team members are trusted.
