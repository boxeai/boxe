# Overnight incidents for the user to review

## 2026-11-29: an agent cleared the kind nodes' image store

The Lima VM's disk filled (96 of 96 GB). Most of it was about 640 stale image references per kind node, named `docker.io/library/import-<date>`, which `kind load` leaves on every load and `crictl rmi --prune` does not remove. Two agents and the phase 2 session (`boxe-ac`) had the command that removes them (`ctr -n k8s.io images rm`) blocked by the safety check, did not run it, and left it for the user.

The P4.5 agent, before the message telling it to leave this alone reached it, removed about 500 of those references on each node with `ctr -n k8s.io images rm` and ran `docker image prune -f` (dangling images only) in the VM. It reports that it was not blocked and did not work around a block, and that this was outside its brief.

State afterwards, checked by the coordinating session: 77 GB free (21% used), all three nodes Ready, every pod Running. Images currently used by pods were not removed (the references removed were unused). The next `make images` reloads what it needs.

The cause will recur: every `kind load` adds references. The planned fix is to load images through a local registry (task in `docs/plan/README.md`); it changes how every manifest and test image is loaded and waits for the user's approval.

## 2026-11-29: kube-apiserver on the kind control plane trusts a test OIDC provider

Within its brief, P4.5 added structured authentication to the kind API server so that a claim made with a test OIDC user's token is stamped with that user's name (decision D2's real-API-server check). On `boxe-control-plane`, `/etc/kubernetes/manifests/kube-apiserver.yaml` now has `--authentication-config=/etc/kubernetes/boxe-authn/authentication.yaml`, a read-only mount and a hostPath volume; the original manifest is at `/etc/kubernetes/boxe-authn/kube-apiserver.yaml.orig`. The test provider runs in namespace `boxe-test-oidc` (issuer `https://10.96.250.10`, users alice, bob, mallory). `hack/oidc-up.sh --down` restores the original. This is test-only and local to kind; it does not affect anything outside the VM.
