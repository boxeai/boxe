---
status: accepted, pending the phase 0 prototype
---

# Enforce egress on the host end of the pod's interface, with stock Kata

Kata's default networking mirrors packets between the pod's `eth0` and the VM's TAP with tc, which bypasses netfilter in the pod's network namespace, and every container in a Kata pod runs inside the VM. So neither rules in the pod namespace nor a sidecar can confine a Guest. We enforce in the node's root network namespace instead: `boxe-node` installs nftables rules keyed on each Sandbox's host-side interface, plus a standing drop for unregistered interfaces.

## Considered options

- **Kata's `l3forwarding` networking model**, which routes through the pod namespace so rules there work. Experimental, IPv4 only, one interface, runtime-rs only (added in 4.1.0). Kept as the fallback.
- **Launch the VM ourselves from an ordinary pod**, as Substrate does with Cloud Hypervisor. Full control of the network wiring, but it means writing and maintaining a VM launcher and giving up agent-sandbox's RuntimeClass path.
- **Rely on a NetworkPolicy-enforcing CNI**, as OpenShell does. Ruled out by the requirement not to depend on one.

## Consequences

- It works only with CNIs that give each pod a veth whose host end is in the node's root network namespace (kind's default CNI, the AWS VPC CNI), and must coexist with the CNI's rules and kube-proxy's. On EKS, security groups for pods is unsupported.
- It is prototyped on kind first; coexistence with the VPC CNI is checked later on EKS.
- It is unproven. If the prototype fails, this decision is revisited before anything else is built.
