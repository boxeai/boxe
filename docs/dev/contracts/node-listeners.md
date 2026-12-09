---
title: Node listeners
weight: 7
description: How a Sandbox's traffic reaches its own Tunnel and DNS relay on the node, and how ingress delivery is told apart.
---

# Node listeners

How a Sandbox's traffic reaches its own Tunnel and DNS relay on the node, and how ingress delivery is told apart. All parts run in `boxe-node` but are separate packages, so this is their contract. The rule set is in `internal/enforce` (version `boxe-ruleset/v5`).

| Side | Who | Role |
|---|---|---|
| Producer | Discovery and nftables (`internal/nodeagent`, `internal/enforce`) | Resolves each Sandbox's host-side interface, allocates its ports, programs the maps, removes them when the Sandbox goes |
| Consumer | Tunnel | Listens on the Sandbox's Tunnel port |
| Consumer | DNS relay | Listens on the Sandbox's DNS port |
| Consumer | Ingress delivery | Delivers only to registered Sandboxes, at the registration's `podIP`, from sockets with the ingress-delivery mark; resets its delivered connections when the registration goes or changes ([ingress delivery](ingress-delivery.md)) |

## Registration

Discovery hands each consumer one **registration** per Sandbox pod, and removes it when the pod goes or its binding loses identity:

| Field | Meaning |
|---|---|
| `interface` | Host-side interface name, resolved from the pod's network namespace and peer index, never from CNI naming |
| `podIP` | The only IPv4 source address the interface may use |
| `binding` | The [sandbox binding](sandbox-binding.md) result (identity, `podUID`, `selectionLabels`) |
| `tunnelPort` | TCP port of this Sandbox's Tunnel |
| `dnsPort` | UDP and TCP port of this Sandbox's DNS relay (same number for both) |

A pod gets a registration only when all of these hold:

- its binding has an identity (`Claimed` or `Direct`), it is `active`, and it has an IPv4 address;
- its `spec.runtimeClassName` is one of the install's `sandboxRuntimeClasses` (`-sandbox-runtime-classes`, from `boxe-install`). Otherwise `boxe-node` logs `reason=runtime_class_not_allowed` once per pod;
- it is not in `kube-system` or `boxe-system`. Otherwise `boxe-node` logs `reason=system_namespace` once per pod;
- if it is privileged, its runtime is known to set `privileged_without_host_devices`. Otherwise `boxe-node` logs `reason=privileged_host_devices` once per pod.

A Sandbox pod that fails any of them gets no registration, so the standing drop applies and no Tunnel or certificate is asked for ([Sandbox pod admission](sandbox-pod-admission.md#the-second-layer)).

A registration is keyed by `podUID`. The same interface name with a different `podUID` is a different registration: the old one is removed (listeners closed, certificate discarded) before the new one's rules are installed, so a recycled interface name never inherits a stale identity.

## Ports

- Allocated from a configured range (`-port-range`, default `20000-29999`), two per Sandbox, unique on the node, stable for the life of the registration.
- After a restart, `boxe-node` recovers allocations from the live nft maps rather than reallocating, so existing rules keep enforcing. Each `sandbox_src` element carries the registration's `podUID` as its comment, so an entry whose interface name now belongs to another pod is recognised and replaced rather than inherited.
- A released port is not reallocated for 60 seconds. The quarantine is in memory; across a restart, allocation resumes after the highest recovered port, so recently released ports are not the next ones handed out.
- Listeners bind the wildcard address `0.0.0.0` on their port. The rule set sends a Sandbox's packets to the node's address (`-listener-address`, default `$HOST_IP`, the node's `status.hostIP`) with a destination NAT; with no address configured it redirects them, which rewrites the destination to the receiving interface's address and drops the packet when that interface has none. Nothing else on the node listens in the range.

## What the rules guarantee to the listeners

The rule set guarantees, and the listeners may rely on:

- A connection accepted on `tunnelPort`, or a datagram or connection on `dnsPort`, was redirected from this Sandbox's interface. The input chain:
  - from a Sandbox interface, admits only replies to connections the node opened to it (`ct direction reply`: ingress delivery) and packets of connections redirected to its own listeners (`ct status dnat`, and `interface . port` in the listener set), established or not, and drops everything else. Connection state alone admits nothing from a Sandbox, so a related connection (from a conntrack helper or expectation another table sets) or an established flow rewritten after the redirect reaches no other socket;
  - from every other interface (the node's uplinks, `lo`, exempt pods' interfaces, anything else), admits packets of established and related connections, and drops new TCP and UDP whose destination port is in the listener range.

  So connections and datagrams from other pods, other Sandboxes, other nodes and the node itself are dropped before they reach the socket, and `ss` on the node is the only way to see the listeners. Replies to connections the node opens itself are admitted whatever their port (they are established), so an overlap of the listener range with the node's ephemeral port range breaks nothing. The range is part of the table's shape: changing it rebuilds the table in one transaction.
- Its source address is `podIP` (spoofed sources are dropped in raw prerouting).
- `SO_ORIGINAL_DST` on the accepted socket gives the IPv4 address and port the Guest dialed, including Service and node IPs (the redirect runs before kube-proxy's DNAT).
- Only TCP and DNS on port 53 are redirected; everything else from the interface is dropped.
- No packet with a registered Sandbox's pod IP as its source leaves the node through the output hook (set `sandbox_ip`): the listeners answer from the node's address, and what else carries it is a copy of the Sandbox's packet (another table's `dup`, `TEE`) or a connection made on its behalf.

Listeners still check, as a second layer, that the peer address equals the registration's `podIP`, and close the connection otherwise. A connection with no `SO_ORIGINAL_DST` is closed. The Tunnel identifies the Sandbox by the port it accepted on, never by the peer address.

The DNS relay's UDP socket has no connection to check, so it also requires each datagram to have arrived on the registration's interface (`IP_PKTINFO`), and answers from the address the redirect delivered it to, so conntrack maps the answer back to the address the Guest dialed. Its TCP listener requires `SO_ORIGINAL_DST` with port 53. Datagrams and connections failing these checks are dropped without an answer or a decision event.

Ordering: rules may be installed before the listener is open; the Guest then gets connection refused, which is the fail-closed outcome. The listener for a registration that has no valid Sandbox Certificate accepts and immediately resets connections.

## Startup taint

Sandbox nodes join with the taint `boxe.dev/not-enforcing:NoSchedule`. `boxe-node` (which tolerates it) removes it from its own node only after the rule set is in place and a node connectivity check passes, and adds it back as soon as it finds table `inet boxe` missing or not exactly as it builds it, or a bypass on a pod interface (checked on the kernel's change events and every 2 seconds, `-table-check`), before rebuilding the table or quarantining the interface. It stays until the table is rebuilt and checked and no bypass is left. A pod veth whose egress hook cannot hold the to-Guest check (kernels with TCX) is such a bypass. The taint also stays while a device named `cilium_host`, `cilium_net` or `cilium_vxlan` is in the node's network namespace, with a Warning Event `CiliumNotSupported` (reported as `boxe.dev/boxe-node`, in namespace `default`) regarding the node; under `-cilium=legacy-host-routing` it stays only while the node's cilium-agent does not report host routing `Legacy`. A failed first install (transaction refused, or rolled back because the node lost its API server) leaves the taint. Sandboxes never tolerate it, so none is scheduled onto a node whose standing drop is not known to be in place. Pods already running are not evicted (`NoSchedule`); the rebuilt table confines them. A `ValidatingAdmissionPolicy` limits `boxe-node`'s `patch` on nodes to this taint on the node its service account token is bound to.

## To-Guest stamp

- `0x0b0e0001` (tc class `b0e:1`), set as the packet priority (`skb->priority`, nftables `meta priority`) by the output chain on every packet it accepts towards a Sandbox interface: replies to redirected connections and ingress delivery. No other rule sets it, and the forward chain accepts nothing towards a Sandbox.
- The to-Guest check, `boxe-node`'s TCX program `boxe_to_guest`, first on the egress hook of every pod veth the standing drop covers, passes a packet that carries it, after setting its priority back to 0, passes ARP, and drops every other packet. So a listener's answer and a delivery reach the Guest, and a packet that some other path put on the veth does not.
- It is a property of the packet, not of the socket: the listeners and ingress delivery set nothing. A packet received from the network has priority 0, or 0 to 7 from its TOS once forwarded, and a socket can set at most 6 without `CAP_NET_ADMIN`, so nothing carries the stamp unless something privileged on the node set it: the node itself is trusted.
- The priority is independent of the packet mark, so marks a CNI or kube-proxy set or rewrite on the way do not matter. A chain after boxe's or a tc qdisc that rewrites the priority cuts the Sandbox off from the node; it lets nothing in.
- An interface that is not registered is never stamped for, so its pod receives nothing but ARP.

## Ingress-delivery mark

- `0x0b0e` (decimal 2830), set with `SO_MARK` on sockets `boxe-node` opens towards a Sandbox for ingress delivery ([ingress delivery](ingress-delivery.md)). Setting it needs `CAP_NET_ADMIN`, which `boxe-node` has.
- The output chain admits new connections to a Sandbox interface only with this mark, and only to the pod IP registered for the interface the packet leaves by (`oif . daddr` in `sandbox_addr`); replies to redirected connections are admitted by conntrack state.
- Delivery binds each socket to the registration's `interface` (`SO_BINDTODEVICE`) before it connects, so the kernel routes it only through that interface, or takes `podIP` as on-link there: no route or policy-routing rule (on the mark or otherwise) sends a delivery to another interface. Binding an unbound socket needs no capability on kernels 5.7 and later; a failure fails the dial.
- No other boxe socket uses this mark. The Tunnel's and relay's upstream sockets carry no mark.
- The rule admits the mark towards any Sandbox interface's own pod IP; which Sandbox and port a marked socket may reach is decided by ingress delivery's checks, not by the rule. Anything else on the node with `CAP_NET_ADMIN` could set the mark too: the node itself is trusted.
- The delivery listener itself (default `$HOST_IP:9444`) is outside the listener port range, so the input chain's listener-range drop does not apply to it; it is protected by mTLS, not by the rule set. A Sandbox cannot reach it: every TCP connection from a Sandbox interface is redirected to its own Tunnel.
- The value must not collide with marks the node's CNI and kube-proxy use (kube-proxy: `0x4000`, `0x8000`). It is checked on kind's CNI only.
