# Node listeners

How a Sandbox's traffic reaches its own Tunnel and DNS relay on the node, and how ingress delivery is told apart. All parts run in `boxe-node`, but are built by separate packages, so this is their contract. The rule set itself is P0.4's (`hack/enforce-spike/ruleset.nft`).

| Side | Who | Role |
|---|---|---|
| Producer | Discovery and nftables (P1.6) | Resolves each Sandbox's host-side interface, allocates its ports, programs the maps, removes them when the Sandbox goes |
| Consumer | Tunnel (P1.7) | Listens on the Sandbox's Tunnel port |
| Consumer | DNS relay (P1.8) | Listens on the Sandbox's DNS port |
| Consumer | Ingress delivery (P4.3) | Marks its sockets so the output rule admits them |

## Registration

P1.6 hands each consumer one **registration** per Sandbox pod, and removes it when the pod goes or its binding loses identity:

| Field | Meaning |
|---|---|
| `interface` | Host-side interface name, resolved from the pod's network namespace and peer index (P0.4), never from CNI naming |
| `podIP` | The only IPv4 source address the interface may use |
| `binding` | The [sandbox binding](sandbox-binding.md) result (identity, `podUID`, `selectionLabels`) |
| `tunnelPort` | TCP port of this Sandbox's Tunnel |
| `dnsPort` | UDP and TCP port of this Sandbox's DNS relay (same number for both) |

A registration is keyed by `podUID`. The same interface name with a different `podUID` is a different registration: the old one is removed (listeners closed, certificate discarded) before the new one's rules are installed, so a recycled interface name never inherits a stale identity.

## Ports

- Allocated by P1.6 from a configured range (default `20000-29999`), two per Sandbox, unique on the node, stable for the life of the registration.
- After restart P1.6 recovers allocations from the live nft maps rather than reallocating, so existing rules keep enforcing. Each `sandbox_src` element carries the registration's `podUID` as its comment, so an entry whose interface name now belongs to another pod is recognised and replaced rather than inherited.
- A released port is not reallocated for 60 seconds. The quarantine is in memory; across a restart, allocation resumes after the highest recovered port, so recently released ports are not the next ones handed out.
- Listeners bind the wildcard address `0.0.0.0` on their port (the redirect rewrites the destination to the receiving interface's address). Nothing else on the node listens in the range.

## What the rules guarantee to the listeners

P1.6 programs, and the listeners may rely on:

- A connection accepted on `tunnelPort` was redirected from this Sandbox's interface: the input chain admits a connection to a port in the range only if it is a redirect (`ct status dnat`) and `interface . port` is in the listener set. Connections from other pods, other Sandboxes, other nodes and the node itself are dropped before they reach the socket.
- Its source address is `podIP` (spoofed sources are dropped in raw prerouting).
- `SO_ORIGINAL_DST` on the accepted socket gives the IPv4 address and port the Guest dialed, including Service and node IPs (the redirect runs before kube-proxy's DNAT).
- Only TCP and DNS on port 53 are redirected; everything else from the interface is dropped.

Listeners still check, as a second layer, that the peer address equals the registration's `podIP`, and close the connection otherwise. A connection with no `SO_ORIGINAL_DST` is closed. The Tunnel identifies the Sandbox by the port it accepted on, never by the peer address.

The DNS relay's UDP socket has no connection to check, so it also requires each datagram to have arrived on the registration's interface (`IP_PKTINFO`), and answers from the address the redirect delivered it to, so conntrack maps the answer back to the address the Guest dialed. Its TCP listener requires `SO_ORIGINAL_DST` with port 53. Datagrams and connections failing these checks are dropped without an answer or a decision event.

Ordering: rules may be installed before the listener is open; the Guest then gets connection refused, which is the fail-closed outcome. The listener for a registration that has no valid Sandbox Certificate accepts and immediately resets connections.

## Ingress-delivery mark

- `0x0b0e` (decimal 2830), set with `SO_MARK` on sockets `boxe-node` opens towards a Sandbox for ingress delivery (P4.3).
- The output chain admits new connections to a Sandbox interface only with this mark; replies to redirected connections are admitted by conntrack state.
- No other boxe socket uses this mark. The Tunnel's and relay's upstream sockets carry no mark.
- The value must not collide with marks the node's CNI and kube-proxy use (kube-proxy: `0x4000`, `0x8000`); P6 re-checks this on the AWS VPC CNI.
