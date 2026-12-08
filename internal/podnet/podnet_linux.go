//go:build linux

// Package podnet finds a pod's host-side interface generically, for any CNI
// that gives pods a veth into the node's root network namespace: the pod's
// network namespace from the CRI, the peer index of its eth0 read with
// netlink inside that namespace, and the link with that index in the root
// namespace, cross-checked from both ends (docs/dev/architecture.md
// section 4, "Finding the interface").
package podnet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	corev1 "k8s.io/api/core/v1"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/boxeai/boxe/internal/nodeagent"
)

// podInterface is the interface name the CRI asks the CNI for.
const podInterface = "eth0"

// Resolver implements nodeagent.Resolver against a CRI runtime.
type Resolver struct {
	CRI     runtimeapi.RuntimeServiceClient
	Timeout time.Duration
}

// DialCRI connects to a CRI runtime socket, e.g. unix:///run/containerd/containerd.sock.
func DialCRI(endpoint string) (runtimeapi.RuntimeServiceClient, func() error, error) {
	conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, nil, fmt.Errorf("CRI %s: %w", endpoint, err)
	}
	return runtimeapi.NewRuntimeServiceClient(conn), conn.Close, nil
}

// Resolve implements nodeagent.Resolver.
func (r *Resolver) Resolve(ctx context.Context, pod *corev1.Pod) (nodeagent.Interface, error) {
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	path, err := r.netnsPath(ctx, string(pod.UID))
	if err != nil {
		return nodeagent.Interface{}, err
	}
	return HostInterface(path)
}

// Valid implements nodeagent.Resolver: the name still belongs to the same
// link, and it is still a veth.
func (r *Resolver) Valid(i nodeagent.Interface) bool {
	l, err := netlink.LinkByName(i.Name)
	return err == nil && l.Attrs().Index == i.Index && l.Type() == "veth"
}

// netnsPath asks the CRI for the network namespace of the pod's one ready
// pod sandbox.
func (r *Resolver) netnsPath(ctx context.Context, podUID string) (string, error) {
	resp, err := r.CRI.ListPodSandbox(ctx, &runtimeapi.ListPodSandboxRequest{Filter: &runtimeapi.PodSandboxFilter{
		State:         &runtimeapi.PodSandboxStateValue{State: runtimeapi.PodSandboxState_SANDBOX_READY},
		LabelSelector: map[string]string{"io.kubernetes.pod.uid": podUID},
	}})
	if err != nil {
		return "", fmt.Errorf("CRI ListPodSandbox: %w", err)
	}
	if n := len(resp.Items); n != 1 {
		return "", fmt.Errorf("CRI has %d ready pod sandboxes for pod %s, want 1", n, podUID)
	}
	st, err := r.CRI.PodSandboxStatus(ctx, &runtimeapi.PodSandboxStatusRequest{PodSandboxId: resp.Items[0].Id, Verbose: true})
	if err != nil {
		return "", fmt.Errorf("CRI PodSandboxStatus: %w", err)
	}
	if st.Status.GetLinux().GetNamespaces().GetOptions().GetNetwork() == runtimeapi.NamespaceMode_NODE {
		return "", errors.New("pod uses the node's network namespace")
	}
	return netnsFromInfo(st.Info["info"])
}

// netnsFromInfo reads the network namespace path from containerd's verbose
// sandbox info (the OCI runtime spec of the sandbox).
func netnsFromInfo(info string) (string, error) {
	var v struct {
		RuntimeSpec struct {
			Linux struct {
				Namespaces []struct {
					Type string `json:"type"`
					Path string `json:"path"`
				} `json:"namespaces"`
			} `json:"linux"`
		} `json:"runtimeSpec"`
	}
	if info == "" {
		return "", errors.New("CRI returned no verbose sandbox info")
	}
	if err := json.Unmarshal([]byte(info), &v); err != nil {
		return "", fmt.Errorf("CRI sandbox info: %w", err)
	}
	for _, ns := range v.RuntimeSpec.Linux.Namespaces {
		if ns.Type == "network" && ns.Path != "" {
			return ns.Path, nil
		}
	}
	return "", errors.New("CRI sandbox info names no network namespace path")
}

// HostInterface returns the root-namespace end of the veth whose other end
// is eth0 in the network namespace at path. It reads links with netlink only
// (sysfs inside a joined namespace still shows the node's links).
func HostInterface(path string) (nodeagent.Interface, error) {
	ns, err := netns.GetFromPath(path)
	if err != nil {
		return nodeagent.Interface{}, fmt.Errorf("opening network namespace %s: %w", path, err)
	}
	defer ns.Close()

	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		return nodeagent.Interface{}, fmt.Errorf("netlink in %s: %w", path, err)
	}
	defer h.Close()
	eth0, err := h.LinkByName(podInterface)
	if err != nil {
		return nodeagent.Interface{}, fmt.Errorf("%s in %s: %w", podInterface, path, err)
	}
	if eth0.Type() != "veth" {
		return nodeagent.Interface{}, fmt.Errorf("%s in %s is a %s, not a veth", podInterface, path, eth0.Type())
	}
	peer := eth0.Attrs().ParentIndex
	if peer <= 0 {
		return nodeagent.Interface{}, fmt.Errorf("%s in %s has no peer index", podInterface, path)
	}

	host, err := netlink.LinkByIndex(peer)
	if err != nil {
		return nodeagent.Interface{}, fmt.Errorf("host link %d (peer of %s): %w", peer, path, err)
	}
	// The index is only unique per namespace: check the host link points
	// back at this eth0, in this namespace.
	if host.Type() != "veth" || host.Attrs().ParentIndex != eth0.Attrs().Index {
		return nodeagent.Interface{}, fmt.Errorf("host link %d (%s) is not the peer of %s in %s", peer, host.Attrs().Name, podInterface, path)
	}
	nsid, err := netlink.GetNetNsIdByFd(int(ns))
	if err != nil {
		return nodeagent.Interface{}, fmt.Errorf("netns id of %s: %w", path, err)
	}
	if nsid < 0 || host.Attrs().NetNsID != nsid {
		return nodeagent.Interface{}, fmt.Errorf("host link %s peers into netns id %d, not %s (id %d)",
			host.Attrs().Name, host.Attrs().NetNsID, path, nsid)
	}
	return nodeagent.Interface{Name: host.Attrs().Name, Index: host.Attrs().Index}, nil
}

// Uplinks returns the interfaces of the node's default routes (IPv4 and
// IPv6, including multipath next hops).
func Uplinks() ([]string, error) {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return nil, fmt.Errorf("listing routes: %w", err)
	}
	var idx []int
	for _, rt := range routes {
		if rt.Dst != nil {
			if p, ok := netip.AddrFromSlice(rt.Dst.IP); !ok || !p.IsUnspecified() {
				continue
			}
			if ones, _ := rt.Dst.Mask.Size(); ones != 0 {
				continue
			}
		}
		if rt.LinkIndex > 0 {
			idx = append(idx, rt.LinkIndex)
		}
		for _, nh := range rt.MultiPath {
			idx = append(idx, nh.LinkIndex)
		}
	}
	var names []string
	for _, i := range idx {
		l, err := netlink.LinkByIndex(i)
		if err != nil {
			return nil, fmt.Errorf("default route link %d: %w", i, err)
		}
		names = append(names, l.Attrs().Name)
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

// PresentLinks returns which of names are links in the calling process's
// network namespace. A name that is not there is skipped; any other error
// is returned, so the caller can fail closed.
func PresentLinks(names []string) ([]string, error) {
	var out []string
	for _, n := range names {
		_, err := netlink.LinkByName(n)
		var missing netlink.LinkNotFoundError
		switch {
		case errors.As(err, &missing):
		case err != nil:
			return nil, fmt.Errorf("looking up link %s: %w", n, err)
		default:
			out = append(out, n)
		}
	}
	return out, nil
}
