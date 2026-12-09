package nodeagent

import (
	"errors"
	"slices"
	"testing"
)

// Cilium's own datapath veths (cilium_host, cilium_net, lxc_health) are added
// to the rule set's uplinks so the standing drop and head programs leave them
// alone, and do not keep the node tainted.
func TestCiliumOwnLinksAddedToUplinks(t *testing.T) {
	g, ft, _ := taintRig(true)
	g.health.results = make([]error, 10)
	g.CiliumOwnLinks = func() ([]string, error) {
		return []string{"cilium_host", "cilium_net", "lxc_health"}, nil
	}
	mustReconcile(t, g)
	if ft.present {
		t.Fatal("taint kept with Cilium's host interfaces on the node")
	}
	st := g.table.state()
	for _, want := range []string{"eth0", "cilium_host", "cilium_net", "lxc_health"} {
		if !slices.Contains(st.NodeInterfaces, want) {
			t.Fatalf("NodeInterfaces %v lacks %s", st.NodeInterfaces, want)
		}
	}
}

// Looking up Cilium's own links fails closed: the node keeps its taint.
func TestCiliumOwnLinksLookupFailsClosed(t *testing.T) {
	g, ft, _ := taintRig(true)
	g.health.results = make([]error, 10)
	g.CiliumOwnLinks = func() ([]string, error) {
		return nil, errors.New("netlink: boom")
	}
	if _, err := g.Reconcile(t.Context()); err == nil {
		t.Fatal("reconcile succeeded although looking up Cilium's host interfaces failed")
	}
	if !ft.present {
		t.Fatal("taint removed although looking up Cilium's host interfaces failed")
	}
}
