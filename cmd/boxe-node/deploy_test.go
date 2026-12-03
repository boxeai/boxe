package main

import (
	"os"
	"path"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	"sigs.k8s.io/yaml"
)

// TestCRISocketMountFollowsContainerdRestarts (P5.2 finding 3, P5.11): the
// CRI socket is reached through a hostPath directory, never a bind mount of
// the socket file, which keeps a deleted socket once containerd restarts
// after boxe-node started; boxe-node then resolves no interface and every
// Sandbox on the node stays behind the standing drop. No hostPath volume is
// a single file or socket, for the same reason.
func TestCRISocketMountFollowsContainerdRestarts(t *testing.T) {
	raw, err := os.ReadFile("../../bin/chart/boxe/templates/boxe-node.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var ds *appsv1.DaemonSet
	for _, doc := range strings.Split(string(raw), "\n---") {
		var d appsv1.DaemonSet
		if yaml.Unmarshal([]byte(doc), &d) == nil && d.Kind == "DaemonSet" && d.Name == "boxe-node" {
			ds = &d
		}
	}
	if ds == nil {
		t.Fatal("no DaemonSet boxe-node")
	}
	spec := ds.Spec.Template.Spec
	dirs := map[string]bool{}
	for _, v := range spec.Volumes {
		hp := v.HostPath
		if hp == nil {
			continue
		}
		if hp.Type == nil || (*hp.Type != "Directory" && *hp.Type != "DirectoryOrCreate") {
			t.Errorf("hostPath volume %s (%s) is not a directory: a file bind mount does not follow a recreated file", v.Name, hp.Path)
			continue
		}
		dirs[v.Name] = true
	}
	seen := false
	for _, ct := range spec.Containers {
		if ct.Name != "boxe-node" {
			continue
		}
		seen = true
		socket := strings.TrimPrefix(o(ct.Args, "-cri-endpoint", "unix:///run/containerd/containerd.sock"), "unix://")
		found := false
		for _, m := range ct.VolumeMounts {
			if dirs[m.Name] && path.Dir(socket) == path.Clean(m.MountPath) {
				found = true
			}
		}
		if !found {
			t.Errorf("the CRI socket %s is not inside a mounted hostPath directory", socket)
		}
	}
	if !seen {
		t.Fatal("no container boxe-node")
	}
}

// o is the value of flag name in args, or def.
func o(args []string, name, def string) string {
	for i, a := range args {
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v
		}
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return def
}
