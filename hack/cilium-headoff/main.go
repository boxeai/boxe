//go:build linux

// cilium-headoff detaches boxe's head program (by its tag) from
// both TCX hooks of each device named, for the e2e-cilium workflow's
// workaround run: Cilium's own devices and exempt pods' veths keep
// Cilium's datapath. Devices that are gone are skipped.
package main

import (
	"fmt"
	"net"
	"os"

	"github.com/boxeai/boxe/internal/tcx"
)

func main() {
	// boxe's head program is known by its tag, the hash of its
	// instructions (internal/enforce/head_linux.go).
	hfd, err := tcx.Load(tcx.Return(tcx.Pass), "boxe_head")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	head, err := tcx.InfoOf(hfd)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, dev := range os.Args[1:] {
		l, err := net.InterfaceByName(dev)
		if err != nil {
			continue
		}
		for _, dir := range []tcx.Direction{tcx.Ingress, tcx.Egress} {
			ids, err := tcx.Programs(l.Index, dir)
			if err != nil {
				continue
			}
			for _, id := range ids {
				info, err := tcx.InfoByID(id)
				if err != nil || info.Tag != head.Tag {
					continue
				}
				fd, err := tcx.FdByID(id)
				if err != nil {
					continue
				}
				if err := tcx.Detach(l.Index, dir, fd); err != nil {
					fmt.Fprintf(os.Stderr, "%s %s: %v\n", dev, dir, err)
				} else {
					fmt.Printf("detached boxe_head from %s %s\n", dev, dir)
				}
			}
		}
	}
}
