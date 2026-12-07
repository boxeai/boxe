//go:build linux

// tcxahead puts a TCX program ahead of every other on a network device's
// ingress hook, as a CNI that attaches with BPF_F_BEFORE would, for
// TestNodeTamper. The program returns TCX_NEXT, so it only runs first.
//
//	tcxahead attach DEV       prints the program's ID
//	tcxahead detach DEV ID
package main

import (
	"fmt"
	"net"
	"os"
	"strconv"

	"github.com/boxeai/boxe/internal/tcx"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "tcxahead:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: tcxahead attach DEV | detach DEV ID")
	}
	l, err := net.InterfaceByName(args[1])
	if err != nil {
		return err
	}
	switch {
	case args[0] == "attach" && len(args) == 2:
		fd, err := tcx.Load(tcx.Return(tcx.Next), "bx_e2e_ahead")
		if err != nil {
			return err
		}
		if err := tcx.Attach(l.Index, tcx.Ingress, fd, true); err != nil {
			return err
		}
		info, err := tcx.InfoOf(fd)
		if err != nil {
			return err
		}
		fmt.Println(info.ID)
		return nil
	case args[0] == "detach" && len(args) == 3:
		id, err := strconv.ParseUint(args[2], 10, 32)
		if err != nil {
			return err
		}
		fd, err := tcx.FdByID(uint32(id))
		if err != nil {
			return err
		}
		return tcx.Detach(l.Index, tcx.Ingress, fd)
	}
	return fmt.Errorf("usage: tcxahead attach DEV | detach DEV ID")
}
