//go:build linux

package enforce

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"

	"github.com/boxeai/boxe/internal/tcx"
)

// The head program: boxe-node's TCX program, first on the ingress and
// egress hooks of every pod veth the standing drop covers. It returns
// TCX_PASS, which ends the TCX chain and skips the legacy tc hook, so no
// program behind it (a CNI's tc or TCX filters) sees the packet: it goes
// on to the stack and the inet hooks unchanged.
const headName = "boxe_head"

var headInsns = tcx.Return(tcx.Pass)

var head struct {
	mu  sync.Mutex
	fd  int
	tag [8]byte
	ok  bool
}

// loadHead loads the head program once per process and returns its file
// descriptor and the kernel's tag for it. A failed load is tried again on
// the next call.
func loadHead() (int, [8]byte, error) {
	head.mu.Lock()
	defer head.mu.Unlock()
	if head.ok {
		return head.fd, head.tag, nil
	}
	fd, err := tcx.Load(headInsns, headName)
	if err != nil {
		return -1, [8]byte{}, err
	}
	info, err := tcx.InfoOf(fd)
	if err != nil {
		return -1, [8]byte{}, fmt.Errorf("reading the head program: %w", err)
	}
	head.fd, head.tag, head.ok = fd, info.Tag, true
	return fd, info.Tag, nil
}

// tcxHook is what the scan saw on one TCX hook of a pod veth.
type tcxHook struct {
	dir tcx.Direction
	// headFirst: boxe's head program runs first.
	headFirst bool
	// bypass, when set, says why the hook lets a packet skip the table.
	bypass string
	// attachErr: attaching the head program failed.
	attachErr error
}

// checkHook reads one TCX hook of the interface and, when attach is set
// and boxe's head program is not on it, attaches it first. Boxe's program
// is the one whose tag is the head program's: the same instructions, from
// this process or an earlier boxe-node.
func checkHook(ifindex int, dir tcx.Direction, attach bool) tcxHook {
	h := tcxHook{dir: dir}
	ids, err := tcx.Programs(ifindex, dir)
	if errors.Is(err, tcx.ErrUnsupported) {
		return h
	}
	if err != nil {
		if !gone(err) {
			h.bypass = fmt.Sprintf("TCX %s programs unreadable: %v", dir, err)
		}
		return h
	}
	fd, tag, err := loadHead()
	if err != nil {
		h.attachErr = err
		if len(ids) > 0 {
			h.bypass = fmt.Sprintf("%d TCX %s programs, boxe's not identifiable: %v", len(ids), dir, err)
		}
		return h
	}
	pos, ahead, err := headPosition(ids, tag)
	if err != nil {
		h.bypass = fmt.Sprintf("TCX %s programs unreadable: %v", dir, err)
		return h
	}
	if pos < 0 && attach {
		if err := tcx.Attach(ifindex, dir, fd, true); err != nil && !gone(err) {
			h.attachErr = err
		}
		if ids, err = tcx.Programs(ifindex, dir); err != nil {
			if !gone(err) {
				h.bypass = fmt.Sprintf("TCX %s programs unreadable: %v", dir, err)
			}
			return h
		}
		if pos, ahead, err = headPosition(ids, tag); err != nil {
			h.bypass = fmt.Sprintf("TCX %s programs unreadable: %v", dir, err)
			return h
		}
	}
	switch {
	case pos == 0:
		h.headFirst = true
	case pos > 0:
		h.bypass = fmt.Sprintf("TCX %s program %d ahead of boxe's", dir, ahead)
	case len(ids) > 0:
		h.bypass = fmt.Sprintf("%d TCX %s programs", len(ids), dir)
	}
	return h
}

// headPosition returns where the first program in ids tagged tag runs
// among the programs still loaded, or -1, and the first program that runs
// ahead of it. Programs after it are not read.
func headPosition(ids []uint32, tag [8]byte) (pos int, ahead uint32, err error) {
	for _, id := range ids {
		info, err := tcx.InfoByID(id)
		if gone(err) {
			continue // detached and freed meanwhile
		}
		if err != nil {
			return -1, 0, fmt.Errorf("program %d: %w", id, err)
		}
		if info.Tag == tag && info.Type == schedCls {
			return pos, ahead, nil
		}
		if pos == 0 {
			ahead = id
		}
		pos++
	}
	return -1, ahead, nil
}

// schedCls is BPF_PROG_TYPE_SCHED_CLS, the only type TCX takes.
const schedCls = 3

// SkippedPrograms says what boxe's head program keeps every packet from on
// the named interface: on each TCX hook where it runs first, the TCX
// programs behind it and the tc filters on that side of an ingress or
// clsact qdisc, such as a CNI's NetworkPolicy programs. It is "" when the
// head program skips nothing there, or runs first on no hook (the kernel
// has no TCX, or the scan quarantines the interface). It changes nothing.
func SkippedPrograms(name string) (string, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return "", err
	}
	qs, err := netlink.QdiscList(l)
	if err != nil {
		return "", fmt.Errorf("listing tc qdiscs: %w", err)
	}
	ingressQdisc, clsact := false, false
	for _, q := range qs {
		switch q.Type() {
		case "ingress":
			ingressQdisc = true
		case "clsact":
			clsact = true
		}
	}
	var out []string
	for _, dir := range []tcx.Direction{tcx.Ingress, tcx.Egress} {
		ids, err := tcx.Programs(l.Attrs().Index, dir)
		if errors.Is(err, tcx.ErrUnsupported) {
			return "", nil
		}
		if err != nil {
			return "", fmt.Errorf("TCX %s programs: %w", dir, err)
		}
		_, tag, err := loadHead()
		if err != nil {
			return "", err
		}
		pos, _, err := headPosition(ids, tag)
		if err != nil {
			return "", fmt.Errorf("TCX %s programs: %w", dir, err)
		}
		if pos != 0 {
			continue
		}
		if behind := len(ids) - 1; behind > 0 {
			out = append(out, fmt.Sprintf("%d TCX %s program%s", behind, dir, plural(behind)))
		}
		parent := uint32(netlink.HANDLE_MIN_INGRESS)
		has := clsact || ingressQdisc
		if dir == tcx.Egress {
			parent, has = netlink.HANDLE_MIN_EGRESS, clsact
		}
		if !has {
			continue
		}
		fs, err := netlink.FilterList(l, parent)
		if err != nil {
			return "", fmt.Errorf("listing tc %s filters: %w", dir, err)
		}
		if len(fs) > 0 {
			out = append(out, fmt.Sprintf("%d tc %s filter%s", len(fs), dir, plural(len(fs))))
		}
	}
	return strings.Join(out, ", "), nil
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
