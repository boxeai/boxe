//go:build linux

package enforce

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/boxeai/boxe/internal/tcx"
)

// The head programs: boxe-node's TCX programs, first on the ingress and
// egress hooks of every pod veth the standing drop covers. Each ends the
// TCX chain and skips the legacy tc hook, so no program behind it (a CNI's
// tc or TCX filters) sees a packet.
//
// On ingress (from the pod) the program returns TCX_PASS: the packet goes
// on to the stack and the inet hooks unchanged.
//
// On egress (to the pod) the program is the to-Guest check: it passes only
// ARP and the packets the output chain stamped (ToGuestPriority), and drops
// the rest, so a packet put on the veth by anything but the node's own
// routing through boxe's chains (a BPF redirect or tc mirred from another
// device, a packet socket) does not reach the pod.
const (
	headName    = "boxe_head"
	toGuestName = "boxe_to_guest"
)

// program is one of boxe's TCX programs, loaded once per process.
type program struct {
	name  string
	insns []tcx.Insn

	mu  sync.Mutex
	fd  int
	tag [8]byte
	ok  bool
}

var (
	passProgram    = &program{name: headName, insns: tcx.Return(tcx.Pass)}
	toGuestProgram = &program{name: toGuestName, insns: tcx.PassStamped(ToGuestPriority)}
)

// headFor is boxe's program for a hook.
func headFor(dir tcx.Direction) *program {
	if dir == tcx.Egress {
		return toGuestProgram
	}
	return passProgram
}

// load loads the program once per process and returns its file descriptor
// and the kernel's tag for it. A failed load is tried again on the next
// call.
func (p *program) load() (int, [8]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ok {
		return p.fd, p.tag, nil
	}
	fd, err := tcx.Load(p.insns, p.name)
	if err != nil {
		return -1, [8]byte{}, err
	}
	info, err := tcx.InfoOf(fd)
	if err != nil {
		return -1, [8]byte{}, fmt.Errorf("reading program %s: %w", p.name, err)
	}
	p.fd, p.tag, p.ok = fd, info.Tag, true
	return fd, info.Tag, nil
}

// attachHead puts boxe's program for the hook first on it. An egress hook
// that holds the pass-only program (attached by a boxe-node from before the
// to-Guest check) gets it replaced in place, so that no packet runs
// neither.
func attachHead(ifindex int, dir tcx.Direction, fd int, ids []uint32) error {
	if dir == tcx.Egress {
		if _, passTag, err := passProgram.load(); err == nil {
			for _, id := range ids {
				info, err := tcx.InfoByID(id)
				if err != nil || info.Tag != passTag || info.Type != schedCls {
					continue
				}
				old, err := tcx.FdByID(id)
				if err != nil {
					continue
				}
				err = tcx.Replace(ifindex, dir, fd, old)
				_ = unix.Close(old)
				return err
			}
		}
	}
	return tcx.Attach(ifindex, dir, fd, true)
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
// and boxe's program for it is not on it, attaches it first. Boxe's program
// is the one whose tag is that program's: the same instructions, from this
// process or an earlier boxe-node. An egress hook that does not end up
// with the to-Guest check first is a bypass, whatever else is on it: the
// check is what keeps redirected packets from the pod.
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
	fd, tag, err := headFor(dir).load()
	if err != nil {
		h.attachErr = err
		switch {
		case len(ids) > 0:
			h.bypass = fmt.Sprintf("%d TCX %s programs, boxe's not identifiable: %v", len(ids), dir, err)
		case dir == tcx.Egress:
			h.bypass = fmt.Sprintf("no to-Guest check on the TCX egress hook: %v", err)
		}
		return h
	}
	pos, ahead, err := headPosition(ids, tag)
	if err != nil {
		h.bypass = fmt.Sprintf("TCX %s programs unreadable: %v", dir, err)
		return h
	}
	if pos < 0 && attach {
		if err := attachHead(ifindex, dir, fd, ids); err != nil && !gone(err) {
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
	case dir == tcx.Egress:
		h.bypass = "no to-Guest check on the TCX egress hook"
	}
	return h
}

// DetachHeads detaches boxe's programs, recognised by their tags, from both
// TCX hooks of each named veth: the interfaces the standing drop does not
// cover (exempt pods, uplinks), where the to-Guest check would drop what
// the output chain never stamps. A program gets there when a system pod's
// veth appears before boxe-node knows whose it is. Names that are no veth,
// or gone, are skipped.
func DetachHeads(names []string) error {
	var errs []error
	for _, name := range names {
		l, err := netlink.LinkByName(name)
		if err != nil || l.Type() != "veth" {
			continue
		}
		for _, dir := range []tcx.Direction{tcx.Ingress, tcx.Egress} {
			ids, err := tcx.Programs(l.Attrs().Index, dir)
			if err != nil || len(ids) == 0 {
				continue
			}
			tags := map[[8]byte]bool{}
			for _, p := range []*program{passProgram, toGuestProgram} {
				if _, tag, err := p.load(); err == nil {
					tags[tag] = true
				}
			}
			for _, id := range ids {
				info, err := tcx.InfoByID(id)
				if err != nil || !tags[info.Tag] || info.Type != schedCls {
					continue
				}
				fd, err := tcx.FdByID(id)
				if err != nil {
					continue
				}
				err = tcx.Detach(l.Attrs().Index, dir, fd)
				_ = unix.Close(fd)
				if err != nil && !gone(err) {
					errs = append(errs, fmt.Errorf("%s %s: %w", name, dir, err))
				}
			}
		}
	}
	return errors.Join(errs...)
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

// SkippedPrograms says what boxe's head programs keep every packet from on
// the named interface: on each TCX hook where boxe's program runs first, the TCX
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
		_, tag, err := headFor(dir).load()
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
