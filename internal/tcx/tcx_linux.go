//go:build linux

// Package tcx loads, attaches and inspects TCX programs (BPF programs on a
// network device's tcx ingress and egress hooks, Linux 6.6) with bare
// bpf(2) calls.
package tcx

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Direction is a TCX hook: BPF_TCX_INGRESS or BPF_TCX_EGRESS.
type Direction uint32

const (
	Ingress Direction = unix.BPF_TCX_INGRESS
	Egress  Direction = unix.BPF_TCX_EGRESS
)

func (d Direction) String() string {
	if d == Egress {
		return "egress"
	}
	return "ingress"
}

// Verdicts a TCX program returns (enum tcx_action_base). Next runs the next
// program in the chain, then the legacy tc hook; any other verdict ends
// both.
const (
	Next int32 = -1
	Pass int32 = 0
	Drop int32 = 2
)

// ErrUnsupported: the kernel has no TCX hooks (before 6.6).
var ErrUnsupported = errors.New("kernel without TCX")

// Insn is one BPF instruction.
type Insn struct {
	Code uint8
	Regs uint8 // dst in the low nibble, src in the high one
	Off  int16
	Imm  int32
}

// Return is the program `r0 = verdict; exit`.
func Return(verdict int32) []Insn {
	return []Insn{
		{Code: unix.BPF_ALU64 | unix.BPF_MOV | unix.BPF_K, Imm: verdict},
		{Code: unix.BPF_JMP | unix.BPF_EXIT},
	}
}

// Offsets of the fields of struct __sk_buff a program reads here.
const (
	skbProtocol = 16
	skbPriority = 32
)

// PassStamped is the program that passes a packet whose skb->priority is
// stamp, after setting that priority to 0, passes ARP, and drops every
// other packet:
//
//	r2 = skb->protocol; if r2 == htons(ETH_P_ARP) goto pass
//	r2 = skb->priority; if r2 != stamp goto drop
//	skb->priority = 0
//	pass: r0 = TCX_PASS; exit
//	drop: r0 = TCX_DROP; exit
func PassStamped(stamp uint32) []Insn {
	const r1, r2 = 1, 2
	ldx := func(off int16) Insn {
		return Insn{Code: unix.BPF_LDX | unix.BPF_MEM | unix.BPF_W, Regs: r2 | r1<<4, Off: off}
	}
	var arp [2]byte
	binary.BigEndian.PutUint16(arp[:], unix.ETH_P_ARP)
	return []Insn{
		ldx(skbProtocol),
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Regs: r2, Off: 3, Imm: int32(binary.NativeEndian.Uint16(arp[:]))},
		ldx(skbPriority),
		{Code: unix.BPF_JMP | unix.BPF_JNE | unix.BPF_K, Regs: r2, Off: 3, Imm: int32(stamp)},
		{Code: unix.BPF_ST | unix.BPF_MEM | unix.BPF_W, Regs: r1, Off: skbPriority},
		{Code: unix.BPF_ALU64 | unix.BPF_MOV | unix.BPF_K, Imm: Pass},
		{Code: unix.BPF_JMP | unix.BPF_EXIT},
		{Code: unix.BPF_ALU64 | unix.BPF_MOV | unix.BPF_K, Imm: Drop},
		{Code: unix.BPF_JMP | unix.BPF_EXIT},
	}
}

// Load loads insns as a BPF_PROG_TYPE_SCHED_CLS program and returns its
// file descriptor (close-on-exec).
func Load(insns []Insn, name string) (int, error) {
	license := []byte("Apache-2.0\x00")
	// union bpf_attr, the BPF_PROG_LOAD member (include/uapi/linux/bpf.h).
	var attr struct {
		progType           uint32
		insnCnt            uint32
		insns              uint64
		license            uint64
		logLevel           uint32
		logSize            uint32
		logBuf             uint64
		kernVersion        uint32
		progFlags          uint32
		progName           [unix.BPF_OBJ_NAME_LEN]byte
		progIfindex        uint32
		expectedAttachType uint32
	}
	attr.progType = unix.BPF_PROG_TYPE_SCHED_CLS
	attr.insnCnt = uint32(len(insns))
	attr.insns = uint64(uintptr(unsafe.Pointer(&insns[0])))
	attr.license = uint64(uintptr(unsafe.Pointer(&license[0])))
	copy(attr.progName[:unix.BPF_OBJ_NAME_LEN-1], name)
	fd, err := bpf(unix.BPF_PROG_LOAD, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	runtime.KeepAlive(insns)
	runtime.KeepAlive(license)
	if err != nil {
		return -1, fmt.Errorf("loading BPF program: %w", err)
	}
	return int(fd), nil
}

// Attach attaches the program progFd to the interface's hook: first in
// the chain when first is set, last otherwise. The attachment holds the
// program and outlives the calling process; it ends with Detach or with
// the interface.
func Attach(ifindex int, dir Direction, progFd int, first bool) error {
	attr := attachAttr{targetIfindex: uint32(ifindex), attachBpfFd: uint32(progFd), attachType: uint32(dir)}
	if first {
		attr.attachFlags = unix.BPF_F_BEFORE
	}
	_, err := bpf(unix.BPF_PROG_ATTACH, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	if errors.Is(err, unix.EINVAL) && !supported(ifindex) {
		return ErrUnsupported
	}
	return err
}

// Replace puts the program progFd in the place the program oldFd holds on
// the interface's hook, in one step: every packet runs one or the other.
func Replace(ifindex int, dir Direction, progFd, oldFd int) error {
	attr := attachAttr{targetIfindex: uint32(ifindex), attachBpfFd: uint32(progFd), attachType: uint32(dir),
		attachFlags: unix.BPF_F_REPLACE, replaceBpfFd: uint32(oldFd)}
	_, err := bpf(unix.BPF_PROG_ATTACH, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	return err
}

// Detach detaches the program progFd from the interface's hook.
func Detach(ifindex int, dir Direction, progFd int) error {
	attr := attachAttr{targetIfindex: uint32(ifindex), attachBpfFd: uint32(progFd), attachType: uint32(dir)}
	_, err := bpf(unix.BPF_PROG_DETACH, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	return err
}

// union bpf_attr, the BPF_PROG_ATTACH and BPF_PROG_DETACH member.
type attachAttr struct {
	targetIfindex    uint32
	attachBpfFd      uint32
	attachType       uint32
	attachFlags      uint32
	replaceBpfFd     uint32
	relative         uint32
	expectedRevision uint64
}

// Programs returns the IDs of the programs on the interface's hook, in the
// order they run, attached directly or through a BPF link. A kernel
// without TCX gives ErrUnsupported.
func Programs(ifindex int, dir Direction) ([]uint32, error) {
	ids := make([]uint32, 16)
	for {
		// union bpf_attr, the BPF_PROG_QUERY member.
		var attr struct {
			targetIfindex   uint32
			attachType      uint32
			queryFlags      uint32
			attachFlags     uint32
			progIDs         uint64
			progCount       uint32
			_               uint32
			progAttachFlags uint64
			linkIDs         uint64
			linkAttachFlags uint64
			revision        uint64
		}
		attr.targetIfindex, attr.attachType = uint32(ifindex), uint32(dir)
		attr.progIDs, attr.progCount = uint64(uintptr(unsafe.Pointer(&ids[0]))), uint32(len(ids))
		_, err := bpf(unix.BPF_PROG_QUERY, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
		runtime.KeepAlive(ids)
		switch {
		case errors.Is(err, unix.ENOSPC):
			ids = make([]uint32, attr.progCount+16)
			continue
		case errors.Is(err, unix.EINVAL):
			return nil, ErrUnsupported
		case err != nil:
			return nil, err
		}
		return ids[:attr.progCount], nil
	}
}

// supported tells EINVAL from an attach the kernel refused for another
// reason: a kernel without TCX refuses a query too.
func supported(ifindex int) bool {
	_, err := Programs(ifindex, Ingress)
	return !errors.Is(err, ErrUnsupported)
}

// Info is what the kernel reports of a loaded program.
type Info struct {
	Type uint32
	ID   uint32
	// Tag is the kernel's hash of the program's instructions, the same for
	// every load of the same program.
	Tag [unix.BPF_TAG_SIZE]byte
}

// InfoOf returns the info of the program progFd.
func InfoOf(progFd int) (Info, error) {
	var info Info
	attr := struct {
		bpfFd   uint32
		infoLen uint32
		info    uint64
	}{uint32(progFd), uint32(unsafe.Sizeof(info)), uint64(uintptr(unsafe.Pointer(&info)))}
	_, err := bpf(unix.BPF_OBJ_GET_INFO_BY_FD, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	runtime.KeepAlive(&info)
	return info, err
}

// InfoByID returns the info of the program with this ID.
func InfoByID(id uint32) (Info, error) {
	fd, err := FdByID(id)
	if err != nil {
		return Info{}, err
	}
	defer unix.Close(fd)
	return InfoOf(fd)
}

// FdByID opens the program with this ID.
func FdByID(id uint32) (int, error) {
	attr := struct {
		id        uint32
		nextID    uint32
		openFlags uint32
	}{id: id}
	fd, err := bpf(unix.BPF_PROG_GET_FD_BY_ID, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	return int(fd), err
}

func bpf(cmd uintptr, attr unsafe.Pointer, size uintptr) (uintptr, error) {
	r, _, errno := unix.Syscall(unix.SYS_BPF, cmd, uintptr(attr), size)
	if errno != 0 {
		return 0, errno
	}
	return r, nil
}
