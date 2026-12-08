//go:build linux

package delivery

import (
	"errors"
	"net"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/boxeai/boxe/internal/enforce"
)

func TestDialSocketsCarryTheMarkAndAreBound(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if c := deliveryControl("")("tcp4", "", nil); c == nil {
		t.Fatal("a socket with no interface to bind to was accepted")
	}
	d := &net.Dialer{Control: deliveryControl("lo")}
	c, err := d.Dial("tcp4", ln.Addr().String())
	if errors.Is(err, syscall.EPERM) {
		t.Skip("setting SO_MARK needs CAP_NET_ADMIN")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	rc, _ := c.(*net.TCPConn).SyscallConn()
	var mark int
	var gerr error
	_ = rc.Control(func(fd uintptr) { mark, gerr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK) })
	if gerr != nil || mark != enforce.IngressDeliveryMark {
		t.Fatalf("SO_MARK %#x %v, want %#x", mark, gerr, enforce.IngressDeliveryMark)
	}
	var dev string
	_ = rc.Control(func(fd uintptr) { dev, gerr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE) })
	if gerr != nil || dev != "lo" {
		t.Fatalf("SO_BINDTODEVICE %q %v, want lo", dev, gerr)
	}
}
