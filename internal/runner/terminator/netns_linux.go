//go:build linux

package terminator

import (
	"fmt"
	"net"
	"runtime"

	"golang.org/x/sys/unix"
)

// openListeners binds tcpAddr (and optionally udpAddr) inside netnsPath by
// temporarily entering netnsPath on a locked OS thread and immediately
// restoring the runner's pod network namespace.
func openListeners(netnsPath, tcpAddr, udpAddr string) (net.Listener, net.PacketConn, error) {
	if netnsPath == "" {
		return openListenersLocal(tcpAddr, udpAddr)
	}
	type result struct {
		ln  net.Listener
		pc  net.PacketConn
		err error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		restored := true
		defer func() {
			if restored {
				runtime.UnlockOSThread()
			}
		}()

		origFD, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			ch <- result{err: fmt.Errorf("open runner netns: %w", err)}
			return
		}
		defer func() {
			if err := unix.Setns(origFD, unix.CLONE_NEWNET); err != nil {
				restored = false
			}
			_ = unix.Close(origFD)
		}()

		targetFD, err := unix.Open(netnsPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			ch <- result{err: fmt.Errorf("open vm netns %s: %w", netnsPath, err)}
			return
		}
		defer func() { _ = unix.Close(targetFD) }()

		if err := unix.Setns(targetFD, unix.CLONE_NEWNET); err != nil {
			ch <- result{err: fmt.Errorf("setns %s: %w", netnsPath, err)}
			return
		}

		ln, pc, err := openListenersLocal(tcpAddr, udpAddr)
		ch <- result{ln: ln, pc: pc, err: err}
	}()
	res := <-ch
	return res.ln, res.pc, res.err
}
