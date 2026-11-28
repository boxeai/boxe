//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/samueltorres/boxe/internal/nodeagent"
)

// standinListeners is a test stand-in for the Tunnel (P1.7) and DNS relay
// (P1.8), enabled with -standin-listeners: per registration it accepts on
// the Tunnel port and answers "SPIKE origdst=IP:PORT" (the original
// destination, as hack/enforce-spike/guest_test.py expects), and answers
// every DNS query on the DNS port with REFUSED. Like the real listeners it
// closes connections whose peer is not the registration's pod IP or that
// have no original destination.
type standinListeners struct {
	log  *slog.Logger
	mu   sync.Mutex
	open map[string]*standin // pod UID
}

type standin struct {
	reg     nodeagent.Registration
	closers []func() error
}

func newStandinListeners(log *slog.Logger) *standinListeners {
	return &standinListeners{log: log, open: map[string]*standin{}}
}

func (s *standinListeners) Add(r nodeagent.Registration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.open[r.PodUID()]; ok {
		if old.reg.TunnelPort == r.TunnelPort && old.reg.DNSPort == r.DNSPort && old.reg.PodIP == r.PodIP {
			old.reg = r
			return
		}
		old.close()
	}
	st := &standin{reg: r}
	log := s.log.With("pod", r.Binding.Namespace+"/"+r.Binding.PodName, "interface", r.Interface)
	if err := st.listen(log); err != nil {
		log.Error("stand-in listener", "err", err)
		st.close()
		return
	}
	s.open[r.PodUID()] = st
	log.Info("stand-in listeners open", "tunnelPort", r.TunnelPort, "dnsPort", r.DNSPort)
}

func (s *standinListeners) Remove(r nodeagent.Registration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st, ok := s.open[r.PodUID()]; ok {
		st.close()
		delete(s.open, r.PodUID())
		s.log.Info("stand-in listeners closed", "interface", r.Interface, "tunnelPort", r.TunnelPort)
	}
}

func (st *standin) close() {
	for _, c := range st.closers {
		_ = c()
	}
}

func (st *standin) listen(log *slog.Logger) error {
	tun, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", st.reg.TunnelPort))
	if err != nil {
		return err
	}
	st.closers = append(st.closers, tun.Close)
	dnsTCP, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", st.reg.DNSPort))
	if err != nil {
		return err
	}
	st.closers = append(st.closers, dnsTCP.Close)
	dnsUDP, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", st.reg.DNSPort))
	if err != nil {
		return err
	}
	st.closers = append(st.closers, dnsUDP.Close)

	go st.serveTunnel(tun, log)
	go st.serveDNSTCP(dnsTCP, log)
	go st.serveDNSUDP(dnsUDP, log)
	return nil
}

func (st *standin) fromPod(a net.Addr) bool {
	ap, err := netip.ParseAddrPort(a.String())
	return err == nil && ap.Addr().Unmap() == st.reg.PodIP
}

func (st *standin) serveTunnel(ln net.Listener, log *slog.Logger) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			if !st.fromPod(c.RemoteAddr()) {
				log.Warn("tunnel: peer is not the pod; closed", "from", c.RemoteAddr())
				return
			}
			dst, err := originalDst(c.(*net.TCPConn))
			if err != nil {
				log.Warn("tunnel: no original destination; closed", "from", c.RemoteAddr(), "err", err)
				return
			}
			log.Info("tunnel: connection", "from", c.RemoteAddr(), "origdst", dst)
			_, _ = fmt.Fprintf(c, "SPIKE origdst=%s\n", dst)
		}()
	}
}

func (st *standin) serveDNSUDP(pc net.PacketConn, log *slog.Logger) {
	buf := make([]byte, 4096)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if !st.fromPod(from) {
			continue
		}
		log.Info("dns/udp: query", "from", from, "qname", qname(buf[:n]))
		if r := refuse(buf[:n]); r != nil {
			_, _ = pc.WriteTo(r, from)
		}
	}
}

func (st *standin) serveDNSTCP(ln net.Listener, log *slog.Logger) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			if !st.fromPod(c.RemoteAddr()) {
				return
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			var l [2]byte
			if _, err := readFull(c, l[:]); err != nil {
				return
			}
			msg := make([]byte, binary.BigEndian.Uint16(l[:]))
			if _, err := readFull(c, msg); err != nil {
				return
			}
			log.Info("dns/tcp: query", "from", c.RemoteAddr(), "qname", qname(msg))
			if r := refuse(msg); r != nil {
				binary.BigEndian.PutUint16(l[:], uint16(len(r)))
				_, _ = c.Write(append(l[:], r...))
			}
		}()
	}
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

const soOriginalDst = 80 // SO_ORIGINAL_DST, linux/netfilter_ipv4.h

func originalDst(c *net.TCPConn) (string, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return "", err
	}
	var addr syscall.RawSockaddrInet4
	var serr error
	err = rc.Control(func(fd uintptr) {
		size := uint32(unsafe.Sizeof(addr))
		_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_IP, soOriginalDst,
			uintptr(unsafe.Pointer(&addr)), uintptr(unsafe.Pointer(&size)), 0)
		if e != 0 {
			serr = e
		}
	})
	if err != nil {
		return "", err
	}
	if serr != nil {
		return "", serr
	}
	port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&addr.Port))[:])
	return fmt.Sprintf("%s:%d", net.IP(addr.Addr[:]), port), nil
}

// qname extracts the first question's name from a DNS message.
func qname(msg []byte) string {
	if len(msg) < 13 {
		return "?"
	}
	var name []byte
	for i := 12; i < len(msg) && msg[i] != 0; {
		n := int(msg[i])
		if i+1+n > len(msg) {
			return "?"
		}
		if len(name) > 0 {
			name = append(name, '.')
		}
		name = append(name, msg[i+1:i+1+n]...)
		i += 1 + n
	}
	return string(name)
}

// refuse answers a DNS query with REFUSED.
func refuse(msg []byte) []byte {
	if len(msg) < 12 {
		return nil
	}
	out := append([]byte(nil), msg...)
	out[2] |= 0x80               // QR
	out[3] = (out[3] & 0xf0) | 5 // RCODE=REFUSED
	return out
}
