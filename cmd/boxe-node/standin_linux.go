//go:build linux

package main

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"

	"github.com/samueltorres/boxe/internal/nodeagent"
	"github.com/samueltorres/boxe/internal/origdst"
)

// standinTunnels is a test stand-in for the Tunnel (P1.7), enabled with
// -standin-listeners: per registration it accepts on the Tunnel port and
// answers "SPIKE origdst=IP:PORT" (the original destination, as
// hack/enforce-spike/guest_test.py expects). Like the real Tunnel it closes
// connections whose peer is not the registration's pod IP or that have no
// original destination. The DNS port is served by the real relay.
type standinTunnels struct {
	log  *slog.Logger
	mu   sync.Mutex
	open map[string]*standin // pod UID
}

type standin struct {
	reg nodeagent.Registration
	ln  net.Listener
}

func newStandinTunnels(log *slog.Logger) *standinTunnels {
	return &standinTunnels{log: log, open: map[string]*standin{}}
}

func (s *standinTunnels) Add(r nodeagent.Registration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.open[r.PodUID()]; ok {
		if old.reg.TunnelPort == r.TunnelPort && old.reg.PodIP == r.PodIP {
			old.reg = r
			return
		}
		_ = old.ln.Close()
		delete(s.open, r.PodUID())
	}
	log := s.log.With("pod", r.Binding.Namespace+"/"+r.Binding.PodName, "interface", r.Interface)
	ln, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", r.TunnelPort))
	if err != nil {
		log.Error("stand-in tunnel listener", "err", err)
		return
	}
	st := &standin{reg: r, ln: ln}
	s.open[r.PodUID()] = st
	go st.serve(log)
	log.Info("stand-in tunnel listener open", "tunnelPort", r.TunnelPort)
}

func (s *standinTunnels) Remove(r nodeagent.Registration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st, ok := s.open[r.PodUID()]; ok {
		_ = st.ln.Close()
		delete(s.open, r.PodUID())
		s.log.Info("stand-in tunnel listener closed", "interface", r.Interface, "tunnelPort", r.TunnelPort)
	}
}

func (st *standin) serve(log *slog.Logger) {
	for {
		c, err := st.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
			if err != nil || ap.Addr().Unmap() != st.reg.PodIP {
				log.Warn("tunnel: peer is not the pod; closed", "from", c.RemoteAddr())
				return
			}
			dst, err := origdst.Of(c.(*net.TCPConn))
			if err != nil {
				log.Warn("tunnel: no original destination; closed", "from", c.RemoteAddr(), "err", err)
				return
			}
			log.Info("tunnel: connection", "from", c.RemoteAddr(), "origdst", dst)
			_, _ = fmt.Fprintf(c, "SPIKE origdst=%s\n", dst)
		}()
	}
}
