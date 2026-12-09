package tunnel

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"k8s.io/apimachinery/pkg/types"

	identityv1 "github.com/boxeai/boxe/api/proto/boxe/identity/v1"
	"github.com/boxeai/boxe/internal/nodeagent"
	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/sandboxcert"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tunnel/tunneltest"
)

const td = "boxe.local"

var gatewayID = spiffeid.MustComponent(td, "boxe-system", "boxe-egress")

// harness is a Tunnel wired to a test identity service and a test gateway
// on loopback. Registrations use pod IP 127.0.0.1; original destinations
// come from a table the test fills when it dials.
type harness struct {
	t      *testing.T
	sbxCA  *tunneltest.CA
	compCA *tunneltest.CA
	issuer *tunneltest.Issuer
	gw     *tunneltest.Gateway
	gwAddr string
	tun    *Tunnel
	cfg    Config

	mu      sync.Mutex
	origdst map[int]netip.AddrPort // Guest local port -> original destination
}

type option func(*harness)

func newHarness(t *testing.T, opts ...option) *harness {
	t.Helper()
	sbxCA, err := tunneltest.NewCA("sandbox")
	if err != nil {
		t.Fatal(err)
	}
	compCA, err := tunneltest.NewCA("component")
	if err != nil {
		t.Fatal(err)
	}
	gwCert, err := compCA.ComponentCert(gatewayID)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, sbxCA: sbxCA, compCA: compCA, origdst: map[int]netip.AddrPort{}}
	h.issuer = &tunneltest.Issuer{CA: sbxCA, TrustDomain: td}
	h.gw = &tunneltest.Gateway{TrustDomain: td, SandboxRoots: sbxCA.Pool,
		Certificate: func() *tls.Certificate { return gwCert }}
	h.cfg = Config{
		TrustDomain:  td,
		GatewayID:    gatewayID,
		GatewayRoots: compCA.Pool,
		SandboxRoots: sbxCA.Pool,
		Issuer:       h.issuer,
		Log:          testLog(),
		ListenAddr:   netip.MustParseAddr("127.0.0.1"),
		OriginalDst:  h.originalDst,
	}
	for _, o := range opts {
		o(h)
	}
	if h.gwAddr == "" {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() { _ = h.gw.Serve(ln) }()
		h.gwAddr = ln.Addr().String()
	}
	h.cfg.Gateway = h.gwAddr
	h.tun = New(h.cfg)
	t.Cleanup(h.tun.Close)
	return h
}

// testLog writes to stderr with -v (goroutines outlive tests, so not t.Log).
func testLog() *slog.Logger {
	if testing.Verbose() {
		return slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func (h *harness) originalDst(c *net.TCPConn) (netip.AddrPort, error) {
	port := c.RemoteAddr().(*net.TCPAddr).Port
	for range 200 {
		h.mu.Lock()
		dst, ok := h.origdst[port]
		h.mu.Unlock()
		if ok {
			if !dst.IsValid() {
				return dst, errors.New("not redirected")
			}
			return dst, nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return netip.AddrPort{}, errors.New("not redirected")
}

func freePort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

// sandbox returns a Claimed registration for team/name (claim name) with pod
// UID uid on iface, and teaches the identity service about it.
func (h *harness) sandbox(name, uid, iface string) nodeagent.Registration {
	b := sandboxbinding.Binding{
		State: sandboxbinding.Claimed, Namespace: "team", SandboxName: name, SandboxUID: types.UID("sbx-" + uid),
		PodName: name, PodUID: types.UID(uid), ClaimName: name, ClaimUID: types.UID("claim-" + uid), IdentityName: name,
		SPIFFEID: "spiffe://" + td + "/ns/team/sandbox/" + name, PodIP: "127.0.0.1", Active: true,
	}
	id, err := sandboxcert.FromBinding(b)
	if err != nil {
		h.t.Fatal(err)
	}
	h.issuer.SetPod(id)
	return nodeagent.Registration{Interface: iface, PodIP: netip.MustParseAddr("127.0.0.1"), Binding: b,
		TunnelPort: freePort(h.t), DNSPort: 1}
}

// dial opens a Guest connection to reg's Tunnel port that "was redirected
// from" dst. An invalid dst means "not redirected".
func (h *harness) dial(reg nodeagent.Registration, dst string) *net.TCPConn {
	h.t.Helper()
	var c net.Conn
	var err error
	for range 100 {
		c, err = net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", reg.TunnelPort))
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		h.t.Fatalf("dial tunnel: %v", err)
	}
	var ap netip.AddrPort
	if dst != "" {
		ap = netip.MustParseAddrPort(dst)
	}
	h.mu.Lock()
	h.origdst[c.LocalAddr().(*net.TCPAddr).Port] = ap
	h.mu.Unlock()
	h.t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	return c.(*net.TCPConn)
}

// waitCert waits until the registration's tunnel has a certificate.
func (h *harness) waitCert(reg nodeagent.Registration) *credential {
	h.t.Helper()
	var cred *credential
	eventually(h.t, "certificate for "+reg.PodUID(), func() bool {
		h.tun.mu.Lock()
		s := h.tun.sandboxes[reg.PodUID()]
		h.tun.mu.Unlock()
		if s != nil {
			cred = s.current()
		}
		return cred != nil
	})
	return cred
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func readLine(t *testing.T, c net.Conn) string {
	t.Helper()
	l, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("read: %v (got %q)", err, l)
	}
	return strings.TrimSpace(l)
}

// isReset reports whether reading c ends in a TCP reset (after any bytes
// already queued).
func isReset(c net.Conn) (bool, error) {
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err := io.Copy(io.Discard, c)
	return errors.Is(err, syscall.ECONNRESET), err
}

func (h *harness) recordsFor(authority string) []tunneltest.Record {
	var out []tunneltest.Record
	for _, r := range h.gw.Records() {
		if r.Authority == authority {
			out = append(out, r)
		}
	}
	return out
}

func (h *harness) record(authority string) tunneltest.Record {
	h.t.Helper()
	var rs []tunneltest.Record
	eventually(h.t, "gateway record for "+authority, func() bool {
		rs = h.recordsFor(authority)
		return len(rs) > 0
	})
	if len(rs) != 1 {
		h.t.Fatalf("%d records for %s", len(rs), authority)
	}
	return rs[0]
}

func identityOf(reg nodeagent.Registration) sandboxcert.Identity {
	id, _ := sandboxcert.FromBinding(reg.Binding)
	return id
}

func TestConnectCarriesIdentityAndDestination(t *testing.T) {
	h := newHarness(t)
	reg := h.sandbox("a", "uid-a", "vetha")
	h.tun.Add(reg)
	h.waitCert(reg)

	c := h.dial(reg, "203.0.113.10:443")
	if got := readLine(t, c); got != "SPIKE origdst=203.0.113.10:443" {
		t.Fatalf("Guest got %q", got)
	}
	r := h.record("203.0.113.10:443")
	if r.Method != "CONNECT" || r.Proto != "HTTP/2.0" || r.ALPN != "h2" || r.Status != 200 {
		t.Errorf("CONNECT %+v", r)
	}
	if len(r.Headers) != 0 {
		t.Errorf("Tunnel sent headers %v; the contract allows none", r.Headers)
	}
	if r.SPIFFEID != reg.Binding.SPIFFEID || r.Identity != identityOf(reg) {
		t.Errorf("identity %s %+v, want %s %+v", r.SPIFFEID, r.Identity, reg.Binding.SPIFFEID, identityOf(reg))
	}
	// Guest FIN ends the stream (END_STREAM), and the gateway's END_STREAM
	// is a half-close to the Guest.
	_ = c.CloseWrite()
	if reset, err := isReset(c); reset || err != nil {
		t.Fatalf("stream end: reset=%v err=%v", reset, err)
	}
}

func TestGuestConnectionsTheTunnelRefuses(t *testing.T) {
	h := newHarness(t)
	reg := h.sandbox("a", "uid-a", "vetha")
	other := reg
	other.PodIP = netip.MustParseAddr("127.0.0.2")
	other.TunnelPort = freePort(t)
	other.Binding.PodUID, other.Binding.Namespace = "uid-other", "other"
	h.tun.Add(reg)
	h.tun.Add(other)
	h.waitCert(reg)

	// Not redirected (no original destination): closed, nothing sent.
	c := h.dial(reg, "")
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("unredirected connection served")
	}
	// Peer is not the registration's pod IP: closed, nothing sent.
	c = h.dial(other, "203.0.113.11:443")
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection from another address served")
	}
	time.Sleep(200 * time.Millisecond)
	if n := len(h.gw.Records()); n != 0 {
		t.Fatalf("gateway got %d CONNECTs", n)
	}
}

func TestNoCertificateMeansReset(t *testing.T) {
	h := newHarness(t)
	h.issuer.Refuse = func(string, int) error {
		return tunneltest.Refusal(codes.Unavailable, identityv1.FailureReason_DEPENDENCY_UNAVAILABLE)
	}
	reg := h.sandbox("a", "uid-a", "vetha")
	h.tun.Add(reg)
	eventually(t, "a certificate request", func() bool { return h.issuer.Calls("uid-a") > 0 })
	c := h.dial(reg, "203.0.113.12:443")
	if reset, err := isReset(c); !reset {
		t.Fatalf("Guest not reset: %v", err)
	}
	if n := len(h.gw.Records()); n != 0 {
		t.Fatalf("gateway got %d CONNECTs", n)
	}
	// Retried with backoff.
	eventually(t, "a retry", func() bool { return h.issuer.Calls("uid-a") > 1 })
}

func TestTwoSandboxesEachPresentOnlyTheirOwn(t *testing.T) {
	h := newHarness(t)
	a := h.sandbox("a", "uid-a", "vetha")
	b := h.sandbox("b", "uid-b", "vethb")
	h.tun.Add(a)
	h.tun.Add(b)
	h.waitCert(a)
	h.waitCert(b)
	conns := map[string]map[string]bool{"uid-a": {}, "uid-b": {}}
	for i := range 4 {
		for _, reg := range []nodeagent.Registration{a, b} {
			dst := fmt.Sprintf("198.51.100.%d:%d", i+1, 1000+int(reg.TunnelPort)%1000)
			c := h.dial(reg, dst)
			readLine(t, c)
			r := h.record(dst)
			if r.Identity != identityOf(reg) || r.SPIFFEID != reg.Binding.SPIFFEID {
				t.Fatalf("Sandbox %s presented %s %+v", reg.PodUID(), r.SPIFFEID, r.Identity)
			}
			conns[reg.PodUID()][r.Conn] = true
			_ = c.Close()
		}
	}
	// One HTTP/2 connection per Sandbox per certificate, never shared.
	if len(conns["uid-a"]) != 1 || len(conns["uid-b"]) != 1 {
		t.Fatalf("connections: %v", conns)
	}
	for c := range conns["uid-a"] {
		if conns["uid-b"][c] {
			t.Fatalf("Sandboxes share gateway connection %s", c)
		}
	}
}

func TestMaxConcurrentStreamsOpensAnotherConnection(t *testing.T) {
	h := newHarness(t, func(h *harness) { h.gw.MaxConcurrentStreams = 2 })
	a := h.sandbox("a", "uid-a", "vetha")
	h.tun.Add(a)
	h.waitCert(a)
	conns := map[string]bool{}
	for i := range 3 {
		dst := fmt.Sprintf("198.51.100.%d:%d", 10+i, tunneltest.PortEcho)
		c := h.dial(a, dst)
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
			t.Fatalf("echo %d: %v", i, err)
		}
		conns[h.record(dst).Conn] = true
	}
	if len(conns) != 2 {
		t.Fatalf("3 open streams with a limit of 2 used %d connections", len(conns))
	}
}

// The plan's interface-swap case: Sandbox A's registration goes, Sandbox B
// arrives on the same interface name. B's listener presents only B's
// certificate, A's port is closed, and A's certificate is gone with it.
// Then a registration that keeps its pod UID but moves to another
// interface is a new registration with a new certificate.
func TestInterfaceSwapNeverPresentsAnotherSandboxesCertificate(t *testing.T) {
	h := newHarness(t)
	a := h.sandbox("a", "uid-a", "vethx")
	h.tun.Add(a)
	credA := h.waitCert(a)
	c := h.dial(a, "192.0.2.1:443")
	readLine(t, c)
	if r := h.record("192.0.2.1:443"); r.Identity != identityOf(a) {
		t.Fatalf("A presented %+v", r.Identity)
	}

	h.tun.Remove(a)
	b := h.sandbox("b", "uid-b", "vethx")
	h.tun.Add(b)
	credB := h.waitCert(b)
	if credB.serial == credA.serial || credB.identity == credA.identity {
		t.Fatal("B got A's credential")
	}
	c = h.dial(b, "192.0.2.2:443")
	readLine(t, c)
	if r := h.record("192.0.2.2:443"); r.Identity != identityOf(b) || r.Serial != credB.serial {
		t.Fatalf("B's listener presented %+v serial %s", r.Identity, r.Serial)
	}
	if _, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", a.TunnelPort), time.Second); err == nil {
		t.Fatal("A's listener still open")
	}
	h.tun.mu.Lock()
	_, aLeft := h.tun.sandboxes["uid-a"]
	h.tun.mu.Unlock()
	if aLeft {
		t.Fatal("A's state kept after removal")
	}

	// Same pod UID, another interface: replaced whole, with a new key and
	// certificate.
	moved := b
	moved.Interface = "vethy"
	h.tun.Add(moved)
	credMoved := h.waitCert(moved)
	if credMoved.serial == credB.serial {
		t.Fatal("certificate reused across registrations")
	}
	if n := h.issuer.Calls("uid-b"); n != 2 {
		t.Fatalf("%d certificate requests for uid-b, want 2", n)
	}

	// A changed identity for the same pod UID and slot (claim adopted in
	// place) is also a new registration.
	claimed := moved
	claimed.Binding.State, claimed.Binding.ClaimName, claimed.Binding.ClaimUID = sandboxbinding.Claimed, "alice", "claim-1"
	claimed.Binding.SPIFFEID = "spiffe://" + td + "/ns/team/sandbox/alice"
	id := identityOf(claimed)
	h.issuer.SetPod(id)
	h.tun.Add(claimed)
	credClaimed := h.waitCert(claimed)
	if credClaimed.identity != id || credClaimed.spiffeID != claimed.Binding.SPIFFEID {
		t.Fatalf("after adoption: %+v %s", credClaimed.identity, credClaimed.spiffeID)
	}
	c = h.dial(claimed, "192.0.2.3:443")
	readLine(t, c)
	if r := h.record("192.0.2.3:443"); r.SPIFFEID != claimed.Binding.SPIFFEID {
		t.Fatalf("claimed Sandbox presented %s", r.SPIFFEID)
	}
}

func TestLabelChangeKeepsTunnels(t *testing.T) {
	h := newHarness(t)
	a := h.sandbox("a", "uid-a", "vetha")
	h.tun.Add(a)
	cred := h.waitCert(a)
	c := h.dial(a, fmt.Sprintf("192.0.2.9:%d", tunneltest.PortEcho))
	echo(t, c, "one")
	relabelled := a
	relabelled.Binding.SelectionLabels = map[string]string{"boxe.dev/profile": "x"}
	h.tun.Add(relabelled)
	echo(t, c, "two")
	if got := h.waitCert(a); got != cred || h.issuer.Calls("uid-a") != 1 {
		t.Fatal("label change replaced the credential")
	}
}

func echo(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatalf("write %q: %v", msg, err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != msg {
		t.Fatalf("echo %q: got %q, %v", msg, buf, err)
	}
}

func TestRenewalKeepsOpenTunnels(t *testing.T) {
	h := newHarness(t)
	h.issuer.Lifetime = 3 * time.Second
	a := h.sandbox("a", "uid-a", "vetha")
	h.tun.Add(a)
	first := h.waitCert(a)
	if want := first.notBefore.Add(first.notAfter.Sub(first.notBefore) * 9 / 10); !first.refreshAfter.Equal(want) {
		t.Fatalf("refresh at %s, want 90%% of the lifetime (%s)", first.refreshAfter, want)
	}
	dst1 := fmt.Sprintf("192.0.2.20:%d", tunneltest.PortEcho)
	old := h.dial(a, dst1)
	echo(t, old, "before")
	oldConn := h.record(dst1).Conn

	// Renewal: a new key and certificate, used by new tunnels on a new
	// connection.
	var second *credential
	eventually(t, "renewal", func() bool {
		second = h.waitCert(a)
		return second.serial != first.serial
	})
	if second.cert.PrivateKey == first.cert.PrivateKey {
		t.Fatal("renewal reused the key")
	}
	dst2 := "192.0.2.21:443"
	c := h.dial(a, dst2)
	readLine(t, c)
	r := h.record(dst2)
	if r.Serial != second.serial || r.Conn == oldConn {
		t.Fatalf("new tunnel on serial %s conn %s; want %s on a new connection", r.Serial, r.Conn, second.serial)
	}
	// The open tunnel kept working through the renewal and past the old
	// certificate's expiry.
	time.Sleep(time.Until(first.notAfter) + 200*time.Millisecond)
	echo(t, old, "after renewal and expiry")
	if h.gw.Closed(oldConn) {
		t.Fatal("old connection closed with a stream still open")
	}
	// The old connection takes no new streams and closes with its last.
	_ = old.Close()
	eventually(t, "old connection closed", func() bool { return h.gw.Closed(oldConn) })
}

func TestRefusedRenewalStopsEgress(t *testing.T) {
	for _, tc := range []struct {
		name   string
		refuse error
		final  bool
	}{
		{"final", tunneltest.Refusal(codes.NotFound, identityv1.FailureReason_POD_NOT_FOUND), true},
		{"failed precondition", tunneltest.Refusal(codes.FailedPrecondition, identityv1.FailureReason_SANDBOX_NOT_CLAIMED), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.issuer.Lifetime = 3 * time.Second
			var refusing sync.Map
			h.issuer.Refuse = func(uid string, n int) error {
				if _, ok := refusing.Load(uid); ok {
					return tc.refuse
				}
				return nil
			}
			a := h.sandbox("a", "uid-a", "vetha")
			h.tun.Add(a)
			h.waitCert(a)
			open := h.dial(a, fmt.Sprintf("192.0.2.30:%d", tunneltest.PortEcho))
			echo(t, open, "hello")
			refusing.Store("uid-a", true)

			// At refresh_after the renewal is refused: the open tunnel is
			// reset, at the Guest and towards the gateway.
			if reset, err := isReset(open); !reset {
				t.Fatalf("open tunnel not reset: %v", err)
			}
			eventually(t, "gateway stream reset", func() bool {
				e := h.gw.End(fmt.Sprintf("192.0.2.30:%d", tunneltest.PortEcho))
				return e != "" && e != "eof"
			})
			// New tunnels are reset too, and nothing reaches the gateway.
			n := len(h.gw.Records())
			c := h.dial(a, "192.0.2.31:443")
			if reset, err := isReset(c); !reset {
				t.Fatalf("new tunnel not reset: %v", err)
			}
			if len(h.gw.Records()) != n {
				t.Fatal("a CONNECT went out after the refusal")
			}
			calls := h.issuer.Calls("uid-a")
			time.Sleep(1500 * time.Millisecond)
			if tc.final {
				if got := h.issuer.Calls("uid-a"); got != calls {
					t.Fatalf("asked again after a final refusal (%d -> %d)", calls, got)
				}
				return
			}
			// FAILED_PRECONDITION: asked again only after the registration
			// changes, then egress resumes.
			if got := h.issuer.Calls("uid-a"); got != calls {
				t.Fatalf("asked again without a change (%d -> %d)", calls, got)
			}
			refusing.Delete("uid-a")
			changed := a
			changed.Binding.SelectionLabels = map[string]string{"boxe.dev/x": "y"}
			h.tun.Add(changed)
			h.waitCert(a)
			c = h.dial(a, "192.0.2.32:443")
			readLine(t, c)
		})
	}
}

func TestGatewayUnreachableOrRefusingResets(t *testing.T) {
	t.Run("unreachable", func(t *testing.T) {
		port := freePort(t)
		h := newHarness(t, func(h *harness) { h.gwAddr = fmt.Sprintf("127.0.0.1:%d", port) })
		a := h.sandbox("a", "uid-a", "vetha")
		h.tun.Add(a)
		h.waitCert(a)
		for range 2 { // each Guest connection tries afresh
			if reset, err := isReset(h.dial(a, "192.0.2.40:443")); !reset {
				t.Fatalf("not reset: %v", err)
			}
		}
	})
	h := newHarness(t, func(h *harness) { h.cfg.ResponseTimeout = 300 * time.Millisecond })
	a := h.sandbox("a", "uid-a", "vetha")
	h.tun.Add(a)
	h.waitCert(a)
	for _, port := range []int{tunneltest.PortDeny, tunneltest.PortUnavailable, tunneltest.PortSilent} {
		t.Run(fmt.Sprint(port), func(t *testing.T) {
			dst := fmt.Sprintf("192.0.2.41:%d", port)
			if reset, err := isReset(h.dial(a, dst)); !reset {
				t.Fatalf("not reset: %v", err)
			}
			h.record(dst)
		})
	}
	t.Run("rst-stream", func(t *testing.T) {
		c := h.dial(a, fmt.Sprintf("192.0.2.42:%d", tunneltest.PortReset))
		if got := readLine(t, c); got != "RESET" {
			t.Fatalf("got %q", got)
		}
		if reset, err := isReset(c); !reset {
			t.Fatalf("RST_STREAM not a reset: %v", err)
		}
	})
	t.Run("end-stream-is-half-close", func(t *testing.T) {
		c := h.dial(a, fmt.Sprintf("192.0.2.43:%d", tunneltest.PortClose))
		r := bufio.NewReader(c)
		if l, err := r.ReadString('\n'); err != nil || l != "CLOSE\n" {
			t.Fatalf("got %q %v", l, err)
		}
		if _, err := r.ReadByte(); err != io.EOF {
			t.Fatalf("END_STREAM: %v, want EOF", err)
		}
	})
	t.Run("guest-reset-is-rst-stream", func(t *testing.T) {
		dst := fmt.Sprintf("192.0.2.44:%d", tunneltest.PortEcho)
		c := h.dial(a, dst)
		echo(t, c, "x")
		resetTCP(c)
		eventually(t, "gateway stream reset", func() bool {
			e := h.gw.End(dst)
			return e != "" && e != "eof"
		})
		t.Logf("gateway saw: %s", h.gw.End(dst))
	})
	t.Run("guest-fin-is-end-stream", func(t *testing.T) {
		dst := fmt.Sprintf("192.0.2.45:%d", tunneltest.PortEcho)
		c := h.dial(a, dst)
		echo(t, c, "x")
		_ = c.CloseWrite()
		eventually(t, "gateway END_STREAM", func() bool { return h.gw.End(dst) == "eof" })
		if reset, err := isReset(c); reset || err != nil {
			t.Fatalf("after FIN: reset=%v %v", reset, err)
		}
	})
}

func TestGatewayIdentityAndALPN(t *testing.T) {
	t.Run("wrong SPIFFE ID", func(t *testing.T) {
		h := newHarness(t, func(h *harness) {
			cert, err := h.compCA.ComponentCert(spiffeid.MustComponent(td, "boxe-system", "boxe-identity"))
			if err != nil {
				t.Fatal(err)
			}
			h.gw.Certificate = func() *tls.Certificate { return cert }
		})
		a := h.sandbox("a", "uid-a", "vetha")
		h.tun.Add(a)
		h.waitCert(a)
		if reset, _ := isReset(h.dial(a, "192.0.2.50:443")); !reset {
			t.Fatal("not reset")
		}
		if len(h.gw.Records()) != 0 {
			t.Fatal("CONNECT sent to a gateway with the wrong identity")
		}
	})
	t.Run("no h2", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		h := newHarness(t, func(h *harness) { h.gwAddr = ln.Addr().String() })
		cfg := h.gw.TLSConfig()
		cfg.NextProtos = []string{"http/1.1"}
		cfg.VerifyConnection = nil
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() { tc := tls.Server(c, cfg); _ = tc.Handshake(); time.Sleep(time.Second); _ = tc.Close() }()
			}
		}()
		a := h.sandbox("a", "uid-a", "vetha")
		h.tun.Add(a)
		h.waitCert(a)
		if reset, _ := isReset(h.dial(a, "192.0.2.51:443")); !reset {
			t.Fatal("not reset")
		}
	})
}

func TestCertificateChecks(t *testing.T) {
	cases := map[string]func(h *harness, resp *identityv1.MintSandboxCertificateResponse){
		"identity differs from the certificate": func(_ *harness, r *identityv1.MintSandboxCertificateResponse) {
			r.Identity.SandboxUid = "other"
		},
		"validity differs": func(_ *harness, r *identityv1.MintSandboxCertificateResponse) {
			r.NotAfter.Seconds += 3600
		},
		"another key": func(h *harness, r *identityv1.MintSandboxCertificateResponse) {
			other, _ := tunneltest.NewCA("k")
			leaf, _ := x509.ParseCertificate(r.CertificateChain[0])
			id, _ := sandboxcert.FromCertificate(leaf)
			resp, _ := h.issuer.Sign(id, &other.Key.PublicKey)
			r.CertificateChain = resp.CertificateChain
			r.NotBefore, r.NotAfter = resp.NotBefore, resp.NotAfter
		},
		"another CA":  func(*harness, *identityv1.MintSandboxCertificateResponse) {},
		"empty chain": func(_ *harness, r *identityv1.MintSandboxCertificateResponse) { r.CertificateChain = nil },
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.issuer.Tamper = func(r *identityv1.MintSandboxCertificateResponse) { tamper(h, r) }
			if name == "another CA" {
				other, _ := tunneltest.NewCA("other")
				h.tun.cfg.SandboxRoots = other.Pool
			}
			a := h.sandbox("a", "uid-a", "vetha")
			h.tun.Add(a)
			eventually(t, "two attempts", func() bool { return h.issuer.Calls("uid-a") >= 2 })
			if reset, _ := isReset(h.dial(a, "192.0.2.60:443")); !reset {
				t.Fatal("a refused certificate was used")
			}
		})
	}
	t.Run("certificate for another pod", func(t *testing.T) {
		h := newHarness(t)
		a := h.sandbox("a", "uid-a", "vetha")
		// The identity service answers for a with b's identity (same name,
		// other Sandbox UID): the client refuses it.
		stale := identityOf(a)
		stale.SandboxUID = "sbx-recreated"
		h.issuer.SetPod(stale)
		h.tun.Add(a)
		eventually(t, "two attempts", func() bool { return h.issuer.Calls("uid-a") >= 2 })
		if reset, _ := isReset(h.dial(a, "192.0.2.61:443")); !reset {
			t.Fatal("certificate for another Sandbox was used")
		}
	})
}

func TestClassify(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want outcome
	}{
		{tunneltest.Refusal(codes.InvalidArgument, identityv1.FailureReason_CSR_INVALID), clientBug},
		{tunneltest.Refusal(codes.Unauthenticated, identityv1.FailureReason_CALLER_IDENTITY_MISSING), retryBackoff},
		{tunneltest.Refusal(codes.PermissionDenied, identityv1.FailureReason_CALLER_NOT_NODE_AGENT), retryBackoff},
		{tunneltest.Refusal(codes.PermissionDenied, identityv1.FailureReason_POD_NOT_ON_CALLER_NODE), final},
		{tunneltest.Refusal(codes.PermissionDenied, identityv1.FailureReason_RUNTIME_CLASS_NOT_ALLOWED), final},
		{tunneltest.Refusal(codes.PermissionDenied, identityv1.FailureReason_SANDBOX_IN_SYSTEM_NAMESPACE), final},
		{tunneltest.Refusal(codes.NotFound, identityv1.FailureReason_POD_NOT_FOUND), final},
		{tunneltest.Refusal(codes.NotFound, identityv1.FailureReason_SANDBOX_NOT_FOUND), final},
		{tunneltest.Refusal(codes.Aborted, identityv1.FailureReason_POD_UID_MISMATCH), final},
		{tunneltest.Refusal(codes.FailedPrecondition, identityv1.FailureReason_BINDING_AMBIGUOUS), waitChange},
		{tunneltest.Refusal(codes.Unavailable, identityv1.FailureReason_DEPENDENCY_UNAVAILABLE), retryBackoff},
		{tunneltest.Refusal(codes.Internal, identityv1.FailureReason_SIGNING_FAILED), retryBackoff},
		{context.DeadlineExceeded, retryBackoff},
		{&mismatchError{errors.New("x")}, retryBackoff},
	} {
		if got, _, _ := classify(tc.err); got != tc.want {
			t.Errorf("%v: %v, want %v", tc.err, got, tc.want)
		}
	}
}
