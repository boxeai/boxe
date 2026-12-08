package tunneltest

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/boxeai/boxe/internal/h2conn"
	"github.com/boxeai/boxe/internal/sandboxcert"
)

// Gateway destination ports with a special behaviour. Any other port gets a
// 200, the line "SPIKE origdst=<authority>" (what
// hack/enforce-spike/guest_test.py expects), and the stream ends when the
// Guest's side does.
const (
	// PortEcho: 200, then every byte received is sent back; the stream ends
	// when the Guest's side does.
	PortEcho = 7
	// PortClose: 200, "CLOSE\n", then END_STREAM at once while the Guest's
	// side is still open (a half-close towards the Guest).
	PortClose = 4445
	// PortReset: 200, "RESET\n", then RST_STREAM.
	PortReset = 4444
	// PortDeny: 403 with boxe-deny-reason: no_egress_policy.
	PortDeny = 4403
	// PortUnavailable: 503 with no reason (as Envoy without its ext_proc).
	PortUnavailable = 4503
	// PortSilent: no response at all (the Tunnel's response timeout).
	PortSilent = 4408
)

// Record is one CONNECT the gateway received.
type Record struct {
	Time       time.Time            `json:"time"`
	Conn       string               `json:"conn"` // the TLS connection's remote address
	Method     string               `json:"method"`
	Proto      string               `json:"proto"`
	ALPN       string               `json:"alpn"`
	Authority  string               `json:"authority"`
	Headers    []string             `json:"headers,omitempty"` // names of every non-pseudo header
	SPIFFEID   string               `json:"spiffe_id,omitempty"`
	Identity   sandboxcert.Identity `json:"identity"`
	Serial     string               `json:"serial,omitempty"`
	CertSHA256 string               `json:"cert_sha256,omitempty"`
	Status     int                  `json:"status"`
	Reason     string               `json:"reason,omitempty"`
}

// Gateway is a test egress gateway. It must be served with TLSConfig.
type Gateway struct {
	TrustDomain string
	// SandboxRoots is the Sandbox identity trust bundle, the only client CA.
	SandboxRoots func() *x509.CertPool
	// Certificate is the gateway's own (component) certificate.
	Certificate func() *tls.Certificate
	// MaxConcurrentStreams per connection (default 100, as Envoy's).
	MaxConcurrentStreams uint32
	// Refuse, if set, can refuse a CONNECT that passed the checks.
	Refuse func(Record) (status int, reason string)
	// OnRecord, if set, is called for every record (the cluster binary logs
	// them).
	OnRecord func(Record)

	mu      sync.Mutex
	records []Record
	closed  map[string]bool
	ends    map[string]string
}

// End reports how the Guest's side of the stream to authority ended, as the
// echo handler saw it: "eof" for END_STREAM, the read error for a reset, ""
// if it has not ended.
func (g *Gateway) End(authority string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.ends[authority]
}

func (g *Gateway) ended(authority string, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ends == nil {
		g.ends = map[string]string{}
	}
	if err == io.EOF {
		g.ends[authority] = "eof"
	} else {
		g.ends[authority] = err.Error()
	}
}

// TLSConfig is the listener's configuration: TLS 1.3, ALPN h2 only, client
// certificate required and verified with sandboxcert.Verify against the
// Sandbox trust bundle only (a TLS alert otherwise).
func (g *Gateway) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{h2conn.ALPN},
		ClientAuth: tls.RequireAnyClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return g.Certificate(), nil
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.NegotiatedProtocol != h2conn.ALPN {
				return fmt.Errorf("ALPN %q, want h2", cs.NegotiatedProtocol)
			}
			_, err := sandboxcert.Verify(cs.PeerCertificates, g.SandboxRoots(), g.TrustDomain, time.Now())
			return err
		},
	}
}

// Serve serves CONNECTs on ln (a plain TCP listener; TLS is added here)
// until it fails.
func (g *Gateway) Serve(ln net.Listener) error {
	max := g.MaxConcurrentStreams
	if max == 0 {
		max = 100
	}
	h2 := h2conn.NewServer(h2conn.ServerConfig{Handler: g, HTTP2: http.HTTP2Config{MaxConcurrentStreams: int(max)}})
	defer h2.Close()
	tl := tls.NewListener(ln, g.TLSConfig())
	for {
		c, err := tl.Accept()
		if err != nil {
			return err
		}
		go func() {
			tc := c.(*tls.Conn)
			defer g.markClosed(tc.RemoteAddr().String())
			if err := tc.Handshake(); err != nil {
				_ = tc.Close()
				return
			}
			h2.ServeConn(tc)
		}()
	}
}

func (g *Gateway) markClosed(conn string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed == nil {
		g.closed = map[string]bool{}
	}
	g.closed[conn] = true
}

// Closed reports whether the TLS connection with this remote address ended.
func (g *Gateway) Closed(conn string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.closed[conn]
}

// Records returns every CONNECT received so far.
func (g *Gateway) Records() []Record {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.records)
}

func (g *Gateway) record(r Record) {
	g.mu.Lock()
	g.records = append(g.records, r)
	g.mu.Unlock()
	if g.OnRecord != nil {
		g.OnRecord(r)
	}
}

// ServeHTTP handles one stream, checking it in the contract's order (the
// steps a test gateway can check without the cluster: request shape and
// certificate).
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rec := Record{Time: time.Now().UTC(), Conn: r.RemoteAddr, Method: r.Method, Proto: r.Proto, Authority: r.Host}
	if r.TLS != nil {
		rec.ALPN = r.TLS.NegotiatedProtocol
	}
	for k := range r.Header {
		rec.Headers = append(rec.Headers, k)
	}
	sort.Strings(rec.Headers)
	refuse := func(code int, reason string) {
		rec.Status, rec.Reason = code, reason
		g.record(rec)
		if reason != "" {
			w.Header().Set("boxe-deny-reason", reason)
		}
		w.WriteHeader(code)
	}
	// Step 2: the request.
	ap, err := netip.ParseAddrPort(r.Host)
	if r.Method != http.MethodConnect || r.ProtoMajor != 2 || r.Header.Get(":protocol") != "" ||
		err != nil || !ap.Addr().Is4() || ap.Port() == 0 || ap.String() != r.Host {
		refuse(http.StatusBadRequest, "connect_malformed")
		return
	}
	// Step 3: the certificate, at the time of this CONNECT.
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		refuse(http.StatusForbidden, "certificate_invalid")
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	rec.CertSHA256, rec.Serial = hex.EncodeToString(sum[:]), leaf.SerialNumber.Text(16)
	v, err := sandboxcert.Verify(r.TLS.PeerCertificates, g.SandboxRoots(), g.TrustDomain, time.Now())
	if err != nil {
		refuse(http.StatusForbidden, "certificate_invalid")
		return
	}
	rec.SPIFFEID, rec.Identity = v.SPIFFEID.String(), v.Identity
	if g.Refuse != nil {
		if code, reason := g.Refuse(rec); code != 0 {
			refuse(code, reason)
			return
		}
	}
	switch ap.Port() {
	case PortDeny:
		refuse(http.StatusForbidden, "no_egress_policy")
		return
	case PortUnavailable:
		refuse(http.StatusServiceUnavailable, "")
		return
	case PortSilent:
		rec.Status = 0
		g.record(rec)
		<-r.Context().Done()
		return
	}
	rec.Status = http.StatusOK
	g.record(rec)
	fl := w.(http.Flusher)
	w.WriteHeader(http.StatusOK)
	fl.Flush()
	switch ap.Port() {
	case PortEcho:
		buf := make([]byte, 32<<10)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					return
				}
				fl.Flush()
			}
			if err != nil {
				g.ended(r.Host, err)
				return
			}
		}
	case PortClose:
		_, _ = io.WriteString(w, "CLOSE\n")
		return
	case PortReset:
		_, _ = io.WriteString(w, "RESET\n")
		fl.Flush()
		panic(http.ErrAbortHandler)
	default:
		_, _ = fmt.Fprintf(w, "SPIKE origdst=%s\n", r.Host)
		fl.Flush()
		_, _ = io.Copy(io.Discard, r.Body)
	}
}
