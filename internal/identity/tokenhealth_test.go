package identity

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// fakeIssuerCert is an IssuerCertificate a test sets.
type fakeIssuerCert struct{ problem atomic.Pointer[string] }

func (f *fakeIssuerCert) Problem() string {
	if p := f.problem.Load(); p != nil {
		return *p
	}
	return "not loaded"
}

func (f *fakeIssuerCert) set(p string) { f.problem.Store(&p) }

type healthFixture struct {
	h    *TokenHealth
	reg  *prometheus.Registry
	keys *tokenKeys
	cert *fakeIssuerCert
	logs *bytes.Buffer
	now  time.Time
}

func newHealthFixture(t *testing.T) *healthFixture {
	t.Helper()
	f := &healthFixture{reg: prometheus.NewRegistry(), keys: &tokenKeys{}, cert: &fakeIssuerCert{}, logs: &bytes.Buffer{}, now: time.Unix(1_800_000_000, 0)}
	h, err := NewTokenHealth(f.keys, f.cert, f.reg, slog.New(slog.NewJSONHandler(f.logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	h.now = func() time.Time { return f.now }
	f.h = h
	return f
}

func (f *healthFixture) gauge(t *testing.T, component string) float64 {
	t.Helper()
	return testutil.ToFloat64(f.h.gauge.WithLabelValues(component))
}

// lines returns the log lines written since the last call, as level, msg
// and component, and clears the buffer.
func (f *healthFixture) lines(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(f.logs.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("log line %q: %v", l, err)
		}
		out = append(out, m["level"].(string)+" "+m["component"].(string))
	}
	f.logs.Reset()
	return out
}

func wantLines(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("log lines %q, want %q", got, want)
	}
}

func TestTokenHealthTransitions(t *testing.T) {
	f := newHealthFixture(t)

	// Nothing loaded: both 0, one error each.
	f.h.Check()
	for _, c := range []string{TokenComponentKeyPool, TokenComponentIssuerCertificate} {
		if g := f.gauge(t, c); g != 0 {
			t.Fatalf("%s gauge %v before any pool, want 0", c, g)
		}
	}
	wantLines(t, f.lines(t), "ERROR key_pool", "ERROR issuer_certificate")

	// Still degraded within the interval: no new lines; after it, again.
	f.now = f.now.Add(30 * time.Second)
	f.h.Check()
	wantLines(t, f.lines(t))
	f.now = f.now.Add(31 * time.Second)
	f.h.Check()
	wantLines(t, f.lines(t), "ERROR key_pool", "ERROR issuer_certificate")

	// Degraded to ready: gauge 1, one info line each, then silence.
	nk := newTokenKeys(t, tokenKey(t, 0))
	f.keys.p.Store(nk.Current())
	f.cert.set("")
	f.now = f.now.Add(time.Second)
	f.h.Check()
	for _, c := range []string{TokenComponentKeyPool, TokenComponentIssuerCertificate} {
		if g := f.gauge(t, c); g != 1 {
			t.Fatalf("%s gauge %v with a usable pool, want 1", c, g)
		}
	}
	wantLines(t, f.lines(t), "INFO key_pool", "INFO issuer_certificate")
	f.h.Check()
	wantLines(t, f.lines(t))

	// Ready to degraded: the key pool's active key is gone (unusable) and
	// the issuer serving certificate expires. The error is logged at once, even
	// within a minute of the last one, because the state changed.
	bad := *f.keys.Current()
	bad.Active = "missing"
	f.keys.p.Store(&bad)
	f.cert.set("expired")
	f.now = f.now.Add(time.Second)
	f.h.Check()
	for _, c := range []string{TokenComponentKeyPool, TokenComponentIssuerCertificate} {
		if g := f.gauge(t, c); g != 0 {
			t.Fatalf("%s gauge %v with an unusable pool, want 0", c, g)
		}
	}
	wantLines(t, f.lines(t), "ERROR key_pool", "ERROR issuer_certificate")
	f.now = f.now.Add(59 * time.Second)
	f.h.Check()
	wantLines(t, f.lines(t))

	// The gauge is exposed under its documented name.
	n, err := testutil.GatherAndCount(f.reg, "boxe_identity_token_ready")
	if err != nil || n != 2 {
		t.Fatalf("boxe_identity_token_ready series %d (%v), want 2", n, err)
	}
}

func TestTokenHealthComponentsIndependent(t *testing.T) {
	f := newHealthFixture(t)
	f.cert.set("")
	f.h.Check()
	if f.gauge(t, TokenComponentKeyPool) != 0 || f.gauge(t, TokenComponentIssuerCertificate) != 1 {
		t.Fatalf("gauges key_pool %v issuer_certificate %v, want 0 1", f.gauge(t, TokenComponentKeyPool), f.gauge(t, TokenComponentIssuerCertificate))
	}
	wantLines(t, f.lines(t), "ERROR key_pool", "INFO issuer_certificate")
}
