package identity

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Token-side components whose state TokenHealth reports, the values of the
// component label of boxe_identity_token_ready.
const (
	TokenComponentKeyPool           = "key_pool"
	TokenComponentIssuerCertificate = "issuer_certificate"
)

// TokenHealth makes the token side's degraded state visible without gating
// /readyz on it (a token-side fault must not take certificate issuance
// out of the Service). Check sets gauge boxe_identity_token_ready{component}
// to 1 while the token key pool (component key_pool) is loaded and has a
// usable active key, or the issuer serving certificate (component
// issuer_certificate) is loaded and unexpired, 0 otherwise, and logs an error for a degraded component at most once per
// LogInterval, plus one info line when it recovers.
type TokenHealth struct {
	keys       TokenKeySource
	issuerCert IssuerCertificate
	gauge      *prometheus.GaugeVec
	log        *slog.Logger
	now        func() time.Time

	// LogInterval is the least time between two error lines for one
	// degraded component.
	LogInterval time.Duration

	mu      sync.Mutex
	ready   map[string]bool
	lastLog map[string]time.Time
}

// IssuerCertificate reports why the issuer serving certificate cannot
// serve, or "" when it can.
type IssuerCertificate interface {
	Problem() string
}

// NewTokenHealth returns a TokenHealth over keys and issuerCert, registering
// its gauge with reg. Both gauges start at 0.
func NewTokenHealth(keys TokenKeySource, issuerCert IssuerCertificate, reg prometheus.Registerer, log *slog.Logger) (*TokenHealth, error) {
	g := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "boxe_identity_token_ready",
		Help: "1 while the token-side component (key_pool: token signing key pool; issuer_certificate: issuer serving certificate) is loaded and usable, else 0. Not part of /readyz.",
	}, []string{"component"})
	if err := reg.Register(g); err != nil {
		return nil, err
	}
	for _, c := range []string{TokenComponentKeyPool, TokenComponentIssuerCertificate} {
		g.WithLabelValues(c).Set(0)
	}
	return &TokenHealth{
		keys: keys, issuerCert: issuerCert, gauge: g, log: log, now: time.Now,
		LogInterval: time.Minute,
		ready:       map[string]bool{}, lastLog: map[string]time.Time{},
	}, nil
}

// Check evaluates both components once, updating the gauge and logging.
func (h *TokenHealth) Check() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.observe(TokenComponentKeyPool, "token key pool unusable: MintSandboxToken and the issuer documents are refused (/readyz is unaffected)", h.keyPoolProblem())
	h.observe(TokenComponentIssuerCertificate, "issuer serving certificate unusable: the issuer fails every TLS handshake (/readyz is unaffected)", h.issuerCertProblem())
}

// Run calls Check every interval until ctx is done. The first check is one
// interval after the start, so that the Secret informers have synced and a
// healthy start logs no error.
func (h *TokenHealth) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			h.Check()
		}
	}
}

func (h *TokenHealth) keyPoolProblem() string {
	if h.keys == nil {
		return "not configured"
	}
	p := h.keys.Current()
	if p == nil {
		return "not loaded"
	}
	if _, err := p.ActiveKey(); err != nil {
		return err.Error()
	}
	return ""
}

func (h *TokenHealth) issuerCertProblem() string {
	if h.issuerCert == nil {
		return "not configured"
	}
	return h.issuerCert.Problem()
}

// observe records component's state; problem is empty when it is usable.
func (h *TokenHealth) observe(component, msg, problem string) {
	now := h.now()
	if problem == "" {
		h.gauge.WithLabelValues(component).Set(1)
		if !h.ready[component] {
			h.ready[component] = true
			delete(h.lastLog, component)
			h.log.Info("token-side component usable", "component", component)
		}
		return
	}
	h.gauge.WithLabelValues(component).Set(0)
	wasReady := h.ready[component]
	h.ready[component] = false
	if last, ok := h.lastLog[component]; ok && !wasReady && now.Sub(last) < h.LogInterval {
		return
	}
	h.lastLog[component] = now
	h.log.Error(msg, "component", component, "problem", problem)
}
