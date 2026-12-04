package personauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/samueltorres/boxe/internal/ingresspolicy"
)

// Names the gateway owns on every ingress hostname.
const (
	// SessionCookie is the gateway's session cookie: one per hostname,
	// host-only (no Domain attribute, which the __Host- prefix makes the
	// browser enforce, D39), Secure, HttpOnly, SameSite=Lax, Path=/.
	SessionCookie = "__Host-boxe-session"
	// LoginCookie binds a login started on a hostname to the browser that
	// started it (login CSRF): its value's hash is in the sealed state and
	// the ticket, and the ticket is accepted only with it.
	LoginCookie = "__Host-boxe-login"
	// CallbackPath is the redirect URI's path on the login host.
	CallbackPath = "/callback"
	// LandingPath is where the login host sends the browser back on the
	// Sandbox hostname to set that hostname's session cookie. The gateway
	// answers it on every ingress hostname; a Guest never sees it.
	LandingPath = "/.boxe/oidc/session"
)

// Lifetimes.
const (
	// DefaultSessionTTL bounds a session cookie; it is also never longer
	// than the ID token it came from.
	//
	// DECISION(P4.5): 30 minutes by default. Groups and the username are
	// read at login, so a session is as stale as its age; short sessions
	// keep a removed group from opening a port for long, at the cost of a
	// redirect through the issuer (usually silent with its own session).
	DefaultSessionTTL = 30 * time.Minute
	stateTTL          = 10 * time.Minute
	ticketTTL         = 60 * time.Second
	// maxCookie keeps a session cookie under every browser's 4096-byte
	// limit for name, value and attributes.
	maxCookie = 3800
	// exchangeTimeout keeps a code exchange or a key fetch inside the
	// ext_proc's 2 s message timeout, so the gateway answers itself.
	exchangeTimeout = 1500 * time.Millisecond
)

// Errors, mapped by the gateway to its reasons.
var (
	// ErrUnavailable: the issuer's discovery document was never loaded.
	ErrUnavailable = errors.New("the OIDC issuer is not loaded")
	// ErrTokenInvalid: a bearer token that does not verify.
	ErrTokenInvalid = errors.New("bearer token invalid")
	// ErrTokenExpired: a bearer token past exp.
	ErrTokenExpired = errors.New("bearer token expired")
	// ErrTokenAudience: a bearer token for no configured audience.
	ErrTokenAudience = errors.New("bearer token for another audience")
	// ErrSessionInvalid: a session cookie that does not open for this
	// hostname (another hostname's, forged, or from another key).
	ErrSessionInvalid = errors.New("session cookie invalid")
	// ErrSessionExpired: a session cookie past its lifetime.
	ErrSessionExpired = errors.New("session cookie expired")
	// ErrLoginFailed: the callback or landing step refused.
	ErrLoginFailed = errors.New("login failed")
)

// Config configures the Authenticator.
type Config struct {
	// Issuer is the one OIDC issuer (D2): the API server's for the same
	// People.
	Issuer string
	// ClientID (and ClientSecret, empty for a public client) is the
	// gateway's client at the issuer, for the browser flow. An ID token
	// from the login must name ClientID in aud.
	ClientID, ClientSecret string
	// Audiences are what a bearer token's aud must contain one of (default
	// ClientID).
	Audiences []string
	// Scopes requested at login (openid is always included).
	Scopes  []string
	Mapping Mapping
	// LoginHost is the hostname of the redirect URI
	// https://<LoginHost>/callback, the one URI registered at the issuer.
	//
	// DECISION(P4.5): one redirect URI on a login host under the ingress
	// domain (default login.<domain>, one label, so never a Sandbox
	// hostname), and a 60-second ticket sealed for the Sandbox hostname
	// carries the session back to it, where its own cookie is set. Options:
	// a redirect URI per Sandbox hostname (no issuer accepts unbounded
	// redirect URIs without wildcards, which would let any hostname under
	// the domain receive codes); a cookie scoped to the domain (rejected:
	// D39, one Sandbox's pages would get every Sandbox's session).
	LoginHost string
	// SessionTTL bounds a session cookie (default DefaultSessionTTL).
	SessionTTL time.Duration
	// Key is the 32-byte key that seals state, tickets and session
	// cookies, shared by every replica and held by boxe-ingress only.
	// OpenKeys are further keys values are opened with but never sealed
	// with (a key being rotated in, or out). SetKeys replaces both.
	Key      []byte
	OpenKeys [][]byte
	// HTTPClient reaches the issuer (its CA configured).
	HTTPClient *http.Client
	Now        func() time.Time
	Log        *slog.Logger
}

// Authenticator authenticates People and runs the browser login. Safe for
// concurrent use.
type Authenticator struct {
	cfg    Config
	sealer atomic.Pointer[Sealer]

	mu       sync.RWMutex
	provider *oidc.Provider
}

// New checks cfg and makes an Authenticator; Run loads the issuer.
func New(cfg Config) (*Authenticator, error) {
	switch {
	case !strings.HasPrefix(cfg.Issuer, "https://"):
		return nil, errors.New("the OIDC issuer must be an https URL")
	case cfg.ClientID == "":
		return nil, errors.New("the OIDC client ID is required")
	case cfg.LoginHost == "":
		return nil, errors.New("the login host is required")
	}
	if err := cfg.Mapping.Validate(); err != nil {
		return nil, err
	}
	if len(cfg.Audiences) == 0 {
		cfg.Audiences = []string{cfg.ClientID}
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = DefaultSessionTTL
	}
	if !slices.Contains(cfg.Scopes, oidc.ScopeOpenID) {
		cfg.Scopes = append([]string{oidc.ScopeOpenID}, cfg.Scopes...)
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: exchangeTimeout}
	}
	a := &Authenticator{cfg: cfg}
	if err := a.SetKeys(cfg.Key, cfg.OpenKeys...); err != nil {
		return nil, err
	}
	return a, nil
}

// SetKeys makes key the sealing key and others keys values are also opened
// with, for every request from now on. On an error the keys in use stay.
func (a *Authenticator) SetKeys(key []byte, others ...[]byte) error {
	s, err := NewSealer(key, others...)
	if err != nil {
		return err
	}
	a.sealer.Store(s)
	return nil
}

func (a *Authenticator) now() time.Time {
	if a.cfg.Now != nil {
		return a.cfg.Now()
	}
	return time.Now()
}

// LoginHost is the login host.
func (a *Authenticator) LoginHost() string { return a.cfg.LoginHost }

// Load fetches the issuer's discovery document once.
func (a *Authenticator) Load(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, a.cfg.HTTPClient), 10*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(ctx, a.cfg.Issuer)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.provider = p
	a.mu.Unlock()
	return nil
}

// Run loads the issuer, retrying every 5 s until it succeeds. Until then
// every Person is refused (ErrUnavailable).
func (a *Authenticator) Run(ctx context.Context) {
	for {
		err := a.Load(ctx)
		if err == nil {
			if a.cfg.Log != nil {
				a.cfg.Log.Info("OIDC issuer loaded", "issuer", a.cfg.Issuer)
			}
			return
		}
		if a.cfg.Log != nil {
			a.cfg.Log.Warn("loading the OIDC issuer", "issuer", a.cfg.Issuer, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// Ready reports whether the issuer is loaded.
func (a *Authenticator) Ready() bool { return a.loaded() != nil }

func (a *Authenticator) loaded() *oidc.Provider {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.provider
}

func (a *Authenticator) verifier(p *oidc.Provider, clientID string) *oidc.IDTokenVerifier {
	c := &oidc.Config{ClientID: clientID, SkipClientIDCheck: clientID == "", Now: a.now}
	return p.Verifier(c)
}

// verify checks a JWT from the issuer: signature against its keys, iss,
// exp and nbf, and aud containing clientID (or, with clientID empty, one of
// the configured audiences).
func (a *Authenticator) verify(ctx context.Context, raw, clientID string) (*oidc.IDToken, map[string]any, error) {
	p := a.loaded()
	if p == nil {
		return nil, nil, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, exchangeTimeout)
	defer cancel()
	tok, err := a.verifier(p, clientID).Verify(ctx, raw)
	if err != nil {
		var exp *oidc.TokenExpiredError
		if errors.As(err, &exp) {
			return nil, nil, fmt.Errorf("%w: %v", ErrTokenExpired, err)
		}
		if clientID != "" && strings.Contains(err.Error(), "expected audience") {
			return nil, nil, fmt.Errorf("%w: %v", ErrTokenAudience, err)
		}
		return nil, nil, fmt.Errorf("%w: %v", ErrTokenInvalid, err)
	}
	if clientID == "" && !slices.ContainsFunc(tok.Audience, func(s string) bool { return slices.Contains(a.cfg.Audiences, s) }) {
		return nil, nil, fmt.Errorf("%w: aud %q", ErrTokenAudience, tok.Audience)
	}
	var claims map[string]any
	if err := tok.Claims(&claims); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrTokenInvalid, err)
	}
	return tok, claims, nil
}

// Bearer authenticates a CLI's bearer token: an ID token or a JWT access
// token from the issuer whose aud contains a configured audience.
func (a *Authenticator) Bearer(ctx context.Context, raw string) (*ingresspolicy.Person, error) {
	_, claims, err := a.verify(ctx, raw, "")
	if err != nil {
		return nil, err
	}
	p := a.cfg.Mapping.Derive(claims)
	if p.Issuer == "" || p.Subject == "" {
		return nil, fmt.Errorf("%w: no iss or sub", ErrTokenInvalid)
	}
	return &p, nil
}

// Reply is a response the gateway answers itself.
type Reply struct {
	Status  int
	Headers [][2]string
}

func (r *Reply) add(k, v string) { r.Headers = append(r.Headers, [2]string{k, v}) }

// Header returns the first value of a header, for tests.
func (r Reply) Header(name string) []string {
	var out []string
	for _, h := range r.Headers {
		if strings.EqualFold(h[0], name) {
			out = append(out, h[1])
		}
	}
	return out
}

// cookie formats a Set-Cookie value with the attributes every gateway
// cookie has: host-only (never a Domain attribute: D39, since
// x.direct.<ns>.<domain> sits under <ns>.<domain>), Path=/, Secure,
// HttpOnly, SameSite=Lax. maxAge 0 deletes it.
func cookie(name, value string, maxAge time.Duration) string {
	return name + "=" + value + "; Path=/; Max-Age=" + strconv.Itoa(int(maxAge/time.Second)) + "; Secure; HttpOnly; SameSite=Lax"
}

type loginState struct {
	Host     string `json:"h"`
	Return   string `json:"r"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Bind     string `json:"b"`
	Exp      int64  `json:"e"`
}

type session struct {
	Host   string               `json:"h"`
	Exp    int64                `json:"e"`
	Iat    int64                `json:"i"`
	Person ingresspolicy.Person `json:"p"`
}

type ticket struct {
	Host    string  `json:"h"`
	Return  string  `json:"r"`
	Bind    string  `json:"b"`
	Exp     int64   `json:"e"`
	Session session `json:"s"`
}

func random() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// safeReturn keeps the return path a path on the same hostname.
func safeReturn(p string) string {
	if !strings.HasPrefix(p, "/") || len(p) > 2048 || strings.ContainsAny(p, "\r\n\\") ||
		strings.HasPrefix(p, LandingPath) {
		return "/"
	}
	return p
}

func (a *Authenticator) oauth2(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{ClientID: a.cfg.ClientID, ClientSecret: a.cfg.ClientSecret, Endpoint: p.Endpoint(),
		RedirectURL: "https://" + a.cfg.LoginHost + CallbackPath, Scopes: a.cfg.Scopes}
}

// Login starts a browser login for a request to host with path (and
// query) returnPath: a fresh nonce, PKCE verifier (S256) and login binding,
// sealed into the state; the binding also as LoginCookie on host. The
// answer is a redirect to the issuer's authorization endpoint.
func (a *Authenticator) Login(host, returnPath string) (Reply, error) {
	p := a.loaded()
	if p == nil {
		return Reply{}, ErrUnavailable
	}
	nonce, err := random()
	if err != nil {
		return Reply{}, err
	}
	verifier := oauth2.GenerateVerifier()
	bind, err := random()
	if err != nil {
		return Reply{}, err
	}
	st := loginState{Host: host, Return: safeReturn(returnPath), Nonce: nonce, Verifier: verifier, Bind: hash(bind),
		Exp: a.now().Add(stateTTL).Unix()}
	state, err := a.sealer.Load().Seal("state", a.cfg.LoginHost, st)
	if err != nil {
		return Reply{}, err
	}
	u := a.oauth2(p).AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	r := Reply{Status: http.StatusFound}
	r.add("location", u)
	r.add("set-cookie", cookie(LoginCookie, bind, stateTTL))
	r.add("cache-control", "no-store")
	return r, nil
}

// Callback completes a login on the login host: the state opens and is
// fresh, the code is exchanged with the PKCE verifier, the ID token
// verifies for ClientID and carries the state's nonce. The answer is a
// redirect to LandingPath on the hostname the login started on, with a
// ticket sealed for that hostname only.
func (a *Authenticator) Callback(ctx context.Context, q url.Values) (Reply, *ingresspolicy.Person, error) {
	p := a.loaded()
	if p == nil {
		return Reply{}, nil, ErrUnavailable
	}
	if e := q.Get("error"); e != "" {
		return Reply{}, nil, fmt.Errorf("%w: the issuer answered %q", ErrLoginFailed, e)
	}
	var st loginState
	if err := a.sealer.Load().Open("state", a.cfg.LoginHost, q.Get("state"), &st); err != nil {
		return Reply{}, nil, fmt.Errorf("%w: state: %v", ErrLoginFailed, err)
	}
	now := a.now()
	if now.Unix() >= st.Exp {
		return Reply{}, nil, fmt.Errorf("%w: state expired", ErrLoginFailed)
	}
	code := q.Get("code")
	if code == "" {
		return Reply{}, nil, fmt.Errorf("%w: no code", ErrLoginFailed)
	}
	ctx, cancel := context.WithTimeout(context.WithValue(ctx, oauth2.HTTPClient, a.cfg.HTTPClient), exchangeTimeout)
	defer cancel()
	tok, err := a.oauth2(p).Exchange(ctx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return Reply{}, nil, fmt.Errorf("%w: code exchange: %v", ErrLoginFailed, err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return Reply{}, nil, fmt.Errorf("%w: no id_token", ErrLoginFailed)
	}
	idt, claims, err := a.verify(ctx, raw, a.cfg.ClientID)
	if err != nil {
		return Reply{}, nil, fmt.Errorf("%w: id_token: %v", ErrLoginFailed, err)
	}
	if idt.Nonce == "" || idt.Nonce != st.Nonce {
		return Reply{}, nil, fmt.Errorf("%w: nonce mismatch", ErrLoginFailed)
	}
	person := a.cfg.Mapping.Derive(claims)
	if person.Issuer == "" || person.Subject == "" {
		return Reply{}, nil, fmt.Errorf("%w: no iss or sub", ErrLoginFailed)
	}
	exp := now.Add(a.cfg.SessionTTL)
	if idt.Expiry.Before(exp) {
		exp = idt.Expiry
	}
	t := ticket{Host: st.Host, Return: st.Return, Bind: st.Bind, Exp: now.Add(ticketTTL).Unix(),
		Session: session{Host: st.Host, Exp: exp.Unix(), Iat: now.Unix(), Person: person}}
	sealed, err := a.sealer.Load().Seal("ticket", st.Host, t)
	if err != nil {
		return Reply{}, nil, err
	}
	r := Reply{Status: http.StatusFound}
	r.add("location", "https://"+st.Host+LandingPath+"?ticket="+url.QueryEscape(sealed))
	r.add("cache-control", "no-store")
	return r, &person, nil
}

// Landing sets the session cookie on the hostname a login started on: the
// ticket opens for this hostname only, is fresh, and the browser holds the
// login binding the login started with. The answer sets SessionCookie and
// redirects to the path the login started from.
//
// DECISION(P4.5): every answer of the gateway sets at most one cookie:
// Envoy keeps only the last Set-Cookie of an ext_proc immediate response
// (seen on kind with Envoy v1.39.5), so the login cookie is not deleted
// here; it lapses after 10 minutes, binds nothing once its ticket is used,
// and is never forwarded.
func (a *Authenticator) Landing(host string, q url.Values, loginCookie string) (Reply, *ingresspolicy.Person, error) {
	var t ticket
	if err := a.sealer.Load().Open("ticket", host, q.Get("ticket"), &t); err != nil {
		return Reply{}, nil, fmt.Errorf("%w: ticket: %v", ErrLoginFailed, err)
	}
	now := a.now()
	switch {
	case t.Host != host || t.Session.Host != host:
		return Reply{}, nil, fmt.Errorf("%w: ticket for another hostname", ErrLoginFailed)
	case now.Unix() >= t.Exp:
		return Reply{}, nil, fmt.Errorf("%w: ticket expired", ErrLoginFailed)
	case loginCookie == "" || hash(loginCookie) != t.Bind:
		return Reply{}, nil, fmt.Errorf("%w: the login was started by another browser", ErrLoginFailed)
	}
	value, err := a.sealer.Load().Seal("session", host, t.Session)
	if err != nil {
		return Reply{}, nil, err
	}
	if len(SessionCookie)+len(value) > maxCookie {
		return Reply{}, nil, fmt.Errorf("%w: session too large for a cookie (%d bytes)", ErrLoginFailed, len(value))
	}
	ttl := time.Unix(t.Session.Exp, 0).Sub(now)
	r := Reply{Status: http.StatusFound}
	r.add("location", "https://"+host+safeReturn(t.Return))
	r.add("set-cookie", cookie(SessionCookie, value, ttl))
	r.add("cache-control", "no-store")
	return r, &t.Session.Person, nil
}

// Session authenticates a session cookie on host: it opens only for the
// hostname it was issued for, and only before its expiry.
func (a *Authenticator) Session(host, value string) (*ingresspolicy.Person, error) {
	var s session
	if err := a.sealer.Load().Open("session", host, value, &s); err != nil {
		return nil, ErrSessionInvalid
	}
	if s.Host != host {
		return nil, ErrSessionInvalid
	}
	if a.now().Unix() >= s.Exp {
		return nil, ErrSessionExpired
	}
	return &s.Person, nil
}

// Cookies splits the request's Cookie headers into the values of the
// gateway's own cookies (by exact name) and the rest, re-joined in order.
// found reports whether any gateway cookie was present; the Cookie header
// is then rewritten to rest (removed when empty) before forwarding, and
// left byte for byte otherwise.
func Cookies(headers []string) (session, login []string, rest string, found bool) {
	var keep []string
	for _, h := range headers {
		for _, part := range strings.Split(h, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name, value, _ := strings.Cut(part, "=")
			switch name {
			case SessionCookie:
				session, found = append(session, value), true
			case LoginCookie:
				login, found = append(login, value), true
			default:
				keep = append(keep, part)
			}
		}
	}
	return session, login, strings.Join(keep, "; "), found
}
