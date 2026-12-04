package personauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/samueltorres/boxe/internal/ingresspolicy"
	"github.com/samueltorres/boxe/internal/personauth/oidctest"
)

func TestDeriveD2(t *testing.T) {
	email := Mapping{UsernameClaim: "email", UsernamePrefix: "oidc:", GroupsClaim: "groups"}
	sub := Mapping{UsernameClaim: "sub", UsernamePrefix: ""}
	base := func(extra map[string]any) map[string]any {
		c := map[string]any{"iss": "https://idp", "sub": "u-1"}
		for k, v := range extra {
			c[k] = v
		}
		return c
	}
	cases := []struct {
		name     string
		m        Mapping
		claims   map[string]any
		username string
		verified bool
	}{
		{"email verified", email, base(map[string]any{"email": "alice@example.com", "email_verified": true}), "oidc:alice@example.com", true},
		{"email unverified", email, base(map[string]any{"email": "alice@example.com", "email_verified": false}), "", false},
		{"email_verified a string", email, base(map[string]any{"email": "alice@example.com", "email_verified": "true"}), "", false},
		{"email_verified absent", email, base(map[string]any{"email": "alice@example.com"}), "", false},
		{"email_verified absent, issuer declared verified (D6)", Mapping{UsernameClaim: "email", UsernamePrefix: "oidc:", EmailsVerified: true},
			base(map[string]any{"email": "alice@example.com"}), "oidc:alice@example.com", true},
		{"declared verified, but the token says false", Mapping{UsernameClaim: "email", UsernamePrefix: "oidc:", EmailsVerified: true},
			base(map[string]any{"email": "alice@example.com", "email_verified": false}), "", false},
		{"claim missing", email, base(nil), "", false},
		{"claim not a string", Mapping{UsernameClaim: "upn", UsernamePrefix: "x:"}, base(map[string]any{"upn": 42}), "", false},
		{"claim empty", Mapping{UsernameClaim: "upn", UsernamePrefix: "x:"}, base(map[string]any{"upn": ""}), "", false},
		{"sub, explicit empty prefix", sub, base(nil), "u-1", false},
		{"sub mapped into system: never matches", sub, map[string]any{"iss": "https://idp", "sub": "system:masters"}, "", false},
		{"prefix makes system:", Mapping{UsernameClaim: "name", UsernamePrefix: "sys"}, base(map[string]any{"name": "tem:admin"}), "", false},
		{"system:serviceaccount via email", email, base(map[string]any{"email": "x", "email_verified": true}), "oidc:x", true},
		{"prefix is literal", Mapping{UsernameClaim: "sub", UsernamePrefix: "https://idp#"}, base(nil), "https://idp#u-1", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := c.m.Derive(c.claims)
			if p.Username != c.username || p.EmailVerified != c.verified {
				t.Fatalf("username %q verified %v, want %q %v", p.Username, p.EmailVerified, c.username, c.verified)
			}
			if p.Issuer != c.claims["iss"] || p.Subject != c.claims["sub"] {
				t.Fatalf("issuer/subject %q %q", p.Issuer, p.Subject)
			}
		})
	}
	// The email claim is passed through unchanged (D6), verified or not.
	p := email.Derive(base(map[string]any{"email": "Alice@Example.com ", "email_verified": false}))
	if p.Email != "Alice@Example.com " || p.EmailVerified {
		t.Fatalf("email %q verified %v", p.Email, p.EmailVerified)
	}
}

func TestDeriveGroups(t *testing.T) {
	m := Mapping{UsernameClaim: "sub", GroupsClaim: "groups"}
	for _, c := range []struct {
		v    any
		want []string
	}{
		{[]any{"a", "b"}, []string{"a", "b"}},
		{"solo", []string{"solo"}},
		{[]any{"a", 1}, nil},
		{nil, nil},
		{map[string]any{"a": true}, nil},
	} {
		got := m.Derive(map[string]any{"sub": "s", "iss": "i", "groups": c.v}).Groups
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%v: %v want %v", c.v, got, c.want)
		}
	}
	if g := (Mapping{UsernameClaim: "sub"}).Derive(map[string]any{"groups": []any{"a"}}).Groups; g != nil {
		t.Fatalf("no groups claim configured, got %v", g)
	}
}

func TestMappingValidate(t *testing.T) {
	if (Mapping{}).Validate() == nil {
		t.Fatal("an empty username claim must be refused")
	}
	if (Mapping{UsernameClaim: "sub", UsernamePrefix: "system:oidc:"}).Validate() == nil {
		t.Fatal("a system: prefix must be refused")
	}
	if (Mapping{UsernameClaim: "sub"}).Validate() != nil {
		t.Fatal("an explicit empty prefix is valid")
	}
}

func TestSealBinding(t *testing.T) {
	key := make([]byte, KeySize)
	s, _ := NewSealer(key)
	v, err := s.Seal("session", "8080-a.ns.d", map[string]int{"x": 1})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]int
	if err := s.Open("session", "8080-a.ns.d", v, &out); err != nil || out["x"] != 1 {
		t.Fatalf("open: %v %v", err, out)
	}
	if s.Open("session", "8080-b.ns.d", v, &out) == nil {
		t.Fatal("opened for another host")
	}
	if s.Open("ticket", "8080-a.ns.d", v, &out) == nil {
		t.Fatal("opened for another purpose")
	}
	other, _ := NewSealer(append([]byte{1}, key[1:]...))
	if other.Open("session", "8080-a.ns.d", v, &out) == nil {
		t.Fatal("opened with another key")
	}
	b := []byte(v)
	b[len(b)-3] ^= 1
	if s.Open("session", "8080-a.ns.d", string(b), &out) == nil {
		t.Fatal("opened a tampered value")
	}
	if _, err := NewSealer(key[:16]); err == nil {
		t.Fatal("a short key must be refused")
	}
}

func TestCookies(t *testing.T) {
	s, l, rest, found := Cookies([]string{"a=1; __Host-boxe-session=S1", "b=2;__Host-boxe-login=L; c=3", "__host-boxe-session=x"})
	if !found || !reflect.DeepEqual(s, []string{"S1"}) || !reflect.DeepEqual(l, []string{"L"}) || rest != "a=1; b=2; c=3; __host-boxe-session=x" {
		t.Fatalf("%v %v %q %v", s, l, rest, found)
	}
	if _, _, _, found := Cookies([]string{"a=1; b=2"}); found {
		t.Fatal("no gateway cookie")
	}
}

// --- the flow against oidctest -----------------------------------------

const (
	testHost  = "8080-a.research.sandboxes.internal"
	otherHost = "8080-b.research.sandboxes.internal"
	loginHost = "login.sandboxes.internal"
)

type rig struct {
	t     *testing.T
	idp   *oidctest.IdP
	srv   *httptest.Server
	a     *Authenticator
	clock time.Time
}

func (r *rig) now() time.Time { return r.clock }

func newRig(t *testing.T, mut func(*Config)) *rig {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, clock: time.Now()}
	r.srv = httptest.NewUnstartedServer(nil)
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)
	issuer := r.srv.URL
	r.idp = oidctest.New(oidctest.Config{
		Issuer: issuer, ClientID: "boxe", ClientSecret: "s3cret", RedirectURIs: []string{"https://" + loginHost + CallbackPath},
		AccessTokenAudience: "boxe-cli", TokenTTL: time.Hour,
		Users: map[string]oidctest.User{
			"alice": {Password: "pw-a", Claims: map[string]any{"sub": "id-alice", "email": "alice@example.com", "email_verified": true, "groups": []string{"team-a"}}},
			"bob":   {Password: "pw-b", Claims: map[string]any{"sub": "id-bob", "email": "bob@example.com", "email_verified": true, "groups": []string{"team-b"}}},
		},
	}, key)
	r.idp.Now = r.now
	r.srv.Config.Handler = r.idp
	cfg := Config{Issuer: issuer, ClientID: "boxe", ClientSecret: "s3cret", Audiences: []string{"boxe", "boxe-cli"},
		Scopes: []string{"email", "groups"}, LoginHost: loginHost, Key: make([]byte, KeySize),
		Mapping:    Mapping{UsernameClaim: "email", UsernamePrefix: "oidc:", GroupsClaim: "groups"},
		HTTPClient: r.srv.Client(), Now: r.now}
	if mut != nil {
		mut(&cfg)
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.a = a
	return r
}

func setCookie(t *testing.T, r Reply, name string) *http.Cookie {
	t.Helper()
	for _, v := range r.Header("set-cookie") {
		c, err := http.ParseSetCookie(v)
		if err != nil {
			t.Fatalf("set-cookie %q: %v", v, err)
		}
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no %s in %v", name, r.Headers)
	return nil
}

// authorize follows the login redirect to the IdP as user and returns the
// callback's query (code and state).
func (r *rig) authorize(login Reply, user string) url.Values {
	r.t.Helper()
	u, err := url.Parse(login.Header("location")[0])
	if err != nil {
		r.t.Fatal(err)
	}
	q := u.Query()
	q.Set("login_hint", user)
	u.RawQuery = q.Encode()
	c := r.srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Get(u.String())
	if err != nil {
		r.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		r.t.Fatalf("authorize: %s", resp.Status)
	}
	cb, _ := url.Parse(resp.Header.Get("Location"))
	if cb.Host != loginHost || cb.Path != CallbackPath {
		r.t.Fatalf("callback %s", cb)
	}
	return cb.Query()
}

// login runs the whole browser flow for user on host and returns the
// session cookie.
func (r *rig) login(host, user string) *http.Cookie {
	r.t.Helper()
	start, err := r.a.Login(host, "/app?x=1")
	if err != nil {
		r.t.Fatal(err)
	}
	bind := setCookie(r.t, start, LoginCookie)
	cb, _, err := r.a.Callback(context.Background(), r.authorize(start, user))
	if err != nil {
		r.t.Fatal(err)
	}
	land, _ := url.Parse(cb.Header("location")[0])
	if land.Host != host || land.Path != LandingPath {
		r.t.Fatalf("landing %s", land)
	}
	done, _, err := r.a.Landing(host, land.Query(), bind.Value)
	if err != nil {
		r.t.Fatal(err)
	}
	if loc := done.Header("location")[0]; loc != "https://"+host+"/app?x=1" {
		r.t.Fatalf("return to %s", loc)
	}
	return setCookie(r.t, done, SessionCookie)
}

func TestLoginRedirect(t *testing.T) {
	r := newRig(t, nil)
	start, err := r.a.Login(testHost, "/x")
	if err != nil {
		t.Fatal(err)
	}
	if start.Status != http.StatusFound {
		t.Fatalf("status %d", start.Status)
	}
	u, _ := url.Parse(start.Header("location")[0])
	q := u.Query()
	if !strings.HasPrefix(u.String(), r.srv.URL+"/authorize?") || q.Get("response_type") != "code" || q.Get("client_id") != "boxe" ||
		q.Get("redirect_uri") != "https://"+loginHost+CallbackPath || q.Get("code_challenge_method") != "S256" ||
		len(q.Get("code_challenge")) != 43 || q.Get("nonce") == "" || q.Get("state") == "" ||
		!strings.Contains(q.Get("scope"), "openid") {
		t.Fatalf("authorization URL %s", u)
	}
	c := setCookie(t, start, LoginCookie)
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
		t.Fatalf("login cookie attributes %+v", c)
	}
	// Each login has its own nonce, state and verifier.
	again, _ := r.a.Login(testHost, "/x")
	u2, _ := url.Parse(again.Header("location")[0])
	for _, k := range []string{"nonce", "state", "code_challenge"} {
		if u2.Query().Get(k) == q.Get(k) {
			t.Fatalf("%s repeated", k)
		}
	}
}

func TestBrowserFlow(t *testing.T) {
	r := newRig(t, nil)
	c := r.login(testHost, "alice")
	if !strings.HasPrefix(c.Raw, SessionCookie+"=") || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode ||
		c.Path != "/" || c.Domain != "" || c.MaxAge <= 0 || c.MaxAge > int(DefaultSessionTTL/time.Second) {
		t.Fatalf("session cookie attributes %+v", c)
	}
	// Host-only: no Domain attribute anywhere in the header.
	if strings.Contains(strings.ToLower(c.Raw), "domain=") {
		t.Fatalf("domain attribute: %s", c.Raw)
	}
	p, err := r.a.Session(testHost, c.Value)
	if err != nil {
		t.Fatal(err)
	}
	want := ingresspolicy.Person{Issuer: r.srv.URL, Subject: "id-alice", Username: "oidc:alice@example.com",
		Email: "alice@example.com", EmailVerified: true, Groups: []string{"team-a"}}
	if !reflect.DeepEqual(*p, want) {
		t.Fatalf("person %+v", *p)
	}
	// PKCE: the exchange presented a verifier whose S256 is the challenge.
	if len(r.idp.Exchanges) != 1 || !r.idp.Exchanges[0].OK || r.idp.Exchanges[0].Verifier == "" {
		t.Fatalf("exchanges %+v", r.idp.Exchanges)
	}
	// The cookie for A's hostname is not accepted for B's.
	if _, err := r.a.Session(otherHost, c.Value); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("other host: %v", err)
	}
	// Expiry.
	r.clock = r.clock.Add(DefaultSessionTTL)
	if _, err := r.a.Session(testHost, c.Value); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expired: %v", err)
	}
}

func TestSessionCappedByToken(t *testing.T) {
	r := newRig(t, nil)
	r.idp.TokenTTL = 5 * time.Minute
	c := r.login(testHost, "bob")
	if c.MaxAge > 300 || c.MaxAge < 290 {
		t.Fatalf("max-age %d, want the ID token's 300 s", c.MaxAge)
	}
	r.clock = r.clock.Add(5 * time.Minute)
	if _, err := r.a.Session(testHost, c.Value); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("%v", err)
	}
}

func TestCallbackRefusals(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	fail := func(name string, q url.Values) {
		t.Helper()
		if _, _, err := r.a.Callback(ctx, q); !errors.Is(err, ErrLoginFailed) {
			t.Fatalf("%s: %v", name, err)
		}
	}

	// State tampered with.
	start, _ := r.a.Login(testHost, "/")
	q := r.authorize(start, "alice")
	bad := url.Values{"code": {q.Get("code")}, "state": {q.Get("state")[:len(q.Get("state"))-2] + "AA"}}
	fail("tampered state", bad)

	// State expired.
	start, _ = r.a.Login(testHost, "/")
	q = r.authorize(start, "alice")
	r.clock = r.clock.Add(stateTTL)
	fail("expired state", q)
	r.clock = r.clock.Add(-stateTTL)

	// PKCE: a code bound to one login's challenge, presented with another
	// login's state (and so its verifier), is refused by the issuer.
	one, _ := r.a.Login(testHost, "/")
	two, _ := r.a.Login(testHost, "/")
	q1 := r.authorize(one, "alice")
	u2, _ := url.Parse(two.Header("location")[0])
	fail("other verifier", url.Values{"code": {q1.Get("code")}, "state": {u2.Query().Get("state")}})
	last := r.idp.Exchanges[len(r.idp.Exchanges)-1]
	if last.OK {
		t.Fatal("the issuer accepted a verifier that does not match the challenge")
	}

	// A code is single use.
	start, _ = r.a.Login(testHost, "/")
	q = r.authorize(start, "alice")
	if _, _, err := r.a.Callback(ctx, q); err != nil {
		t.Fatal(err)
	}
	fail("replayed code", q)

	// Nonce: an ID token with another nonce.
	r.idp.Mutate = func(c map[string]any) {
		if _, ok := c["nonce"]; ok {
			c["nonce"] = "other"
		}
	}
	start, _ = r.a.Login(testHost, "/")
	fail("nonce mismatch", r.authorize(start, "alice"))
	// No nonce at all.
	r.idp.Mutate = func(c map[string]any) { delete(c, "nonce") }
	start, _ = r.a.Login(testHost, "/")
	fail("no nonce", r.authorize(start, "alice"))
	// An ID token for another client.
	r.idp.Mutate = func(c map[string]any) { c["aud"] = "someone-else" }
	start, _ = r.a.Login(testHost, "/")
	fail("wrong audience", r.authorize(start, "alice"))
	r.idp.Mutate = nil

	fail("issuer error", url.Values{"error": {"access_denied"}})
	fail("no state", url.Values{"code": {"x"}})
}

func TestLandingRefusals(t *testing.T) {
	r := newRig(t, nil)
	start, _ := r.a.Login(testHost, "/")
	bind := setCookie(t, start, LoginCookie).Value
	cb, _, err := r.a.Callback(context.Background(), r.authorize(start, "alice"))
	if err != nil {
		t.Fatal(err)
	}
	land, _ := url.Parse(cb.Header("location")[0])
	q := land.Query()
	for name, call := range map[string]func() error{
		"another hostname": func() error { _, _, err := r.a.Landing(otherHost, q, bind); return err },
		"no login cookie":  func() error { _, _, err := r.a.Landing(testHost, q, ""); return err },
		"another browser":  func() error { _, _, err := r.a.Landing(testHost, q, "x"+bind); return err },
		"no ticket":        func() error { _, _, err := r.a.Landing(testHost, url.Values{}, bind); return err },
		"expired": func() error {
			r.clock = r.clock.Add(ticketTTL)
			defer func() { r.clock = r.clock.Add(-ticketTTL) }()
			_, _, err := r.a.Landing(testHost, q, bind)
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrLoginFailed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	done, _, err := r.a.Landing(testHost, q, bind)
	if err != nil {
		t.Fatal(err)
	}
	// One cookie per answer (Envoy keeps only the last Set-Cookie).
	if n := len(done.Header("set-cookie")); n != 1 {
		t.Fatalf("%d Set-Cookie headers", n)
	}
}

func TestBearer(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	id, _ := r.idp.Sign("alice", "boxe", "")
	p, err := r.a.Bearer(ctx, id)
	if err != nil || p.Username != "oidc:alice@example.com" || p.Groups[0] != "team-a" {
		t.Fatalf("ID token: %+v %v", p, err)
	}
	at, _ := r.idp.Sign("bob", "boxe-cli", "")
	if p, err := r.a.Bearer(ctx, at); err != nil || p.Username != "oidc:bob@example.com" {
		t.Fatalf("access token: %+v %v", p, err)
	}
	wrong, _ := r.idp.Sign("bob", "kubernetes", "")
	if _, err := r.a.Bearer(ctx, wrong); !errors.Is(err, ErrTokenAudience) {
		t.Fatalf("wrong audience: %v", err)
	}
	// A foreign key, a foreign issuer, garbage.
	k2, _ := rsa.GenerateKey(rand.Reader, 2048)
	forged := oidctest.New(r.idp.Config, k2)
	f, _ := forged.Sign("alice", "boxe", "")
	if _, err := r.a.Bearer(ctx, f); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("foreign key: %v", err)
	}
	other, _ := r.idp.SignClaims(map[string]any{"iss": "https://elsewhere", "sub": "x", "aud": "boxe", "exp": r.clock.Add(time.Hour).Unix()})
	if _, err := r.a.Bearer(ctx, other); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("other issuer: %v", err)
	}
	if _, err := r.a.Bearer(ctx, "not.a.jwt"); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("garbage: %v", err)
	}
	r.clock = r.clock.Add(2 * time.Hour)
	if _, err := r.a.Bearer(ctx, id); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expired: %v", err)
	}
}

func TestUnavailable(t *testing.T) {
	a, err := New(Config{Issuer: "https://127.0.0.1:1", ClientID: "boxe", LoginHost: loginHost, Key: make([]byte, KeySize),
		Mapping: Mapping{UsernameClaim: "sub"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Bearer(context.Background(), "x.y.z"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("%v", err)
	}
	if _, err := a.Login(testHost, "/"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("%v", err)
	}
}

func TestNewRefusesIncompleteConfig(t *testing.T) {
	ok := Config{Issuer: "https://idp", ClientID: "c", LoginHost: "l", Key: make([]byte, KeySize), Mapping: Mapping{UsernameClaim: "sub"}}
	for name, mut := range map[string]func(*Config){
		"http issuer":    func(c *Config) { c.Issuer = "http://idp" },
		"no client":      func(c *Config) { c.ClientID = "" },
		"no login host":  func(c *Config) { c.LoginHost = "" },
		"no claim":       func(c *Config) { c.Mapping.UsernameClaim = "" },
		"short key":      func(c *Config) { c.Key = c.Key[:8] },
		"system: prefix": func(c *Config) { c.Mapping.UsernamePrefix = "system:" },
	} {
		c := ok
		mut(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := New(ok); err != nil {
		t.Fatal(err)
	}
}

func TestSafeReturn(t *testing.T) {
	for in, want := range map[string]string{"/a?b=c": "/a?b=c", "https://evil": "/", "": "/", "/x\r\nSet-Cookie: a": "/",
		LandingPath + "?ticket=x": "/", `/\evil`: "/"} {
		if got := safeReturn(in); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
	h := sha256.Sum256([]byte("x"))
	if hash("x") != base64.RawURLEncoding.EncodeToString(h[:]) {
		t.Fatal("hash")
	}
}

// A value sealed with one key opens with any Sealer holding that key, as
// its sealing key or as an opening key, and with no other.
func TestSealerKeyRing(t *testing.T) {
	a, b := bytes.Repeat([]byte{1}, KeySize), bytes.Repeat([]byte{2}, KeySize)
	old, _ := NewSealer(a)
	sealed, err := old.Seal("session", "h", "v")
	if err != nil {
		t.Fatal(err)
	}
	rotated, _ := NewSealer(b, a) // b seals, a still opens
	var got string
	if err := rotated.Open("session", "h", sealed, &got); err != nil || got != "v" {
		t.Fatalf("the previous key's value did not open: %v", err)
	}
	fresh, _ := rotated.Seal("session", "h", "w")
	if err := old.Open("session", "h", fresh, &got); err == nil {
		t.Fatal("a value sealed with the new key opened with the old key alone")
	}
	next, _ := NewSealer(a, b) // a seals, b (the next key) already opens
	if err := next.Open("session", "h", fresh, &got); err != nil || got != "w" {
		t.Fatalf("the next key's value did not open: %v", err)
	}
	retired, _ := NewSealer(b)
	if err := retired.Open("session", "h", sealed, &got); err == nil {
		t.Fatal("a retired key's value still opens")
	}
	if _, err := NewSealer(a, []byte("short")); err == nil {
		t.Fatal("a short opening key was accepted")
	}
}
