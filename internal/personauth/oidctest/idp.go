// Package oidctest is a minimal OpenID Connect provider for tests only: the
// unit tests of internal/personauth and the e2e's in-cluster issuer
// (test/e2e/people). It serves discovery, a JWKS, the authorization code
// flow with PKCE (S256 required) and nonce, and the resource-owner password
// grant for CLI tokens. Static users; no consent; the browser "logs in" by
// naming its user in login_hint. Never deploy it outside a test cluster.
package oidctest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// User is a static user: its password (password grant) and its claims
// (sub, email, email_verified, groups, ...), copied into every token.
type User struct {
	Password string         `json:"password"`
	Claims   map[string]any `json:"claims"`
}

// Config is the provider's configuration (the e2e reads it as JSON).
type Config struct {
	Issuer       string   `json:"issuer"`
	ClientID     string   `json:"clientID"`
	ClientSecret string   `json:"clientSecret"`
	RedirectURIs []string `json:"redirectURIs"`
	// AccessTokenAudience is the aud of access tokens (default ClientID).
	AccessTokenAudience string          `json:"accessTokenAudience"`
	TokenTTL            time.Duration   `json:"tokenTTL"`
	Users               map[string]User `json:"users"`
}

// Exchange records what a token request presented, for tests.
type Exchange struct {
	Code, Verifier, RedirectURI string
	OK                          bool
}

// IdP is the provider, an http.Handler.
type IdP struct {
	Config
	Key *rsa.PrivateKey
	KID string
	Now func() time.Time
	// Mutate, when set, may change an ID token's claims before signing
	// (tests: a wrong nonce, a wrong audience).
	Mutate func(claims map[string]any)

	mu        sync.Mutex
	codes     map[string]grant
	Exchanges []Exchange
}

type grant struct {
	user, nonce, challenge, redirect string
	exp                              time.Time
}

// New makes a provider with key.
func New(cfg Config, key *rsa.PrivateKey) *IdP {
	if cfg.TokenTTL == 0 {
		cfg.TokenTTL = time.Hour
	}
	if cfg.AccessTokenAudience == "" {
		cfg.AccessTokenAudience = cfg.ClientID
	}
	sum := sha256.Sum256(key.N.Bytes())
	return &IdP{Config: cfg, Key: key, KID: base64.RawURLEncoding.EncodeToString(sum[:8]), codes: map[string]grant{}}
}

func (p *IdP) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *IdP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		writeJSON(w, 200, map[string]any{
			"issuer": p.Issuer, "authorization_endpoint": p.Issuer + "/authorize", "token_endpoint": p.Issuer + "/token",
			"jwks_uri": p.Issuer + "/keys", "response_types_supported": []string{"code"},
			"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"},
			"code_challenge_methods_supported": []string{"S256"},
			"grant_types_supported":            []string{"authorization_code", "password"},
		})
	case "/keys":
		writeJSON(w, 200, map[string]any{"keys": []map[string]any{{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": p.KID,
			"n": base64.RawURLEncoding.EncodeToString(p.Key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.Key.E)).Bytes())}}})
	case "/authorize":
		p.authorize(w, r)
	case "/token":
		p.token(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (p *IdP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	redirect := q.Get("redirect_uri")
	if q.Get("client_id") != p.ClientID || !slices.Contains(p.RedirectURIs, redirect) {
		http.Error(w, "unknown client or redirect_uri", http.StatusBadRequest)
		return
	}
	if q.Get("response_type") != "code" || !slices.Contains(strings.Fields(q.Get("scope")), "openid") ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		http.Error(w, "need response_type=code, scope openid and a PKCE S256 challenge", http.StatusBadRequest)
		return
	}
	user := q.Get("login_hint")
	if _, ok := p.Users[user]; !ok {
		http.Error(w, "unknown user (name it in login_hint)", http.StatusForbidden)
		return
	}
	code := randomString()
	p.mu.Lock()
	p.codes[code] = grant{user: user, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: redirect,
		exp: p.now().Add(time.Minute)}
	p.mu.Unlock()
	u, _ := url.Parse(redirect)
	v := u.Query()
	v.Set("code", code)
	v.Set("state", q.Get("state"))
	u.RawQuery = v.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (p *IdP) clientOK(r *http.Request) bool {
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	} else {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	}
	return id == p.ClientID && subtle.ConstantTimeCompare([]byte(secret), []byte(p.ClientSecret)) == 1
}

func (p *IdP) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.ParseForm() != nil {
		oauthError(w, "invalid_request")
		return
	}
	if !p.clientOK(r) {
		oauthError(w, "invalid_client")
		return
	}
	var user, nonce string
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		code, verifier, redirect := r.PostForm.Get("code"), r.PostForm.Get("code_verifier"), r.PostForm.Get("redirect_uri")
		p.mu.Lock()
		g, ok := p.codes[code]
		delete(p.codes, code) // single use
		sum := sha256.Sum256([]byte(verifier))
		ok = ok && p.now().Before(g.exp) && g.redirect == redirect && verifier != "" &&
			base64.RawURLEncoding.EncodeToString(sum[:]) == g.challenge
		p.Exchanges = append(p.Exchanges, Exchange{Code: code, Verifier: verifier, RedirectURI: redirect, OK: ok})
		p.mu.Unlock()
		if !ok {
			oauthError(w, "invalid_grant")
			return
		}
		user, nonce = g.user, g.nonce
	case "password":
		u, ok := p.Users[r.PostForm.Get("username")]
		if !ok || u.Password == "" || subtle.ConstantTimeCompare([]byte(u.Password), []byte(r.PostForm.Get("password"))) != 1 {
			oauthError(w, "invalid_grant")
			return
		}
		user = r.PostForm.Get("username")
	default:
		oauthError(w, "unsupported_grant_type")
		return
	}
	idt, err := p.Sign(user, p.ClientID, nonce)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	at, err := p.Sign(user, p.AccessTokenAudience, "")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, 200, map[string]any{"access_token": at, "id_token": idt, "token_type": "Bearer",
		"expires_in": int(p.TokenTTL / time.Second)})
}

// Sign makes a token for user with aud and, if not empty, nonce.
func (p *IdP) Sign(user, aud, nonce string) (string, error) {
	u, ok := p.Users[user]
	if !ok {
		return "", errors.New("unknown user")
	}
	now := p.now()
	c := map[string]any{}
	for k, v := range u.Claims {
		c[k] = v
	}
	c["iss"], c["aud"] = p.Issuer, aud
	c["iat"], c["exp"] = now.Unix(), now.Add(p.TokenTTL).Unix()
	if _, ok := c["sub"]; !ok {
		c["sub"] = user
	}
	if nonce != "" {
		c["nonce"] = nonce
	}
	if p.Mutate != nil {
		p.Mutate(c)
	}
	return p.SignClaims(c)
}

// SignClaims signs arbitrary claims with the provider's key (RS256).
func (p *IdP) SignClaims(c map[string]any) (string, error) {
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": p.KID})
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.Key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func randomString() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func oauthError(w http.ResponseWriter, code string) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": code})
}
