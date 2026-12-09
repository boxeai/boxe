package sandboxtoken

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	iss = "https://issuer.boxe.test"
	aud = "sts.amazonaws.com"
	sub = "spiffe://boxe.local/ns/research/sandbox/alice-1"
)

var (
	keysOnce sync.Once
	testKeys []*Key
)

// key returns one of a few shared 2048-bit test keys (generating 4096-bit
// keys per test is slow; the pool accepts 2048 and up).
func key(t *testing.T, i int) *Key {
	t.Helper()
	keysOnce.Do(func() {
		for range 3 {
			k, err := GenerateKey(MinKeyBits, time.Now())
			if err != nil {
				panic(err)
			}
			testKeys = append(testKeys, k)
		}
	})
	k := *testKeys[i]
	return &k
}

func sandboxClaim() SandboxClaim {
	return SandboxClaim{Namespace: "research", SandboxName: "coding-dcxp8", SandboxUID: "7307c1a2-5d0e-4b8e-9a51-0c8f2f6d1e01",
		ClaimName: "alice-1", ClaimUID: "c1a1e5f0-3b7d-4c2e-9f8a-5d6b7c8d9e03"}
}

func mint(t *testing.T, p *Pool, now time.Time, lifetime time.Duration) string {
	t.Helper()
	c, err := NewClaims(iss, sub, aud, sandboxClaim(), now, lifetime)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := p.Sign(c)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestGenerateKey(t *testing.T) {
	if _, err := GenerateKey(1024, time.Now()); err == nil {
		t.Fatal("1024-bit key accepted")
	}
	k := key(t, 0)
	want, _ := Thumbprint(&k.SigningKey.PublicKey)
	if k.ID != want || k.SigningKey.N.BitLen() != 2048 {
		t.Fatalf("key %s bits %d", k.ID, k.SigningKey.N.BitLen())
	}
}

func TestTokenClaimsAndHeader(t *testing.T) {
	p, _ := NewPool(key(t, 0))
	now := time.Date(2026, 11, 29, 12, 0, 0, 500, time.UTC)
	tok := mint(t, p, now, 15*time.Minute)
	parts := strings.Split(tok, ".")
	var h map[string]any
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	_ = json.Unmarshal(hb, &h)
	if h["alg"] != "RS256" || h["typ"] != "JWT" || h["kid"] != p.Active || len(h) != 3 {
		t.Fatalf("header %v", h)
	}
	var c map[string]any
	cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	_ = json.Unmarshal(cb, &c)
	n := now.Truncate(time.Second).Unix()
	if c["iss"] != iss || c["sub"] != sub || c["aud"] != aud ||
		int64(c["iat"].(float64)) != n || int64(c["nbf"].(float64)) != n-60 || int64(c["exp"].(float64)) != n+900 || c["jti"] == "" {
		t.Fatalf("claims %v", c)
	}
	sb := c[ClaimSandbox].(map[string]any)
	if sb["sandboxUID"] != "7307c1a2-5d0e-4b8e-9a51-0c8f2f6d1e01" || sb["namespace"] != "research" || sb["sandboxName"] != "coding-dcxp8" ||
		sb["claimName"] != "alice-1" || sb["claimUID"] != "c1a1e5f0-3b7d-4c2e-9f8a-5d6b7c8d9e03" {
		t.Fatalf("sandbox claim %v", sb)
	}
	// Empty claim fields are left out, not sent empty (a verifier then
	// refuses the token: only a claimed Sandbox has an identity).
	d := SandboxClaim{Namespace: "research", SandboxName: "build-7", SandboxUID: "u"}
	cl, _ := NewClaims(iss, "spiffe://boxe.local/ns/research/sandbox/build-7", aud, d, now, MinLifetime)
	tok2, _, _ := p.Sign(cl)
	cb, _ = base64.RawURLEncoding.DecodeString(strings.Split(tok2, ".")[1])
	if strings.Contains(string(cb), "claimName") || strings.Contains(string(cb), "claimUID") {
		t.Fatalf("claimless claims %s", cb)
	}
	if _, err := Verify(tok2, p.PublicKeys(), iss, aud, now); err == nil {
		t.Fatal("Verify accepted a claimless token")
	}
}

func TestLifetimeBounds(t *testing.T) {
	for _, d := range []time.Duration{0, MinLifetime - time.Second, MaxLifetime + time.Second} {
		if _, err := NewClaims(iss, sub, aud, sandboxClaim(), time.Now(), d); err == nil {
			t.Errorf("lifetime %s accepted", d)
		}
	}
	for _, d := range []time.Duration{MinLifetime, MaxLifetime} {
		if _, err := NewClaims(iss, sub, aud, sandboxClaim(), time.Now(), d); err != nil {
			t.Errorf("lifetime %s: %v", d, err)
		}
	}
}

func TestVerify(t *testing.T) {
	p, _ := NewPool(key(t, 0))
	now := time.Now()
	tok := mint(t, p, now, 10*time.Minute)
	if _, err := Verify(tok, p.PublicKeys(), iss, aud, now); err != nil {
		t.Fatal(err)
	}
	other, _ := NewPool(key(t, 1))
	// Same kid, other key.
	forged := map[string]*rsa.PublicKey{p.Active: &other.Keys[0].SigningKey.PublicKey}
	parts := strings.Split(tok, ".")
	hdr := func(h string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(h)) + "." + parts[1] + "." + parts[2]
	}
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"x"}`)) + "." + parts[2]
	cases := map[string]struct {
		tok      string
		keys     map[string]*rsa.PublicKey
		iss, aud string
		at       time.Time
	}{
		"other key, same kid": {tok, forged, iss, aud, now},
		"unknown kid":         {tok, other.PublicKeys(), iss, aud, now},
		"wrong issuer":        {tok, p.PublicKeys(), "https://other.test", aud, now},
		"wrong audience":      {tok, p.PublicKeys(), iss, "other", now},
		"expired":             {tok, p.PublicKeys(), iss, aud, now.Add(10 * time.Minute)},
		"not yet valid":       {tok, p.PublicKeys(), iss, aud, now.Add(-2 * time.Minute)},
		"tampered payload":    {tampered, p.PublicKeys(), iss, aud, now},
		"alg none":            {hdr(`{"typ":"JWT","alg":"none","kid":"` + p.Active + `"}`), p.PublicKeys(), iss, aud, now},
		"alg HS256":           {hdr(`{"typ":"JWT","alg":"HS256","kid":"` + p.Active + `"}`), p.PublicKeys(), iss, aud, now},
		"two parts":           {parts[0] + "." + parts[1], p.PublicKeys(), iss, aud, now},
		"garbage":             {"a.b.c", p.PublicKeys(), iss, aud, now},
	}
	for name, c := range cases {
		if _, err := Verify(c.tok, c.keys, c.iss, c.aud, c.at); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}

func TestSignRequiresActiveKeyAndClaims(t *testing.T) {
	p := &Pool{Keys: []*Key{key(t, 0)}, Active: "nope"}
	c, _ := NewClaims(iss, sub, aud, sandboxClaim(), time.Now(), MinLifetime)
	if _, _, err := p.Sign(c); err == nil {
		t.Fatal("signed with no active key")
	}
	p.Active = p.Keys[0].ID
	c.Sandbox.SandboxUID = ""
	if _, _, err := p.Sign(c); err == nil {
		t.Fatal("signed without the Sandbox UID")
	}
}

func TestPoolRotation(t *testing.T) {
	k1, k2 := key(t, 0), key(t, 1)
	p, _ := NewPool(k1)
	t0 := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	old := mint(t, p, t0, MaxLifetime)

	// Add: published, not signing.
	if err := p.Add(k2); err != nil {
		t.Fatal(err)
	}
	if err := p.Add(key(t, 1)); err == nil {
		t.Fatal("duplicate key added")
	}
	if p.Active != k1.ID {
		t.Fatal("add activated the key")
	}
	if !strings.Contains(string(mustJWKS(t, p)), k2.ID) {
		t.Fatal("added key not published")
	}
	// Retiring the active key is refused.
	if err := p.Retire(k1.ID, t0, true); err == nil {
		t.Fatal("retired the active key")
	}
	// Activate k2 at t1.
	t1 := t0.Add(time.Minute)
	if err := p.Activate("nope", t1); err == nil {
		t.Fatal("activated an unknown key")
	}
	if err := p.Activate(k2.ID, t1); err != nil {
		t.Fatal(err)
	}
	if !p.key(k1.ID).SignedUntil.Equal(t1) || !k2.SignedUntil.IsZero() {
		t.Fatalf("SignedUntil k1 %s k2 %s", p.key(k1.ID).SignedUntil, k2.SignedUntil)
	}
	newTok := mint(t, p, t1, MaxLifetime)
	if kidOf(newTok) != k2.ID || kidOf(old) != k1.ID {
		t.Fatal("wrong signing key")
	}
	// The previous key's token still verifies from the published JWKS until
	// it expires.
	published := keysFromJWKS(t, mustJWKS(t, p))
	for _, at := range []time.Time{t1, t0.Add(MaxLifetime - time.Second)} {
		if _, err := Verify(old, published, iss, aud, at); err != nil {
			t.Fatalf("previous key's token at %s: %v", at, err)
		}
	}
	if _, err := Verify(newTok, published, iss, aud, t1); err != nil {
		t.Fatal(err)
	}
	// Retire k1: refused until every token it could have signed expired.
	retireAt := t1.Add(MaxLifetime + NotBeforeSkew)
	if err := p.Retire(k1.ID, retireAt.Add(-time.Second), false); err == nil {
		t.Fatal("retired a key whose tokens may be unexpired")
	}
	if err := p.Retire(k1.ID, retireAt, false); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(old, keysFromJWKS(t, mustJWKS(t, p)), iss, aud, t1); err == nil {
		t.Fatal("token of a retired key still verifies")
	}
	// A never-active key retires at once; force overrides the wait.
	k3 := key(t, 2)
	_ = p.Add(k3)
	if err := p.Retire(k3.ID, t1, false); err != nil {
		t.Fatal(err)
	}
	_ = p.Add(key(t, 0))
	_ = p.Activate(k1.ID, t1)
	if err := p.Retire(k2.ID, t1, false); err == nil {
		t.Fatal("retired without waiting")
	}
	if err := p.Retire(k2.ID, t1, true); err != nil {
		t.Fatal(err)
	}
	if err := p.Retire("nope", t1, true); err == nil {
		t.Fatal("retired an unknown key")
	}
}

func kidOf(tok string) string {
	hb, _ := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[0])
	var h wireHeader
	_ = json.Unmarshal(hb, &h)
	return h.KeyID
}

func mustJWKS(t *testing.T, p *Pool) []byte {
	t.Helper()
	b, err := p.JWKS()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func keysFromJWKS(t *testing.T, b []byte) map[string]*rsa.PublicKey {
	t.Helper()
	var set struct{ Keys []jwk }
	if err := json.Unmarshal(b, &set); err != nil {
		t.Fatal(err)
	}
	out := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.KeyType != "RSA" || k.Use != "sig" || k.Algorithm != "RS256" {
			t.Fatalf("jwk %+v", k)
		}
		n, _ := base64.RawURLEncoding.DecodeString(k.N)
		e, _ := base64.RawURLEncoding.DecodeString(k.E)
		out[k.KeyID] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	return out
}

func TestJWKSSortedAndPublic(t *testing.T) {
	p, _ := NewPool(key(t, 0))
	_ = p.Add(key(t, 1))
	_ = p.Add(key(t, 2))
	b := mustJWKS(t, p)
	if strings.Contains(string(b), `"d"`) || strings.Contains(string(b), `"p"`) {
		t.Fatalf("private parameters in JWKS: %s", b)
	}
	var set struct{ Keys []jwk }
	_ = json.Unmarshal(b, &set)
	if len(set.Keys) != 3 || set.Keys[0].KeyID > set.Keys[1].KeyID || set.Keys[1].KeyID > set.Keys[2].KeyID {
		t.Fatalf("keys %+v", set.Keys)
	}
	if _, err := (&Pool{}).JWKS(); err == nil {
		t.Fatal("empty JWKS")
	}
}

func TestDiscovery(t *testing.T) {
	b, err := Discovery(iss)
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	_ = json.Unmarshal(b, &d)
	if d["issuer"] != iss || d["jwks_uri"] != iss+JWKSPath {
		t.Fatalf("discovery %v", d)
	}
	if algs := d["id_token_signing_alg_values_supported"].([]any); len(algs) != 1 || algs[0] != "RS256" {
		t.Fatalf("algs %v", algs)
	}
}

func TestValidateIssuer(t *testing.T) {
	for _, ok := range []string{"https://issuer.boxe.test", "https://boxe-identity-issuer.boxe-system.svc", "https://issuer.boxe.test:8443"} {
		if err := ValidateIssuer(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "http://issuer.test", "https://issuer.test/", "https://issuer.test/path", "https://issuer.test?x=1",
		"https://issuer.test#f", "https://u@issuer.test", "issuer.test", "https://"} {
		if err := ValidateIssuer(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestMarshalRoundTripAndValidation(t *testing.T) {
	p, _ := NewPool(key(t, 0))
	_ = p.Add(key(t, 1))
	_ = p.Activate(key(t, 1).ID, time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC))
	b, err := Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	q, err := Unmarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if q.Active != p.Active || len(q.Keys) != 2 || !q.Keys[0].SignedUntil.Equal(p.Keys[0].SignedUntil) || !q.Keys[0].SigningKey.Equal(p.Keys[0].SigningKey) {
		t.Fatal("round trip changed the pool")
	}

	ser := func(mutate func(*serializedPool)) []byte {
		var w serializedPool
		_ = json.Unmarshal(b, &w)
		mutate(&w)
		out, _ := json.Marshal(w)
		return out
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalPKCS8PrivateKey(ec)
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	smallDER, _ := x509.MarshalPKCS8PrivateKey(small)
	bad := map[string][]byte{
		"not JSON":       []byte("{"),
		"no active":      ser(func(w *serializedPool) { w.Active = "" }),
		"unknown active": ser(func(w *serializedPool) { w.Active = "x" }),
		"other alg":      ser(func(w *serializedPool) { w.Keys[0].Algorithm = "ES256" }),
		"EC key":         ser(func(w *serializedPool) { w.Keys[0].SigningKeyPKCS8 = ecDER }),
		"1024-bit key":   ser(func(w *serializedPool) { w.Keys[0].SigningKeyPKCS8 = smallDER }),
		"bad DER":        ser(func(w *serializedPool) { w.Keys[0].SigningKeyPKCS8 = []byte{1} }),
		"duplicate ID":   ser(func(w *serializedPool) { w.Keys[1].ID = w.Keys[0].ID }),
		"empty ID":       ser(func(w *serializedPool) { w.Keys[0].ID = "" }),
		"no keys":        ser(func(w *serializedPool) { w.Keys = nil }),
	}
	for name, in := range bad {
		if _, err := Unmarshal(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseJWKSRoundTrip(t *testing.T) {
	k, err := GenerateKey(2048, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPool(k)
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.JWKS()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParseJWKS(b)
	if err != nil {
		t.Fatal(err)
	}
	if got := keys[k.ID]; got == nil || got.N.Cmp(k.SigningKey.N) != 0 || got.E != k.SigningKey.E {
		t.Fatalf("keys %v", keys)
	}
	for _, bad := range []string{`{}`, `{"keys":[]}`, `{"keys":[{"kty":"EC","kid":"a"}]}`, `not json`,
		`{"keys":[{"kty":"RSA","kid":"a","n":"AQAB","e":"AQAB"}]}`} {
		if _, err := ParseJWKS([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
