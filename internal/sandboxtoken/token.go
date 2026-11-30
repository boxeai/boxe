package sandboxtoken

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// MinLifetime and MaxLifetime bound a token's exp - iat.
	MinLifetime = 5 * time.Minute
	MaxLifetime = 60 * time.Minute
	// NotBeforeSkew is how far nbf is set before iat, for clock skew. It is
	// the same backdating the Sandbox Certificate uses.
	NotBeforeSkew = 60 * time.Second
	// ClaimSandbox is the private claim holding the Sandbox's identity.
	ClaimSandbox = "sandbox.boxe.dev"
	// MaxAudienceBytes bounds the aud claim.
	MaxAudienceBytes = 256
)

// SandboxClaim is the value of the ClaimSandbox claim. Field meanings are
// those of docs/dev/contracts/sandbox-binding.md.
type SandboxClaim struct {
	Namespace   string `json:"namespace"`
	SandboxName string `json:"sandboxName"`
	SandboxUID  string `json:"sandboxUID"`
	ClaimName   string `json:"claimName,omitempty"`
	ClaimUID    string `json:"claimUID,omitempty"`
}

// Claims are a Sandbox Token's claims. Times have one-second resolution.
type Claims struct {
	Issuer    string
	Subject   string // the Sandbox's SPIFFE ID
	Audience  string
	IssuedAt  time.Time
	NotBefore time.Time
	Expiry    time.Time
	ID        string // jti
	Sandbox   SandboxClaim
}

type wireHeader struct {
	Type      string `json:"typ"`
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
}

type wireClaims struct {
	Issuer    string       `json:"iss"`
	Subject   string       `json:"sub"`
	Audience  string       `json:"aud"`
	Expiry    int64        `json:"exp"`
	NotBefore int64        `json:"nbf"`
	IssuedAt  int64        `json:"iat"`
	ID        string       `json:"jti"`
	Sandbox   SandboxClaim `json:"sandbox.boxe.dev"`
}

// NewClaims fills the time and ID claims for a token issued at now with the
// given lifetime, which must be within MinLifetime..MaxLifetime.
func NewClaims(issuer, subject, audience string, sandbox SandboxClaim, now time.Time, lifetime time.Duration) (*Claims, error) {
	if lifetime < MinLifetime || lifetime > MaxLifetime {
		return nil, fmt.Errorf("lifetime %s outside %s..%s", lifetime, MinLifetime, MaxLifetime)
	}
	now = now.UTC().Truncate(time.Second)
	return &Claims{
		Issuer: issuer, Subject: subject, Audience: audience,
		IssuedAt: now, NotBefore: now.Add(-NotBeforeSkew), Expiry: now.Add(lifetime),
		ID: rand.Text(), Sandbox: sandbox,
	}, nil
}

// Sign signs c with the pool's active key and returns the compact JWT and
// the key's ID.
func (p *Pool) Sign(c *Claims) (token, kid string, err error) {
	k, err := p.ActiveKey()
	if err != nil {
		return "", "", err
	}
	if c.Issuer == "" || c.Subject == "" || c.Audience == "" || c.ID == "" || c.Sandbox.SandboxUID == "" {
		return "", "", errors.New("claims incomplete")
	}
	h, err := json.Marshal(wireHeader{Type: "JWT", Algorithm: Algorithm, KeyID: k.ID})
	if err != nil {
		return "", "", err
	}
	b, err := json.Marshal(wireClaims{
		Issuer: c.Issuer, Subject: c.Subject, Audience: c.Audience,
		Expiry: c.Expiry.Unix(), NotBefore: c.NotBefore.Unix(), IssuedAt: c.IssuedAt.Unix(),
		ID: c.ID, Sandbox: c.Sandbox,
	})
	if err != nil {
		return "", "", err
	}
	signed := b64(h) + "." + b64(b)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, k.SigningKey, crypto.SHA256, sum[:])
	if err != nil {
		return "", "", fmt.Errorf("while signing: %w", err)
	}
	return signed + "." + b64(sig), k.ID, nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Errors Verify wraps for the two refusals a relying party reports apart.
var (
	ErrAudience   = errors.New("wrong audience")
	ErrExpired    = errors.New("expired")
	ErrUnknownKey = errors.New("unknown kid")
)

// strict decodes only the canonical spelling b64 produces: non-zero padding
// bits would give one signature several accepted token strings.
var strict = base64.RawURLEncoding.Strict()

// Verify checks a token strictly, as boxe's own verifiers do: canonical
// base64url parts (no padding bits set); header typ JWT,
// alg RS256 and a kid naming one of keys; the signature; iss equal to issuer;
// aud equal to audience; nbf <= now < exp; exp - iat within the lifetime
// bounds; sub and the Sandbox claim present. keys maps kid to public key.
func Verify(token string, keys map[string]*rsa.PublicKey, issuer, audience string, now time.Time) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	hb, err := strict.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("header is not base64url")
	}
	var h wireHeader
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, errors.New("header is not JSON")
	}
	if h.Type != "JWT" || h.Algorithm != Algorithm {
		return nil, fmt.Errorf("header typ %q alg %q, want JWT %s", h.Type, h.Algorithm, Algorithm)
	}
	pub, ok := keys[h.KeyID]
	if !ok || pub == nil {
		return nil, fmt.Errorf("%w %q", ErrUnknownKey, h.KeyID)
	}
	sig, err := strict.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("signature is not base64url")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		return nil, errors.New("signature does not verify")
	}
	bb, err := strict.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("payload is not base64url")
	}
	var w wireClaims
	if err := json.Unmarshal(bb, &w); err != nil {
		return nil, errors.New("payload is not the Sandbox Token claim set")
	}
	c := &Claims{
		Issuer: w.Issuer, Subject: w.Subject, Audience: w.Audience,
		IssuedAt: time.Unix(w.IssuedAt, 0).UTC(), NotBefore: time.Unix(w.NotBefore, 0).UTC(), Expiry: time.Unix(w.Expiry, 0).UTC(),
		ID: w.ID, Sandbox: w.Sandbox,
	}
	switch {
	case c.Issuer != issuer:
		return nil, fmt.Errorf("iss %q, want %q", c.Issuer, issuer)
	case c.Audience != audience:
		return nil, fmt.Errorf("%w: aud %q, want %q", ErrAudience, c.Audience, audience)
	case now.Before(c.NotBefore):
		return nil, errors.New("not yet valid")
	case !now.Before(c.Expiry):
		return nil, ErrExpired
	case c.Expiry.Sub(c.IssuedAt) < MinLifetime || c.Expiry.Sub(c.IssuedAt) > MaxLifetime:
		return nil, errors.New("lifetime out of bounds")
	case c.Subject == "" || c.ID == "" || c.Sandbox.Namespace == "" || c.Sandbox.SandboxName == "" || c.Sandbox.SandboxUID == "":
		return nil, errors.New("required claim missing")
	case (c.Sandbox.ClaimName == "") != (c.Sandbox.ClaimUID == ""):
		return nil, errors.New("claimName and claimUID must be both present or both absent")
	}
	return c, nil
}

// PublicKeys returns every key of the pool by ID, for Verify.
func (p *Pool) PublicKeys() map[string]*rsa.PublicKey {
	m := make(map[string]*rsa.PublicKey, len(p.Keys))
	for _, k := range p.Keys {
		m[k.ID] = &k.SigningKey.PublicKey
	}
	return m
}
