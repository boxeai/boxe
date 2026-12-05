package sandboxtoken

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

var fuzzNow = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

// checkAccepted holds an accepted token's claims to what Verify promises.
func checkAccepted(t *testing.T, c *Claims, now time.Time) {
	t.Helper()
	switch {
	case c.Issuer != iss || c.Audience != aud:
		t.Fatalf("accepted iss %q aud %q", c.Issuer, c.Audience)
	case now.Before(c.NotBefore) || !now.Before(c.Expiry):
		t.Fatalf("accepted outside nbf %s .. exp %s at %s", c.NotBefore, c.Expiry, now)
	case c.Expiry.Sub(c.IssuedAt) < MinLifetime || c.Expiry.Sub(c.IssuedAt) > MaxLifetime:
		t.Fatalf("accepted lifetime %s", c.Expiry.Sub(c.IssuedAt))
	case c.Subject == "" || c.ID == "" || c.Sandbox.Namespace == "" || c.Sandbox.SandboxName == "" || c.Sandbox.SandboxUID == "":
		t.Fatalf("accepted without a required claim: %+v", c)
	case (c.Sandbox.ClaimName == "") != (c.Sandbox.ClaimUID == ""):
		t.Fatalf("accepted half a claim: %+v", c.Sandbox)
	}
}

// FuzzVerify feeds arbitrary strings, seeded with a valid token and its
// tamperings, to Verify. Nothing unsigned may verify, and an accepted token
// must be spelled exactly as Sign spells it: no second encoding of the same
// signature (base64url padding bits) yields another accepted token string.
func FuzzVerify(f *testing.F) {
	p, _ := NewPool(key(&testing.T{}, 0))
	c, err := NewClaims(iss, sub, aud, sandboxClaim(), fuzzNow, 15*time.Minute)
	if err != nil {
		f.Fatal(err)
	}
	tok, _, err := p.Sign(c)
	if err != nil {
		f.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	f.Add(tok)
	// A fuzzing finding: the same signature with other base64url padding bits.
	f.Add(repad(tok))
	f.Add(parts[0] + "." + parts[1] + ".")
	f.Add(parts[0] + "." + parts[1] + "." + parts[2] + "=")
	f.Add(parts[0] + ".." + parts[2])
	f.Add(b64([]byte(`{"typ":"JWT","alg":"none","kid":"`+p.Active+`"}`)) + "." + parts[1] + ".")
	f.Add("a.b.c")
	f.Add("")
	keys := p.PublicKeys()
	f.Fuzz(func(t *testing.T, token string) {
		got, err := Verify(token, keys, iss, aud, fuzzNow)
		if err != nil {
			return
		}
		checkAccepted(t, got, fuzzNow)
		ps := strings.Split(token, ".")
		for i, part := range ps {
			b, _ := base64.RawURLEncoding.DecodeString(part)
			if b64(b) != part {
				t.Fatalf("accepted a non-canonical encoding of part %d: %q", i, part)
			}
		}
		if ps[0]+"."+ps[1] != parts[0]+"."+parts[1] {
			t.Fatalf("accepted a signing input boxe never signed: %q", token)
		}
	})
}

// repad respells s's last base64url character with its unused low bits
// flipped: the same decoded bytes under a lax decoder.
func repad(s string) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	i := strings.IndexByte(alpha, s[len(s)-1])
	return s[:len(s)-1] + string(alpha[i^1])
}

// TestVerifyCanonicalEncoding is the regression for a fuzzing finding:
// Verify accepted a token whose signature was spelled with non-zero
// base64url padding bits, so one signed token had several accepted
// spellings. A 2048-bit signature is 342 characters, the last carrying 2
// bits and 4 padding bits.
func TestVerifyCanonicalEncoding(t *testing.T) {
	p, _ := NewPool(key(t, 0))
	tok := mint(t, p, fuzzNow, 15*time.Minute)
	if _, err := Verify(tok, p.PublicKeys(), iss, aud, fuzzNow); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(repad(tok), p.PublicKeys(), iss, aud, fuzzNow); err == nil {
		t.Fatal("accepted a non-canonical signature encoding")
	}
}

// FuzzVerifySigned signs arbitrary header and payload bytes with a pool key,
// so the fuzzer reaches the header and claim checks behind the signature:
// whatever the JSON, an accepted token's claims hold every rule.
func FuzzVerifySigned(f *testing.F) {
	k := key(&testing.T{}, 0)
	p, _ := NewPool(k)
	c, err := NewClaims(iss, sub, aud, sandboxClaim(), fuzzNow, 15*time.Minute)
	if err != nil {
		f.Fatal(err)
	}
	tok, _, err := p.Sign(c)
	if err != nil {
		f.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	h, _ := base64.RawURLEncoding.DecodeString(parts[0])
	b, _ := base64.RawURLEncoding.DecodeString(parts[1])
	f.Add(h, b, int64(0))
	f.Add(h, b, int64(15*60))
	f.Add(h, b, int64(-61))
	f.Add([]byte(`{"typ":"JWT","alg":"RS256","kid":"`+p.Active+`","kid":"x"}`), b, int64(0))
	f.Add([]byte(`{"TYP":"JWT","ALG":"RS256","KID":"`+p.Active+`"}`), b, int64(0))
	f.Add(h, []byte(`{"iss":"`+iss+`","aud":["`+aud+`"]}`), int64(0))
	f.Add(h, []byte(`{"iss":"`+iss+`","aud":"`+aud+`","exp":9223372036854775807,"iat":-9223372036854775808,"nbf":0,"sub":"s","jti":"j","sandbox.boxe.dev":{"namespace":"n","sandboxName":"s","sandboxUID":"u"}}`), int64(0))
	f.Add(h, []byte(`null`), int64(0))
	keys := p.PublicKeys()
	f.Fuzz(func(t *testing.T, header, payload []byte, offset int64) {
		now := fuzzNow.Add(time.Duration(offset) * time.Second)
		signed := b64(header) + "." + b64(payload)
		sum := sha256.Sum256([]byte(signed))
		sig, err := rsa.SignPKCS1v15(rand.Reader, k.SigningKey, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		got, err := Verify(signed+"."+b64(sig), keys, iss, aud, now)
		if err != nil {
			return
		}
		checkAccepted(t, got, now)
	})
}
