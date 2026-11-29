// Copyright 2026 The Agent Substrate Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Derived from github.com/agent-substrate/substrate
// internal/localjwtauthority/jwks.go, internal/actoridjwt/issuer.go and
// cmd/ate-idp-server/internal/server/server.go. Modified for boxe: RSA keys
// for RS256 only, the documents are built from a Pool, and the claim list is
// boxe's.

package sandboxtoken

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"strings"
)

const (
	// DiscoveryPath and JWKSPath are served under the issuer URL.
	DiscoveryPath = "/.well-known/openid-configuration"
	JWKSPath      = "/openid/v1/jwks"
)

// ValidateIssuer returns an error unless issuer is https:// followed by a
// host and optional port, with nothing after it: no path, query, fragment,
// user information or trailing slash.
//
// DECISION(P3.1): no path in the issuer URL, as in Substrate. AWS accepts
// issuers with a path, but a host per install is enough for the S3 and
// CloudFront publication the architecture describes, and fixed paths under a
// bare host leave no room for a relative-path mistake. Options: bare host
// (chosen); allow a path prefix.
func ValidateIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil {
		return fmt.Errorf("invalid issuer: %w", err)
	}
	if u.Hostname() == "" || issuer != "https://"+u.Host || u.User != nil {
		return fmt.Errorf("issuer %q must be https://<host>[:port], with no path, query, or fragment", issuer)
	}
	return nil
}

// jwk is one RSA public key of a JWK set (RFC 7517, RFC 7518 section 6.3).
type jwk struct {
	KeyType   string `json:"kty"`
	KeyID     string `json:"kid"`
	Use       string `json:"use"`
	Algorithm string `json:"alg"`
	N         string `json:"n"`
	E         string `json:"e"`
}

// JWKS returns the pool's JWK set as JSON: every key, active or not, sorted
// by kid.
func (p *Pool) JWKS() ([]byte, error) {
	if p == nil || len(p.Keys) == 0 {
		return nil, errors.New("no keys to publish")
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	for _, k := range p.Keys {
		pub := k.SigningKey.PublicKey
		set.Keys = append(set.Keys, jwk{
			KeyType: "RSA", KeyID: k.ID, Use: "sig", Algorithm: Algorithm,
			N: base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		})
	}
	slices.SortFunc(set.Keys, func(a, b jwk) int { return strings.Compare(a.KeyID, b.KeyID) })
	return json.Marshal(set)
}

type discoveryDocument struct {
	Issuer                           string   `json:"issuer"`
	JWKSURI                          string   `json:"jwks_uri"`
	ResponseTypesSupported           []string `json:"response_types_supported"`
	SubjectTypesSupported            []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
	ClaimsSupported                  []string `json:"claims_supported"`
}

// Discovery returns the OIDC discovery document for issuer.
func Discovery(issuer string) ([]byte, error) {
	if err := ValidateIssuer(issuer); err != nil {
		return nil, err
	}
	return json.Marshal(discoveryDocument{
		Issuer:                           issuer,
		JWKSURI:                          issuer + JWKSPath,
		ResponseTypesSupported:           []string{"id_token"},
		SubjectTypesSupported:            []string{"public"},
		IDTokenSigningAlgValuesSupported: []string{Algorithm},
		ClaimsSupported:                  []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", ClaimSandbox},
	})
}

// ParseJWKS reads a JWK set as JWKS writes it, for relying parties inside
// boxe (the Ingress Gateway): every key must be RSA, use sig (or none), alg
// RS256 (or none), at least 2048 bits, with a unique non-empty kid. Any
// other key fails the whole set, so a malformed publication never leaves a
// verifier with a partial view.
func ParseJWKS(b []byte) (map[string]*rsa.PublicKey, error) {
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, fmt.Errorf("JWKS: %w", err)
	}
	if len(set.Keys) == 0 {
		return nil, errors.New("JWKS: no keys")
	}
	out := make(map[string]*rsa.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		if k.KeyType != "RSA" || (k.Use != "" && k.Use != "sig") || (k.Algorithm != "" && k.Algorithm != Algorithm) || k.KeyID == "" {
			return nil, fmt.Errorf("JWKS: key %q: kty %q use %q alg %q not accepted", k.KeyID, k.KeyType, k.Use, k.Algorithm)
		}
		if _, dup := out[k.KeyID]; dup {
			return nil, fmt.Errorf("JWKS: duplicate kid %q", k.KeyID)
		}
		n, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, fmt.Errorf("JWKS: key %q: n: %w", k.KeyID, err)
		}
		e, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(e) == 0 || len(e) > 4 {
			return nil, fmt.Errorf("JWKS: key %q: bad e", k.KeyID)
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 || pub.E < 3 || pub.E%2 == 0 {
			return nil, fmt.Errorf("JWKS: key %q: weak or malformed RSA key", k.KeyID)
		}
		out[k.KeyID] = pub
	}
	return out, nil
}
