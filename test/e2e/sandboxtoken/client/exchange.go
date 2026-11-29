package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// documents is what a direct fetch of the issuer's two documents returned
// (D33: asserted directly, not through readiness).
type documents struct {
	DiscoveryStatus int      `json:"discovery_status"`
	DiscoveryIssuer string   `json:"discovery_issuer"`
	JWKSURI         string   `json:"jwks_uri"`
	JWKSStatus      int      `json:"jwks_status"`
	JWKSKids        []string `json:"jwks_kids"`
}

// exchange is one AssumeRoleWithWebIdentity outcome. No credential is kept.
type exchange struct {
	HTTPStatus     int    `json:"http_status"`
	Code           string `json:"code,omitempty"`
	Message        string `json:"message,omitempty"`
	AssumedRoleARN string `json:"assumed_role_arn,omitempty"`
	Subject        string `json:"subject,omitempty"`
	HasCredentials bool   `json:"has_credentials"`
}

func httpClient(caPath string) (*http.Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPath != "" {
		b, err := os.ReadFile(caPath)
		if err != nil {
			return nil, err
		}
		tc.RootCAs = x509.NewCertPool()
		if !tc.RootCAs.AppendCertsFromPEM(b) {
			return nil, errors.New("no CA certificates in " + caPath)
		}
	}
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: tc},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func getJSON(ctx context.Context, c *http.Client, u string, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	res, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return res.StatusCode, err
	}
	if res.StatusCode == http.StatusOK {
		if err := json.Unmarshal(b, out); err != nil {
			return res.StatusCode, err
		}
	}
	return res.StatusCode, nil
}

// exchanges fetches the issuer documents, then presents the token three
// ways: as minted, with its signature altered, and re-signed by a key the
// issuer never published under the same kid. A relying party that accepts
// only the first verified the signature against the issuer's JWKS.
func exchanges(ctx context.Context, r *result, token, issuer, issuerCA, endpoint, stsCA, roleARN, session string) error {
	ic, err := httpClient(issuerCA)
	if err != nil {
		return err
	}
	d := &documents{}
	var disc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if d.DiscoveryStatus, err = getJSON(ctx, ic, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", &disc); err != nil {
		return fmt.Errorf("discovery: %w", err)
	}
	d.DiscoveryIssuer, d.JWKSURI = disc.Issuer, disc.JWKSURI
	if disc.JWKSURI != "" {
		var set struct {
			Keys []struct {
				Kid string `json:"kid"`
			} `json:"keys"`
		}
		if d.JWKSStatus, err = getJSON(ctx, ic, disc.JWKSURI, &set); err != nil {
			return fmt.Errorf("jwks: %w", err)
		}
		for _, k := range set.Keys {
			d.JWKSKids = append(d.JWKSKids, k.Kid)
		}
	}
	r.Documents = d

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("token is not a JWS")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return err
	}
	sig[len(sig)/2] ^= 0x01
	tampered := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
	foreignKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	fsig, err := rsa.SignPKCS1v15(rand.Reader, foreignKey, crypto.SHA256, h[:])
	if err != nil {
		return err
	}
	foreign := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(fsig)

	sc, err := httpClient(stsCA)
	if err != nil {
		return err
	}
	r.Exchanges = map[string]exchange{}
	for name, tok := range map[string]string{"minted": token, "signature_altered": tampered, "foreign_key_same_kid": foreign} {
		e, err := assumeRoleWithWebIdentity(ctx, sc, endpoint, roleARN, session, tok)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		r.Exchanges[name] = e
	}
	return nil
}

func assumeRoleWithWebIdentity(ctx context.Context, c *http.Client, endpoint, roleARN, session, token string) (exchange, error) {
	form := url.Values{"Action": {"AssumeRoleWithWebIdentity"}, "Version": {"2011-06-15"},
		"RoleArn": {roleARN}, "RoleSessionName": {session}, "WebIdentityToken": {token}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(endpoint, "/")+"/", strings.NewReader(form.Encode()))
	if err != nil {
		return exchange{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	res, err := c.Do(req)
	if err != nil {
		return exchange{}, err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return exchange{}, err
	}
	e := exchange{HTTPStatus: res.StatusCode}
	if res.StatusCode == http.StatusOK {
		var ok struct {
			ARN     string `xml:"AssumeRoleWithWebIdentityResult>AssumedRoleUser>Arn"`
			Subject string `xml:"AssumeRoleWithWebIdentityResult>SubjectFromWebIdentityToken"`
			KeyID   string `xml:"AssumeRoleWithWebIdentityResult>Credentials>AccessKeyId"`
		}
		if err := xml.Unmarshal(b, &ok); err != nil {
			return exchange{}, err
		}
		e.AssumedRoleARN, e.Subject, e.HasCredentials = ok.ARN, ok.Subject, ok.KeyID != ""
		return e, nil
	}
	var fail struct {
		Code    string `xml:"Error>Code"`
		Message string `xml:"Error>Message"`
	}
	_ = xml.Unmarshal(b, &fail)
	e.Code, e.Message = fail.Code, fail.Message
	return e, nil
}
