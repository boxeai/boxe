package credprovider

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/samueltorres/boxe/internal/tlsconfig"
)

// AWSCredentials is a key pair, with a session token for temporary
// credentials. Every way of formatting or logging it prints only that it is
// redacted, so that a stray %v, slog attribute or error wrap cannot leak it;
// the fields are read only to build the response.
type AWSCredentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	// Expiration is zero for static keys.
	Expiration time.Time
}

const redacted = "AWSCredentials{REDACTED}"

func (AWSCredentials) String() string                         { return redacted }
func (AWSCredentials) GoString() string                       { return redacted }
func (AWSCredentials) LogValue() slog.Value                   { return slog.StringValue(redacted) }
func (AWSCredentials) Format(f fmt.State, _ rune)             { _, _ = io.WriteString(f, redacted) }
func (AWSCredentials) MarshalText() ([]byte, error)           { return []byte(redacted), nil }
func (c *AWSCredentials) clear()                              { *c = AWSCredentials{} }
func (c AWSCredentials) validFor(now time.Time) time.Duration { return c.Expiration.Sub(now) }

// STSError is a refusal from STS: its HTTP status and the AWS error code and
// message (which name the role or the reason, never the token).
type STSError struct {
	HTTPStatus int
	Code       string
	Message    string
}

func (e *STSError) Error() string {
	return fmt.Sprintf("STS %d %s: %s", e.HTTPStatus, e.Code, e.Message)
}

// Transient reports whether retrying later may succeed: throttling, STS or
// the identity provider unavailable, a 5xx. Everything else is a refusal.
func (e *STSError) Transient() bool {
	switch e.Code {
	case "IDPCommunicationError", "Throttling", "ThrottlingException", "RequestLimitExceeded",
		"ServiceUnavailable", "InternalFailure", "InternalError":
		return true
	}
	return e.HTTPStatus >= 500 || e.HTTPStatus == http.StatusTooManyRequests
}

// AssumeRoleResult is what AssumeRoleWithWebIdentity returned.
type AssumeRoleResult struct {
	Credentials AWSCredentials
	// SubjectFromWebIdentityToken and AssumedRoleARN are empty when STS did
	// not return them.
	SubjectFromWebIdentityToken string
	AssumedRoleARN              string
}

// STS is the one STS call the aws provider makes.
type STS interface {
	AssumeRoleWithWebIdentity(ctx context.Context, roleARN, sessionName, token string) (*AssumeRoleResult, error)
}

// STSClient calls AssumeRoleWithWebIdentity over HTTPS at a configurable
// endpoint. The call is unsigned (the web identity token authenticates it).
type STSClient struct {
	endpoint string
	duration int64
	client   *http.Client
}

// maxSTSResponse bounds the response body read.
const maxSTSResponse = 64 << 10

// NewSTSClient returns a client for endpoint, an https URL with no query or
// fragment (https://sts.amazonaws.com, a regional endpoint, or a simulator).
// caFile, when set, is a PEM bundle that replaces the system roots for the
// endpoint, re-read at most every minute; empty means the system roots.
// duration is the DurationSeconds asked for: 900 to 43200 seconds.
func NewSTSClient(endpoint, caFile string, duration time.Duration) (*STSClient, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, fmt.Errorf("STS endpoint %q must be an https URL with a host and no query, fragment or user", endpoint)
	}
	secs := int64(duration / time.Second)
	if secs < 900 || secs > 43200 {
		return nil, fmt.Errorf("STS duration %s outside 900 to 43200 seconds", duration)
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		bundle, err := tlsconfig.NewBundle(caFile, time.Minute)
		if err != nil {
			return nil, fmt.Errorf("STS CA: %w", err)
		}
		// Verify against the current bundle on every handshake, so a
		// rotated CA file is used without a restart.
		tc.InsecureSkipVerify = true // replaced by VerifyConnection below, never skipped
		tc.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("STS presented no certificate")
			}
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
				DNSName: cs.ServerName, Roots: bundle.Roots(), Intermediates: inter,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			return err
		}
	}
	tr := &http.Transport{
		TLSClientConfig:       tc,
		DialContext:           (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		TLSHandshakeTimeout:   3 * time.Second,
		ResponseHeaderTimeout: 4 * time.Second,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     true,
		Proxy:                 nil,
	}
	return &STSClient{
		endpoint: strings.TrimSuffix(u.String(), "/") + "/",
		duration: secs,
		client: &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // never follow a redirect with the token
		}},
	}, nil
}

type stsResponse struct {
	Result struct {
		Credentials struct {
			AccessKeyID     string `xml:"AccessKeyId"`
			SecretAccessKey string `xml:"SecretAccessKey"`
			SessionToken    string `xml:"SessionToken"`
			Expiration      string `xml:"Expiration"`
		} `xml:"Credentials"`
		SubjectFromWebIdentityToken string `xml:"SubjectFromWebIdentityToken"`
		AssumedRoleUser             struct {
			Arn string `xml:"Arn"`
		} `xml:"AssumedRoleUser"`
	} `xml:"AssumeRoleWithWebIdentityResult"`
}

type stsErrorResponse struct {
	Error struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	} `xml:"Error"`
}

// AssumeRoleWithWebIdentity calls STS. A refusal is an *STSError; anything
// else (transport, a response that does not parse) is a plain error. Neither
// carries the token or any credential.
func (c *STSClient) AssumeRoleWithWebIdentity(ctx context.Context, roleARN, sessionName, token string) (*AssumeRoleResult, error) {
	form := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {"2011-06-15"},
		"RoleArn":          {roleARN},
		"RoleSessionName":  {sessionName},
		"WebIdentityToken": {token},
		"DurationSeconds":  {strconv.FormatInt(c.duration, 10)},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, errors.New("building the STS request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	req.Header.Set("Accept", "application/xml")
	resp, err := c.client.Do(req)
	if err != nil {
		// A *url.Error names the URL, which holds no token (it is in the body).
		return nil, fmt.Errorf("calling STS: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSTSResponse+1))
	if err != nil {
		return nil, fmt.Errorf("reading the STS response: %w", err)
	}
	if len(body) > maxSTSResponse {
		return nil, errors.New("STS response too large")
	}
	if resp.StatusCode != http.StatusOK {
		var e stsErrorResponse
		if xml.Unmarshal(body, &e) != nil || e.Error.Code == "" {
			return nil, &STSError{HTTPStatus: resp.StatusCode, Code: "Unknown", Message: "STS answered " + resp.Status}
		}
		return nil, &STSError{HTTPStatus: resp.StatusCode, Code: clean(e.Error.Code, 64), Message: clean(scrub(e.Error.Message, token), 256)}
	}
	var r stsResponse
	if err := xml.Unmarshal(body, &r); err != nil {
		return nil, errors.New("STS response does not parse")
	}
	cr := r.Result.Credentials
	exp, err := time.Parse(time.RFC3339, strings.TrimSpace(cr.Expiration))
	if err != nil {
		return nil, errors.New("STS response has no valid Expiration")
	}
	return &AssumeRoleResult{
		Credentials:                 AWSCredentials{AccessKeyID: cr.AccessKeyID, SecretAccessKey: cr.SecretAccessKey, SessionToken: cr.SessionToken, Expiration: exp},
		SubjectFromWebIdentityToken: strings.TrimSpace(r.Result.SubjectFromWebIdentityToken),
		AssumedRoleARN:              strings.TrimSpace(r.Result.AssumedRoleUser.Arn),
	}, nil
}

// scrub removes the token from an STS message, should a simulator echo it.
func scrub(msg, token string) string {
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "<token>")
	}
	return msg
}

// clean keeps printable ASCII and cuts to n bytes, so a message is safe to
// log and to put in a gRPC status.
func clean(s string, n int) string {
	b := make([]byte, 0, min(len(s), n))
	for i := 0; i < len(s) && len(b) < n; i++ {
		if s[i] >= 0x20 && s[i] <= 0x7e {
			b = append(b, s[i])
		}
	}
	return string(b)
}
