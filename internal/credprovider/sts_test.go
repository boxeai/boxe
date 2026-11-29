package credprovider

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samueltorres/boxe/internal/localca"
)

const stsOK = `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <SubjectFromWebIdentityToken>spiffe://boxe.local/ns/research/direct/build-7</SubjectFromWebIdentityToken>
    <AssumedRoleUser>
      <Arn>arn:aws:sts::000000000000:assumed-role/research-sandbox/build-7</Arn>
      <AssumedRoleId>AROA:build-7</AssumedRoleId>
    </AssumedRoleUser>
    <Credentials>
      <SessionToken>STS-SESSION-TOKEN-abc</SessionToken>
      <SecretAccessKey>STS-SECRET-ACCESS-KEY-xyz</SecretAccessKey>
      <Expiration>2026-11-29T13:00:00Z</Expiration>
      <AccessKeyId>ASIAEXAMPLE1</AccessKeyId>
    </Credentials>
    <Audience>sts.amazonaws.com</Audience>
  </AssumeRoleWithWebIdentityResult>
</AssumeRoleWithWebIdentityResponse>`

const stsDenied = `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error><Type>Sender</Type><Code>AccessDenied</Code><Message>Not authorized to perform sts:AssumeRoleWithWebIdentity</Message></Error>
  <RequestId>r1</RequestId>
</ErrorResponse>`

// stsServer is an HTTPS STS stand-in; its CA is written to a file.
func stsServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return srv, ca
}

func TestSTSClient(t *testing.T) {
	var got http.Header
	var form map[string][]string
	srv, ca := stsServer(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Header
		_ = r.ParseForm()
		form = r.PostForm
		if r.Method != http.MethodPost || r.URL.Path != "/" {
			http.Error(w, "bad", 400)
			return
		}
		if r.PostForm.Get("RoleArn") != roleARN {
			w.WriteHeader(403)
			_, _ = w.Write([]byte(stsDenied))
			return
		}
		_, _ = w.Write([]byte(stsOK))
	})
	// httptest's certificate is for 127.0.0.1 and example.com.
	c, err := NewSTSClient(srv.URL, ca, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.AssumeRoleWithWebIdentity(context.Background(), roleARN, "build-7", tokenText)
	if err != nil {
		t.Fatal(err)
	}
	if res.Credentials.AccessKeyID != "ASIAEXAMPLE1" || res.Credentials.SecretAccessKey != stsSecret || res.Credentials.SessionToken != stsToken ||
		!res.Credentials.Expiration.Equal(time.Date(2026, 11, 29, 13, 0, 0, 0, time.UTC)) ||
		res.SubjectFromWebIdentityToken != directID || !strings.HasSuffix(res.AssumedRoleARN, "/build-7") {
		t.Fatalf("parsed %+v", res)
	}
	want := map[string]string{"Action": "AssumeRoleWithWebIdentity", "Version": "2011-06-15", "RoleArn": roleARN,
		"RoleSessionName": "build-7", "WebIdentityToken": tokenText, "DurationSeconds": "3600"}
	for k, v := range want {
		if len(form[k]) != 1 || form[k][0] != v {
			t.Errorf("form %s = %v, want %q", k, form[k], v)
		}
	}
	if len(form) != len(want) || got.Get("Authorization") != "" {
		t.Errorf("form %v, Authorization %q: the call is unsigned and carries nothing else", form, got.Get("Authorization"))
	}

	_, err = c.AssumeRoleWithWebIdentity(context.Background(), "arn:aws:iam::000000000000:role/other", "build-7", tokenText)
	var se *STSError
	if !errors.As(err, &se) || se.HTTPStatus != 403 || se.Code != "AccessDenied" || se.Transient() {
		t.Fatalf("refusal %v", err)
	}
	if strings.Contains(err.Error(), tokenText) {
		t.Fatal("error carries the token")
	}
}

func TestSTSClientErrors(t *testing.T) {
	for name, c := range map[string]struct {
		status    int
		body      string
		code      string
		transient bool
		plain     bool
	}{
		"5xx no body":      {status: 503, body: "", code: "Unknown", transient: true},
		"throttled":        {status: 400, body: `<ErrorResponse><Error><Code>Throttling</Code><Message>slow</Message></Error></ErrorResponse>`, code: "Throttling", transient: true},
		"echoes the token": {status: 400, body: `<ErrorResponse><Error><Code>InvalidIdentityToken</Code><Message>bad token ` + tokenText + `</Message></Error></ErrorResponse>`, code: "InvalidIdentityToken"},
		"not XML":          {status: 200, body: "{}", plain: true},
		"no expiration":    {status: 200, body: strings.Replace(stsOK, "2026-11-29T13:00:00Z", "", 1), plain: true},
		"redirect":         {status: 302, body: "", code: "Unknown"},
		"too large":        {status: 200, body: strings.Repeat("x", maxSTSResponse+1), plain: true},
	} {
		t.Run(name, func(t *testing.T) {
			srv, ca := stsServer(t, func(w http.ResponseWriter, r *http.Request) {
				if c.status == 302 {
					w.Header().Set("Location", "https://evil.example/")
				}
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.body))
			})
			cl, err := NewSTSClient(srv.URL, ca, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			_, err = cl.AssumeRoleWithWebIdentity(context.Background(), roleARN, "build-7", tokenText)
			if err == nil {
				t.Fatal("no error")
			}
			if strings.Contains(err.Error(), tokenText) {
				t.Fatalf("error carries the token: %v", err)
			}
			var se *STSError
			if c.plain {
				if errors.As(err, &se) {
					t.Fatalf("got STSError %v, want a plain error", err)
				}
				return
			}
			if !errors.As(err, &se) || se.Code != c.code || se.Transient() != c.transient {
				t.Fatalf("got %v (transient %v), want %s transient %v", err, se != nil && se.Transient(), c.code, c.transient)
			}
		})
	}
}

func TestSTSClientTLS(t *testing.T) {
	srv, _ := stsServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(stsOK)) })
	// Another CA: the handshake fails.
	other, err := localca.GenerateCA("other", localca.KeyTypeECDSAP256, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	otherCA := filepath.Join(t.TempDir(), "other.pem")
	if err := os.WriteFile(otherCA, []byte((&localca.Pool{CAs: []*localca.CA{other}}).TrustBundlePEM()), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := NewSTSClient(srv.URL, otherCA, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.AssumeRoleWithWebIdentity(context.Background(), roleARN, "build-7", tokenText); err == nil {
		t.Fatal("trusted a server outside the configured CA")
	}
	// No CA file: system roots, which do not hold httptest's CA.
	c, err = NewSTSClient(srv.URL, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.AssumeRoleWithWebIdentity(context.Background(), roleARN, "build-7", tokenText); err == nil {
		t.Fatal("system roots trusted httptest's CA")
	}
	for _, bad := range []string{"http://sts.amazonaws.com", "https://", "https://sts.amazonaws.com/?x=1", "https://u:p@sts.amazonaws.com", "sts.amazonaws.com"} {
		if _, err := NewSTSClient(bad, "", time.Hour); err == nil {
			t.Errorf("endpoint %q accepted", bad)
		}
	}
	for _, d := range []time.Duration{time.Minute, 13 * time.Hour} {
		if _, err := NewSTSClient("https://sts.amazonaws.com", "", d); err == nil {
			t.Errorf("duration %s accepted", d)
		}
	}
	if _, err := NewSTSClient("https://sts.amazonaws.com", filepath.Join(t.TempDir(), "missing.pem"), time.Hour); err == nil {
		t.Error("missing CA file accepted")
	}
}

func TestSTSClientHostnameChecked(t *testing.T) {
	srv, ca := stsServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(stsOK)) })
	// localhost is not among httptest's certificate names (127.0.0.1, ::1,
	// example.com): the CA is right but the name is not.
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	c, err := NewSTSClient(url, ca, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.AssumeRoleWithWebIdentity(context.Background(), roleARN, "build-7", tokenText); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("name not checked: %v", err)
	}
}
