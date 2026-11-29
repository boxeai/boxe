// Command oidc is the People e2e's test OIDC provider and its browser and
// CLI Callers (test/e2e/people_test.go, hack/oidc-up.sh). Test only.
//
//	oidc gen -dir D -ip IP          write the provider's material to D: CA,
//	                                serving leaf for IP, signing key, client
//	                                secret, config.json (static users)
//	oidc idp -dir D                 serve internal/personauth/oidctest over
//	                                HTTPS from D
//	oidc serve                      sleep, for kubectl exec
//	oidc token -user U -password P  password grant at the issuer: prints
//	                                {"id_token","access_token"}
//	oidc browser -url URL -user U   a browser: follows redirects with a cookie
//	                                jar, logs in at the issuer as U, prints
//	                                every hop and the jar per hostname
//	oidc get -host H [flags]        one request to the gateway, as JSON
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/samueltorres/boxe/internal/personauth/oidctest"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: oidc gen|idp|serve|token|browser|get")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "gen":
		err = gen(os.Args[2:])
	case "idp":
		err = idp(os.Args[2:])
	case "serve":
		for {
			time.Sleep(time.Hour)
		}
	case "token":
		err = token(os.Args[2:])
	case "browser":
		err = browser(os.Args[2:])
	case "get":
		err = get(os.Args[2:])
	default:
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// --- gen ----------------------------------------------------------------

func gen(args []string) error {
	fs := flag.NewFlagSet("gen", flag.ExitOnError)
	dir := fs.String("dir", "", "output directory")
	ip := fs.String("ip", "", "the issuer's IP address (its URL is https://<ip>)")
	redirect := fs.String("redirect-uri", "https://login.sandboxes.internal/callback", "the gateway's redirect URI")
	_ = fs.Parse(args)
	addr := net.ParseIP(*ip)
	if *dir == "" || addr == nil {
		return errors.New("-dir and -ip are required")
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "boxe e2e OIDC CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLenZero: true}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		return err
	}
	caCert, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: *ip},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour),
		IPAddresses: []net.IP{addr}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, key.Public(), caKey)
	if err != nil {
		return err
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	sk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	sec := make([]byte, 24)
	_, _ = rand.Read(sec)
	secret := base64.RawURLEncoding.EncodeToString(sec)
	user := func(sub, email string, verified bool, groups ...string) oidctest.User {
		pw := make([]byte, 12)
		_, _ = rand.Read(pw)
		return oidctest.User{Password: base64.RawURLEncoding.EncodeToString(pw), Claims: map[string]any{
			"sub": sub, "email": email, "email_verified": verified, "groups": groups, "name": sub}}
	}
	cfg := oidctest.Config{Issuer: "https://" + *ip, ClientID: "boxe", ClientSecret: secret, RedirectURIs: []string{*redirect},
		AccessTokenAudience: "boxe-cli", TokenTTL: time.Hour,
		Users: map[string]oidctest.User{
			"alice": user("alice-id", "alice@example.com", true, "team-a"),
			"bob":   user("bob-id", "bob@example.com", true, "team-b"),
			// mallory claims alice's address, unverified.
			"mallory": user("mallory-id", "alice@example.com", false, "team-m"),
		}}
	cj, _ := json.MarshalIndent(cfg, "", "  ")
	files := map[string][]byte{
		"ca.crt":        pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		"tls.crt":       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"tls.key":       pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}),
		"signing.pem":   pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(sk)}),
		"client-secret": []byte(secret),
		"config.json":   cj,
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(*dir, n), b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// --- idp ----------------------------------------------------------------

func idp(args []string) error {
	fs := flag.NewFlagSet("idp", flag.ExitOnError)
	dir := fs.String("dir", "/var/run/oidc", "directory with config.json, signing.pem, tls.crt, tls.key")
	listen := fs.String("listen", ":8443", "listen address")
	_ = fs.Parse(args)
	b, err := os.ReadFile(filepath.Join(*dir, "config.json"))
	if err != nil {
		return err
	}
	var cfg oidctest.Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		return err
	}
	kb, err := os.ReadFile(filepath.Join(*dir, "signing.pem"))
	if err != nil {
		return err
	}
	blk, _ := pem.Decode(kb)
	if blk == nil {
		return errors.New("signing.pem: no PEM")
	}
	key, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
	if err != nil {
		return err
	}
	p := oidctest.New(cfg, key)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(os.Stderr, "%s %s %s\n", time.Now().UTC().Format(time.RFC3339), r.Method, r.URL.Path)
		p.ServeHTTP(w, r)
	})
	srv := &http.Server{Addr: *listen, Handler: h, ReadHeaderTimeout: 5 * time.Second}
	fmt.Fprintln(os.Stderr, "test OIDC provider", cfg.Issuer, "listening on", *listen)
	return srv.ListenAndServeTLS(filepath.Join(*dir, "tls.crt"), filepath.Join(*dir, "tls.key"))
}

// --- clients ------------------------------------------------------------

func roots(files []string) (*x509.CertPool, error) {
	p := x509.NewCertPool()
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		if !p.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("%s: no certificate", f)
		}
	}
	return p, nil
}

func out(v any) {
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}

func token(args []string) error {
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	issuer := fs.String("issuer", "", "issuer URL")
	var cas multi
	fs.Var(&cas, "ca", "CA file (repeatable)")
	client := fs.String("client", "boxe", "client ID")
	secretFile := fs.String("secret-file", "", "client secret file")
	user := fs.String("user", "", "user")
	password := fs.String("password", "", "password")
	_ = fs.Parse(args)
	pool, err := roots(cas)
	if err != nil {
		return err
	}
	secret, err := os.ReadFile(*secretFile)
	if err != nil {
		return err
	}
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	form := url.Values{"grant_type": {"password"}, "username": {*user}, "password": {*password}, "scope": {"openid email groups"}}
	req, _ := http.NewRequest(http.MethodPost, *issuer+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(*client), url.QueryEscape(strings.TrimSpace(string(secret))))
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return fmt.Errorf("token: %s %s", resp.Status, b)
	}
	fmt.Println(string(b))
	return nil
}

type hop struct {
	URL       string              `json:"url"`
	Status    int                 `json:"status"`
	Location  string              `json:"location,omitempty"`
	SetCookie []string            `json:"set_cookie,omitempty"`
	Reason    string              `json:"reason,omitempty"`
	Headers   map[string][]string `json:"headers,omitempty"`
	Body      string              `json:"body,omitempty"`
	Err       string              `json:"err,omitempty"`
}

// transport dials the gateway for every hostname under the ingress domain
// (as a resolver pointing the domain at it would) and anything else
// directly.
func transport(gateway, domain string, pool *x509.CertPool) *http.Transport {
	return &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			if strings.HasSuffix(host, "."+domain) {
				addr = gateway
			}
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2: true,
	}
}

func browser(args []string) error {
	fs := flag.NewFlagSet("browser", flag.ExitOnError)
	gateway := fs.String("gateway", "boxe-ingress.boxe-system.svc:443", "gateway address")
	domain := fs.String("domain", "sandboxes.internal", "ingress domain")
	var cas, urls, show multi
	fs.Var(&cas, "ca", "CA file (repeatable)")
	fs.Var(&urls, "url", "URL to open, in order, with one cookie jar (repeatable)")
	fs.Var(&show, "show", "hostname whose cookies to print (repeatable)")
	user := fs.String("user", "", "the user to log in as at the issuer (login_hint)")
	_ = fs.Parse(args)
	pool, err := roots(cas)
	if err != nil {
		return err
	}
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Transport: transport(*gateway, *domain, pool), Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var visits [][]hop
	for _, start := range urls {
		var hops []hop
		next := start
		for i := 0; i < 10 && next != ""; i++ {
			u, err := url.Parse(next)
			if err != nil {
				return err
			}
			if strings.HasSuffix(u.Path, "/authorize") && !strings.HasSuffix(u.Hostname(), *domain) {
				q := u.Query()
				q.Set("login_hint", *user)
				u.RawQuery = q.Encode()
			}
			req, _ := http.NewRequest(http.MethodGet, u.String(), nil)
			req.Header.Set("Accept", "text/html,application/xhtml+xml")
			resp, err := c.Do(req)
			if err != nil {
				hops = append(hops, hop{URL: u.String(), Err: err.Error()})
				break
			}
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			h := hop{URL: u.String(), Status: resp.StatusCode, Location: resp.Header.Get("Location"),
				SetCookie: resp.Header.Values("Set-Cookie"), Reason: resp.Header.Get("boxe-deny-reason")}
			next = ""
			if resp.StatusCode >= 300 && resp.StatusCode < 400 {
				loc, err := u.Parse(h.Location)
				if err != nil {
					return err
				}
				next = loc.String()
			} else {
				h.Body = string(b)
				h.Headers = resp.Header
			}
			hops = append(hops, h)
		}
		visits = append(visits, hops)
	}
	jarOut := map[string]map[string]string{}
	for _, host := range show {
		m := map[string]string{}
		for _, ck := range jar.Cookies(&url.URL{Scheme: "https", Host: host, Path: "/"}) {
			m[ck.Name] = ck.Value
		}
		jarOut[host] = m
	}
	out(map[string]any{"visits": visits, "jar": jarOut})
	return nil
}

func get(args []string) error {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	gateway := fs.String("gateway", "boxe-ingress.boxe-system.svc:443", "gateway address")
	domain := fs.String("domain", "sandboxes.internal", "ingress domain")
	host := fs.String("host", "", "hostname")
	path := fs.String("path", "/", "path")
	var cas, hdrs multi
	fs.Var(&cas, "ca", "CA file (repeatable)")
	fs.Var(&hdrs, "header", "name:value (repeatable)")
	_ = fs.Parse(args)
	pool, err := roots(cas)
	if err != nil {
		return err
	}
	c := &http.Client{Transport: transport(*gateway, *domain, pool), Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest(http.MethodGet, "https://"+*host+*path, nil)
	for _, h := range hdrs {
		k, v, _ := strings.Cut(h, ":")
		req.Header.Add(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		out(hop{URL: req.URL.String(), Err: err.Error()})
		return nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	out(hop{URL: req.URL.String(), Status: resp.StatusCode, Location: resp.Header.Get("Location"),
		SetCookie: resp.Header.Values("Set-Cookie"), Reason: resp.Header.Get("boxe-deny-reason"), Headers: resp.Header, Body: string(b)})
	return nil
}
