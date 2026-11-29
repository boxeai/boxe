package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/samueltorres/boxe/internal/personauth"
)

// SessionKeyField is the key of the session key in its Secret.
const SessionKeyField = "key"

// people are the run subcommand's People (P4.5) flags. Without
// --oidc-issuer People are not configured: every request without a
// certificate or Sandbox Token is refused as unauthenticated.
type people struct {
	issuer, clientID, secretFile, audiences, ca, usernameClaim, usernamePrefix, groupsClaim, scopes, loginHost, keyFile *string
	emailsVerified                                                                                                      *bool
	sessionTTL                                                                                                          *time.Duration
}

func peopleFlags(fs *flag.FlagSet) *people {
	return &people{
		issuer:         fs.String("oidc-issuer", "", "the one OIDC issuer People authenticate with (D2), the API server's; empty: People not configured"),
		clientID:       fs.String("oidc-client-id", "", "the gateway's OIDC client ID (browser login); an ID token's aud must contain it"),
		secretFile:     fs.String("oidc-client-secret-file", "", "file holding the OIDC client secret (empty: a public client)"),
		audiences:      fs.String("oidc-audiences", "", "comma-separated audiences a bearer token's aud must contain one of (default: the client ID)"),
		ca:             fs.String("oidc-ca", "", "CA bundle the issuer's HTTPS certificate is verified against (empty: system roots)"),
		usernameClaim:  fs.String("oidc-username-claim", "", "the claim the API server's username comes from (claimMappings.username.claim); required with --oidc-issuer"),
		usernamePrefix: fs.String("oidc-username-prefix", "", "the API server's username prefix (claimMappings.username.prefix); must be given explicitly with --oidc-issuer, \"\" for none"),
		groupsClaim:    fs.String("oidc-groups-claim", "", "the claim groups are read from (empty: none)"),
		emailsVerified: fs.Bool("oidc-emails-verified", false, "the issuer never sends email_verified: count its emails as verified when the claim is absent (D6)"),
		scopes:         fs.String("oidc-scopes", "openid,email,profile", "comma-separated scopes requested at login"),
		loginHost:      fs.String("login-host", "", "the login host, https://<it>/callback the redirect URI registered at the issuer (default login.<ingress-domain>)"),
		keyFile:        fs.String("session-key", "/var/run/boxe-ingress/session-key/key", "the 32-byte key sealing session cookies (Secret boxe-ingress-session-key)"),
		sessionTTL:     fs.Duration("session-ttl", personauth.DefaultSessionTTL, "lifetime of a session cookie (never longer than the ID token)"),
	}
}

func (p *people) loginHostFor(domain string) string {
	if *p.issuer == "" {
		return ""
	}
	if *p.loginHost != "" {
		return strings.ToLower(*p.loginHost)
	}
	return "login." + domain
}

func split(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func inDomain(host, domain string) bool {
	return strings.HasSuffix(strings.ToLower(host), "."+domain)
}

// authenticator builds the Authenticator, or nil when People are not
// configured. It refuses to start on an incomplete configuration (fail
// closed): no username claim, no explicit prefix (D2: never defaulted),
// a missing key.
func (p *people) authenticator(fs *flag.FlagSet, domain string, log *slog.Logger) (*personauth.Authenticator, error) {
	if *p.issuer == "" {
		return nil, nil
	}
	prefixSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "oidc-username-prefix" {
			prefixSet = true
		}
	})
	if !prefixSet {
		return nil, errors.New("--oidc-username-prefix must be given explicitly with --oidc-issuer (D2: no defaulting; \"\" for none)")
	}
	loginHost := p.loginHostFor(domain)
	if !inDomain(loginHost, domain) {
		return nil, fmt.Errorf("--login-host %q is not under the ingress domain %q", loginHost, domain)
	}
	key, err := os.ReadFile(*p.keyFile)
	if err != nil {
		return nil, fmt.Errorf("the session key: %w", err)
	}
	secret := ""
	if *p.secretFile != "" {
		b, err := os.ReadFile(*p.secretFile)
		if err != nil {
			return nil, fmt.Errorf("the OIDC client secret: %w", err)
		}
		secret = strings.TrimSpace(string(b))
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if *p.ca != "" {
		pem, err := os.ReadFile(*p.ca)
		if err != nil {
			return nil, fmt.Errorf("the OIDC issuer CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("the OIDC issuer CA %s holds no certificate", *p.ca)
		}
		tc.RootCAs = pool
	}
	client := &http.Client{Timeout: 1500 * time.Millisecond, Transport: &http.Transport{TLSClientConfig: tc, Proxy: nil,
		MaxIdleConnsPerHost: 4, IdleConnTimeout: 90 * time.Second}}
	return personauth.New(personauth.Config{
		Issuer: *p.issuer, ClientID: *p.clientID, ClientSecret: secret, Audiences: split(*p.audiences),
		Scopes: split(*p.scopes), LoginHost: loginHost, SessionTTL: *p.sessionTTL, Key: key, HTTPClient: client, Log: log,
		Mapping: personauth.Mapping{UsernameClaim: *p.usernameClaim, UsernamePrefix: *p.usernamePrefix,
			GroupsClaim: *p.groupsClaim, EmailsVerified: *p.emailsVerified},
	})
}

// ensureSessionKey creates the session key Secret with 32 random bytes if
// it does not exist, and never changes an existing one (a new key logs
// every Person out: rotate by deleting the Secret, re-running init and
// restarting boxe-ingress).
func ensureSessionKey(ctx context.Context, cs kubernetes.Interface, ns, name string) (bool, error) {
	if s, err := cs.CoreV1().Secrets(ns).Get(ctx, name, metav1.GetOptions{}); err == nil {
		if len(s.Data[SessionKeyField]) != personauth.KeySize {
			return false, fmt.Errorf("Secret %s/%s exists but its %q is not %d bytes", ns, name, SessionKeyField, personauth.KeySize)
		}
		return false, nil
	} else if !apierrors.IsNotFound(err) {
		return false, err
	}
	key := make([]byte, personauth.KeySize)
	if _, err := rand.Read(key); err != nil {
		return false, err
	}
	_, err := cs.CoreV1().Secrets(ns).Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: map[string]string{"app.kubernetes.io/part-of": "boxe"}},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{SessionKeyField: key},
	}, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		return false, nil
	}
	return err == nil, err
}
