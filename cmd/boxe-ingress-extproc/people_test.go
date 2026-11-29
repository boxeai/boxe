package main

import (
	"errors"
	"flag"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/samueltorres/boxe/internal/certminter"
	"github.com/samueltorres/boxe/internal/ingress"
)

func parsePeople(t *testing.T, args ...string) (*people, *flag.FlagSet) {
	t.Helper()
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	p := peopleFlags(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return p, fs
}

// D2: one issuer, a username claim and an explicit prefix; nothing
// defaulted, an incomplete configuration refuses to start.
func TestPeopleConfiguration(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	key := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(key, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"--oidc-issuer=https://idp.example", "--oidc-client-id=boxe", "--session-key=" + key}
	if p, fs := parsePeople(t); func() bool { a, err := p.authenticator(fs, ingress.DefaultDomain, log); return a != nil || err != nil }() {
		t.Fatal("no issuer must mean People not configured")
	}
	for name, args := range map[string][]string{
		"no prefix":        append(base, "--oidc-username-claim=email"),
		"no claim":         append(base, "--oidc-username-prefix=oidc:"),
		"system: prefix":   append(base, "--oidc-username-claim=sub", "--oidc-username-prefix=system:"),
		"foreign login":    append(base, "--oidc-username-claim=sub", "--oidc-username-prefix=", "--login-host=login.example.com"),
		"missing key file": {"--oidc-issuer=https://idp.example", "--oidc-client-id=boxe", "--oidc-username-claim=sub", "--oidc-username-prefix=", "--session-key=/nonexistent"},
		"http issuer":      {"--oidc-issuer=http://idp.example", "--oidc-client-id=boxe", "--oidc-username-claim=sub", "--oidc-username-prefix=", "--session-key=" + key},
	} {
		p, fs := parsePeople(t, args...)
		if _, err := p.authenticator(fs, ingress.DefaultDomain, log); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	p, fs := parsePeople(t, append(base, "--oidc-username-claim=email", "--oidc-username-prefix=")...)
	a, err := p.authenticator(fs, ingress.DefaultDomain, log)
	if err != nil || a == nil {
		t.Fatalf("an explicit empty prefix: %v", err)
	}
	if a.LoginHost() != "login."+ingress.DefaultDomain {
		t.Fatalf("login host %s", a.LoginHost())
	}
}

// The login host is certified only when configured.
func TestServingMinterLoginHost(t *testing.T) {
	const login = "login." + ingress.DefaultDomain
	m := newServingMinter(fixedPool{servingPool(t, ingress.DefaultDomain)}, ingress.DefaultDomain, defaultLimits, nil)
	if _, err := m.Mint(login); !errors.Is(err, certminter.ErrNameRefused) {
		t.Fatalf("login host minted without People: %v", err)
	}
	lim := defaultLimits
	lim.LoginHost = login
	m = newServingMinter(fixedPool{servingPool(t, ingress.DefaultDomain)}, ingress.DefaultDomain, lim, nil)
	if _, err := m.Mint(login); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Mint("other." + ingress.DefaultDomain); !errors.Is(err, certminter.ErrNameRefused) {
		t.Fatalf("%v", err)
	}
}
