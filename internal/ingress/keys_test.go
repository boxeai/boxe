package ingress

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/samueltorres/boxe/internal/sandboxtoken"
)

func TestKeySetFetch(t *testing.T) {
	k, err := sandboxtoken.GenerateKey(2048, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pool, _ := sandboxtoken.NewPool(k)
	jwks, _ := pool.JWKS()
	var iss string
	docIssuer := ""
	jwksURI := ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case sandboxtoken.DiscoveryPath:
			_, _ = w.Write([]byte(`{"issuer":"` + docIssuer + `","jwks_uri":"` + jwksURI + `"}`))
		case sandboxtoken.JWKSPath:
			_, _ = w.Write(jwks)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	iss = srv.URL
	ks := &KeySet{Issuer: iss, Client: srv.Client()}
	docIssuer, jwksURI = iss, iss+sandboxtoken.JWKSPath
	keys, err := ks.Fetch(context.Background())
	if err != nil || keys[k.ID] == nil {
		t.Fatalf("keys %v %v", keys, err)
	}
	docIssuer = "https://elsewhere.example"
	if _, err := ks.Fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "issuer") {
		t.Fatalf("other issuer accepted: %v", err)
	}
	docIssuer, jwksURI = iss, "https://elsewhere.example/jwks"
	if _, err := ks.Fetch(context.Background()); err == nil {
		t.Fatal("jwks_uri outside the issuer accepted")
	}
	// Without the CA the handshake fails.
	bad := &KeySet{Issuer: iss, CAFile: "/nonexistent"}
	if _, err := bad.Fetch(context.Background()); err == nil {
		t.Fatal("fetched without a CA")
	}
	// Run keeps the last good set across failures.
	docIssuer, jwksURI = iss, iss+sandboxtoken.JWKSPath
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fetched := make(chan error, 8)
	ks = &KeySet{Issuer: iss, Client: srv.Client(), Refresh: 20 * time.Millisecond, OnFetch: func(_ int, err error) { fetched <- err }}
	go ks.Run(ctx)
	if err := <-fetched; err != nil || len(ks.Keys()) != 1 {
		t.Fatalf("first fetch %v %v", err, ks.Keys())
	}
	docIssuer = "https://elsewhere.example"
	for err := range fetched {
		if err != nil {
			break
		}
	}
	if len(ks.Keys()) != 1 {
		t.Fatal("a failed fetch dropped the keys")
	}
}

func TestStripped(t *testing.T) {
	for _, n := range []string{"boxe-caller", "Boxe-Sandbox-Token", "x-boxe-x", "X-Forwarded-User", "x-forwarded-client-cert",
		"x-auth-request-email", "x-remote-user", "remote-user", "x-ssl-client-s-dn"} {
		if !Stripped(n) {
			t.Errorf("%s kept", n)
		}
	}
	for _, n := range []string{"authorization", "cookie", "x-forwarded-for", "x-forwarded-proto", "x-request-id", "content-type", "host"} {
		if Stripped(n) {
			t.Errorf("%s stripped", n)
		}
	}
}
