// Command peer is the test component for the component identity end-to-end
// test. It serves HTTPS with internal/tlsconfig's server configuration and
// calls other peers with its client configuration, logging one JSON line per
// event so the test can read what happened from the pod logs:
//
//	event=rotated      a new certificate was loaded (the first one included)
//	event=served       a client passed mTLS and authorisation
//	event=refused      a client failed the handshake (untrusted or unauthorised)
//	event=call_ok      a call to a peer succeeded; peer_id is the server's ID
//	event=call_failed  a call failed
//
// Every call opens a new connection, so each one is a fresh handshake with the
// certificate current at that moment.
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"flag"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/samueltorres/boxe/internal/spiffeid"
	"github.com/samueltorres/boxe/internal/tlsconfig"
)

type target struct {
	addr string
	id   spiffeid.ID
}

func main() {
	listen := flag.String("listen", ":8443", "listen address")
	cred := flag.String("credential-bundle", "/var/run/boxe-id/credentialbundle.pem", "podCertificate credential bundle")
	trust := flag.String("trust-bundle", "/var/run/boxe-id/ca.pem", "ClusterTrustBundle projection")
	allow := flag.String("allow", "", "comma-separated SPIFFE IDs allowed to call this peer; \"any\" allows every ID in the trust bundle")
	dial := flag.String("dial", "", "comma-separated host:port=spiffe-id targets to call")
	interval := flag.Duration("interval", 10*time.Second, "time between calls")
	flag.Parse()
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	src, err := tlsconfig.NewSource(*cred, *trust, tlsconfig.WithOnRotate(func(l *x509.Certificate) {
		id, _ := spiffeid.FromCertificate(l)
		slog.Info("certificate loaded", "event", "rotated", "id", id.String(), "serial", l.SerialNumber.Text(16),
			"not_before", l.NotBefore.UTC().Format(time.RFC3339), "not_after", l.NotAfter.UTC().Format(time.RFC3339))
	}))
	if err != nil {
		slog.Error("loading identity", "err", err)
		os.Exit(1)
	}

	var authz tlsconfig.Authorizer
	if *allow == "any" {
		authz = tlsconfig.AuthorizeMatch(func(spiffeid.ID) bool { return true })
	} else {
		var ids []spiffeid.ID
		for s := range strings.SplitSeq(*allow, ",") {
			if s = strings.TrimSpace(s); s != "" {
				ids = append(ids, spiffeid.MustParse(s))
			}
		}
		authz = tlsconfig.AuthorizeIDs(ids...)
	}

	var targets []target
	for s := range strings.SplitSeq(*dial, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		addr, id, ok := strings.Cut(s, "=")
		if !ok {
			log.Fatalf("bad --dial entry %q", s)
		}
		targets = append(targets, target{addr, spiffeid.MustParse(id)})
	}

	srv := &http.Server{
		Addr:      *listen,
		TLSConfig: src.ServerConfig(authz),
		ErrorLog:  log.New(refusalWriter{}, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			client, _ := tlsconfig.PeerID(r.TLS)
			me := src.Leaf()
			var node, nodeUID string
			if p, err := tlsconfig.PeerPodIdentity(r.TLS); err == nil {
				node, nodeUID = p.NodeName, p.NodeUID
			} else {
				slog.Info("no pod identity", "event", "no_pod_identity", "err", err.Error())
			}
			slog.Info("served", "event", "served", "client_id", client.String(), "client_serial", r.TLS.PeerCertificates[0].SerialNumber.Text(16),
				"client_node", node, "client_node_uid", nodeUID)
			_ = json.NewEncoder(w).Encode(map[string]string{"server_serial": me.SerialNumber.Text(16), "client_id": client.String()})
		}),
	}
	go func() {
		if err := srv.ListenAndServeTLS("", ""); err != nil {
			slog.Error("server", "err", err)
			os.Exit(1)
		}
	}()

	for t := time.NewTicker(*interval); ; <-t.C {
		for _, tg := range targets {
			call(src, tg)
		}
	}
}

func call(src *tlsconfig.Source, tg target) {
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   src.ClientConfig(tlsconfig.AuthorizeIDs(tg.id)),
			DisableKeepAlives: true,
			ForceAttemptHTTP2: true,
		},
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+tg.addr+"/", nil)
	resp, err := client.Do(req)
	mySerial := src.Leaf().SerialNumber.Text(16)
	if err != nil {
		slog.Info("call failed", "event", "call_failed", "target", tg.addr, "want_id", tg.id.String(), "my_serial", mySerial, "err", err.Error())
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	peer, _ := tlsconfig.PeerID(resp.TLS)
	slog.Info("call ok", "event", "call_ok", "target", tg.addr, "peer_id", peer.String(),
		"peer_serial", resp.TLS.PeerCertificates[0].SerialNumber.Text(16), "my_serial", mySerial,
		"status", resp.StatusCode, "body", strings.TrimSpace(string(body)))
}

// refusalWriter turns net/http's handshake error lines into events.
type refusalWriter struct{}

func (refusalWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	ev := "server_error"
	if strings.Contains(msg, "TLS handshake error") {
		ev = "refused"
	}
	slog.Info("server", "event", ev, "err", msg)
	return len(p), nil
}
