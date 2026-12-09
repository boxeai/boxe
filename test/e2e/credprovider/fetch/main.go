// Command fetch is the client for the Credential Provider end-to-end test
// (test/e2e/credprovider_test.go). It stands in for the Egress Gateway's
// ext_proc:
//
//	fetch serve   block until terminated, so the test can exec into the pod
//	fetch call    call FetchCredential once with the pod's component
//	              certificate and print one JSON line: the status code and
//	              the gateway's HTTP status on refusal (with any status
//	              details, which a provider no longer sends), or on success
//	              the SHA-256 and length of the value (never the value
//	              itself).
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	credproviderv1 "github.com/boxeai/boxe/api/proto/boxe/credprovider/v1"
	"github.com/boxeai/boxe/internal/credprovider"
	"github.com/boxeai/boxe/internal/tlsconfig"
)

type result struct {
	OK          bool              `json:"ok"`
	Code        string            `json:"code"`
	Reason      string            `json:"reason,omitempty"`
	Domain      string            `json:"domain,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	Details     int               `json:"details"`
	Message     string            `json:"message,omitempty"`
	HTTPStatus  int               `json:"http_status,omitempty"`
	ValueSHA256 string            `json:"value_sha256,omitempty"`
	ValueLen    int               `json:"value_len,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: fetch serve|call [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		<-ctx.Done()
	case "call":
		r, err := call(os.Args[2:])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_ = json.NewEncoder(os.Stdout).Encode(r)
	default:
		os.Exit(2)
	}
}

func call(args []string) (*result, error) {
	fs := flag.NewFlagSet("call", flag.ExitOnError)
	addr := fs.String("addr", "boxe-credprovider-k8s.boxe-system.svc:9443", "provider address")
	certFile := fs.String("cert-file", "/var/run/boxe-id/tls.crt", "component certificate chain PEM")
	keyFile := fs.String("key-file", "/var/run/boxe-id/tls.key", "component private key PEM")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component trust bundle")
	td := fs.String("trust-domain", "boxe.local", "trust domain")
	sandbox := fs.String("sandbox", "", "sandbox SPIFFE ID")
	ns := fs.String("namespace", "", "Secret namespace")
	name := fs.String("name", "", "Secret name")
	key := fs.String("key", "", "Secret key")
	rawURI := fs.String("uri", "", "the credential URI as is (overrides --namespace, --name and --key)")
	_ = fs.Parse(args)

	src, err := tlsconfig.NewSource(*certFile, *keyFile, *trust)
	if err != nil {
		return nil, err
	}
	serverID, err := credprovider.ServerID(*td, "boxe-system")
	if err != nil {
		return nil, err
	}
	conn, err := grpc.NewClient(*addr, grpc.WithTransportCredentials(credentials.NewTLS(src.ClientConfig(tlsconfig.AuthorizeIDs(serverID)))))
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	uri := *rawURI
	if uri == "" {
		uri = "boxe-secret://k8s.boxe.dev/" + *ns + "/" + *name + "/" + *key
	}
	resp, err := credproviderv1.NewCredentialProviderServiceClient(conn).FetchSecret(ctx, &credproviderv1.FetchSecretRequest{
		SandboxSpiffeId: *sandbox, Uri: uri,
	})
	st := status.Convert(err)
	r := &result{OK: err == nil, Code: st.Code().String(), Details: len(st.Details())}
	if err != nil {
		r.Message = st.Message()
		r.HTTPStatus = credprovider.HTTPStatus(err)
		for _, d := range st.Details() {
			if info, ok := d.(*errdetails.ErrorInfo); ok {
				r.Reason, r.Domain, r.Metadata = info.Reason, info.Domain, info.Metadata
			}
		}
		return r, nil
	}
	sum := sha256.Sum256(resp.GetOpaqueBytes())
	r.ValueSHA256, r.ValueLen = hex.EncodeToString(sum[:]), len(resp.GetOpaqueBytes())
	return r, nil
}
