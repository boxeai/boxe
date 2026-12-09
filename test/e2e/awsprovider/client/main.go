// Command client is the caller for the aws Credential Provider end-to-end
// test (test/e2e/awsprovider_test.go). Subcommands:
//
//	client serve   block until terminated, so the test can exec into the pod
//	client setup   configure the simulator (Floci). It signs in as Floci's
//	               seeded deployer principal (enabled by
//	               FLOCI_SERVICES_IAM_SEED_DEPLOYER_PRINCIPAL, under the key ID
//	               the test configures), creates an admin user and key,
//	               deletes the deployer's key and user, then, as the admin,
//	               registers the boxe issuer as an OIDC provider, creates the
//	               role with its trust policy, and creates a user whose key
//	               pair the static-key test serves; with --policy, both get
//	               that inline permission policy. Floci's built-in test/test
//	               key is never used. Prints one JSON line with the role ARN
//	               and the static key pair (a simulator key, which the test
//	               puts in a Secret without logging it).
//	client fetch   call FetchAWSCredentials once with the pod's component
//	               certificate and print one JSON line: the status and
//	               message on refusal; on success, a hash of the access key
//	               ID (never a credential), the expiry, and the ARN that STS
//	               GetCallerIdentity reports when signed with them.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	credproviderv1 "github.com/boxeai/boxe/api/proto/boxe/credprovider/v1"
	"github.com/boxeai/boxe/internal/credprovider"
	"github.com/boxeai/boxe/internal/tlsconfig"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: client serve|setup|fetch [flags]")
		os.Exit(2)
	}
	var out any
	var err error
	switch os.Args[1] {
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		<-ctx.Done()
		return
	case "setup":
		out, err = setup(os.Args[2:])
	case "fetch":
		out, err = fetch(os.Args[2:])
	default:
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
}

// awsClient signs query-protocol calls to the simulator.
type awsClient struct {
	endpoint string
	http     *http.Client
}

func newAWSClient(endpoint, caFile string) (*awsClient, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		b, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		tc.RootCAs = x509.NewCertPool()
		if !tc.RootCAs.AppendCertsFromPEM(b) {
			return nil, errors.New("no CA certificates")
		}
	}
	return &awsClient{endpoint: strings.TrimSuffix(endpoint, "/") + "/",
		http: &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}}, nil
}

type awsError struct {
	Status  int
	Code    string `xml:"Error>Code"`
	Message string `xml:"Error>Message"`
}

func (e *awsError) Error() string { return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message) }

// call POSTs a signed query-protocol request and decodes the XML answer.
func (c *awsClient) call(ctx context.Context, creds aws.Credentials, service, version string, params url.Values, out any) error {
	params.Set("Version", version)
	body := params.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	sum := sha256.Sum256([]byte(body))
	if err := v4.NewSigner().SignHTTP(ctx, creds, req, hex.EncodeToString(sum[:]), service, "us-east-1", time.Now()); err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		e := &awsError{Status: resp.StatusCode}
		if xml.Unmarshal(b, e) != nil || e.Code == "" {
			e.Message = string(b)
		}
		return e
	}
	if out != nil {
		return xml.Unmarshal(b, out)
	}
	return nil
}

func (c *awsClient) iam(ctx context.Context, creds aws.Credentials, out any, action string, kv ...string) error {
	p := url.Values{"Action": {action}}
	for i := 0; i+1 < len(kv); i += 2 {
		p.Set(kv[i], kv[i+1])
	}
	if err := c.call(ctx, creds, "iam", "2010-05-08", p, out); err != nil {
		return fmt.Errorf("IAM %s: %w", action, err)
	}
	return nil
}

type accessKey struct {
	ID     string `xml:"CreateAccessKeyResult>AccessKey>AccessKeyId"`
	Secret string `xml:"CreateAccessKeyResult>AccessKey>SecretAccessKey"`
}

type setupResult struct {
	RoleARN         string `json:"role_arn"`
	OIDCProviderARN string `json:"oidc_provider_arn"`
	StaticKeyID     string `json:"static_access_key_id"`
	StaticSecret    string `json:"static_secret_access_key"`
	StaticUserARN   string `json:"static_user_arn"`
	DeployerRetired bool   `json:"deployer_retired"`
}

const administratorAccess = "arn:aws:iam::aws:policy/AdministratorAccess"

func setup(args []string) (*setupResult, error) {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	endpoint := fs.String("endpoint", "", "simulator endpoint")
	ca := fs.String("ca", "", "simulator CA bundle")
	deployerKey := fs.String("deployer-key-id", "", "the key ID Floci seeds its deployer principal under (secret: floci)")
	issuer := fs.String("issuer", "https://boxe-identity-issuer.boxe-system.svc", "boxe issuer URL")
	role := fs.String("role", "", "role name")
	sub := fs.String("sub", "", "trust policy StringLike pattern for <issuer host>:sub")
	perms := fs.String("policy", "", "if set, an inline IAM permission policy (JSON) given to the role and the static user")
	_ = fs.Parse(args)
	c, err := newAWSClient(*endpoint, *ca)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Bootstrap: the seeded deployer creates our admin and is then retired.
	deployer := aws.Credentials{AccessKeyID: *deployerKey, SecretAccessKey: "floci"}
	const admin = "boxe-e2e-awsp-admin"
	if err := c.iam(ctx, deployer, nil, "CreateUser", "UserName", admin); err != nil {
		return nil, err
	}
	if err := c.iam(ctx, deployer, nil, "AttachUserPolicy", "UserName", admin, "PolicyArn", administratorAccess); err != nil {
		return nil, err
	}
	var ak accessKey
	if err := c.iam(ctx, deployer, &ak, "CreateAccessKey", "UserName", admin); err != nil {
		return nil, err
	}
	if ak.ID == "" || ak.Secret == "" {
		return nil, errors.New("no admin key")
	}
	adm := aws.Credentials{AccessKeyID: ak.ID, SecretAccessKey: ak.Secret}
	r := &setupResult{}
	if err := c.iam(ctx, adm, nil, "DeleteAccessKey", "UserName", "floci-deployer", "AccessKeyId", *deployerKey); err != nil {
		return nil, err
	}
	if err := c.iam(ctx, deployer, nil, "ListUsers"); err == nil {
		return nil, errors.New("the deployer key still works after deletion")
	}
	r.DeployerRetired = true

	host := strings.TrimPrefix(*issuer, "https://")
	var oidc struct {
		ARN string `xml:"CreateOpenIDConnectProviderResult>OpenIDConnectProviderArn"`
	}
	if err := c.iam(ctx, adm, &oidc, "CreateOpenIDConnectProvider", "Url", *issuer,
		"ClientIDList.member.1", "sts.amazonaws.com",
		"ThumbprintList.member.1", strings.Repeat("0", 40)); err != nil {
		return nil, err
	}
	if oidc.ARN == "" {
		oidc.ARN = "arn:aws:iam::000000000000:oidc-provider/" + host
	}
	r.OIDCProviderARN = oidc.ARN
	trust, _ := json.Marshal(map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Federated": oidc.ARN},
			"Action":    "sts:AssumeRoleWithWebIdentity",
			"Condition": map[string]any{
				"StringEquals": map[string]any{host + ":aud": "sts.amazonaws.com"},
				"StringLike":   map[string]any{host + ":sub": *sub},
			},
		}},
	})
	var cr struct {
		ARN string `xml:"CreateRoleResult>Role>Arn"`
	}
	if err := c.iam(ctx, adm, &cr, "CreateRole", "RoleName", *role, "AssumeRolePolicyDocument", string(trust)); err != nil {
		return nil, err
	}
	r.RoleARN = cr.ARN
	if *perms != "" {
		if err := c.iam(ctx, adm, nil, "PutRolePolicy", "RoleName", *role, "PolicyName", "boxe-e2e", "PolicyDocument", *perms); err != nil {
			return nil, err
		}
	}

	const static = "boxe-e2e-awsp-static"
	if err := c.iam(ctx, adm, nil, "CreateUser", "UserName", static); err != nil {
		return nil, err
	}
	if *perms != "" {
		if err := c.iam(ctx, adm, nil, "PutUserPolicy", "UserName", static, "PolicyName", "boxe-e2e", "PolicyDocument", *perms); err != nil {
			return nil, err
		}
	}
	var sk accessKey
	if err := c.iam(ctx, adm, &sk, "CreateAccessKey", "UserName", static); err != nil {
		return nil, err
	}
	id, err := callerIdentity(ctx, c, aws.Credentials{AccessKeyID: sk.ID, SecretAccessKey: sk.Secret})
	if err != nil {
		return nil, fmt.Errorf("static key: %w", err)
	}
	r.StaticKeyID, r.StaticSecret, r.StaticUserARN = sk.ID, sk.Secret, id
	return r, nil
}

func callerIdentity(ctx context.Context, c *awsClient, creds aws.Credentials) (string, error) {
	var out struct {
		ARN string `xml:"GetCallerIdentityResult>Arn"`
	}
	if err := c.call(ctx, creds, "sts", "2011-06-15", url.Values{"Action": {"GetCallerIdentity"}}, &out); err != nil {
		return "", err
	}
	return out.ARN, nil
}

type fetchResult struct {
	OK          bool              `json:"ok"`
	Code        string            `json:"code"`
	Reason      string            `json:"reason,omitempty"`
	Domain      string            `json:"domain,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	Details     int               `json:"details"`
	Message     string            `json:"message,omitempty"`
	HTTPStatus  int               `json:"http_status,omitempty"`
	KeyIDSHA256 string            `json:"key_id_sha256,omitempty"`
	HasSecret   bool              `json:"has_secret"`
	HasSession  bool              `json:"has_session_token"`
	Expire      string            `json:"expire_time,omitempty"`
	CallerARN   string            `json:"caller_arn,omitempty"`
	CallerError string            `json:"caller_error,omitempty"`
	// With --reveal only, for a leak scan that must know what to look for.
	Revealed *revealed `json:"revealed,omitempty"`
}

type revealed struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token"`
}

func fetch(args []string) (*fetchResult, error) {
	fs := flag.NewFlagSet("fetch", flag.ExitOnError)
	addr := fs.String("addr", "", "provider address (default: the aws provider for a role, the k8s provider for static keys)")
	certFile := fs.String("cert-file", "/var/run/boxe-id/tls.crt", "component certificate chain PEM")
	keyFile := fs.String("key-file", "/var/run/boxe-id/tls.key", "component private key PEM")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component trust bundle")
	td := fs.String("trust-domain", "boxe.local", "trust domain")
	sandbox := fs.String("sandbox", "", "Sandbox SPIFFE ID")
	name := fs.String("sandbox-name", "", "")
	uid := fs.String("sandbox-uid", "", "")
	role := fs.String("role-arn", "", "a role: the URI boxe-secret://aws.boxe.dev/role/<arn>")
	secretNS := fs.String("secret-namespace", "", "static keys: the URI boxe-secret://k8s.boxe.dev/<namespace>/<name>")
	secretName := fs.String("secret-name", "", "static keys")
	rawURI := fs.String("uri", "", "the credential URI as is (overrides --role-arn and --secret-*)")
	verify := fs.String("verify-endpoint", "", "if set, call STS GetCallerIdentity here with the credentials")
	ca := fs.String("ca", "", "CA bundle for --verify-endpoint")
	reveal := fs.Bool("reveal", false, "print the credentials themselves (a test's leak scan needs them; never for logging)")
	_ = fs.Parse(args)

	src, err := tlsconfig.NewSource(*certFile, *keyFile, *trust)
	if err != nil {
		return nil, err
	}
	uri := *rawURI
	if uri == "" && *role != "" {
		uri = "boxe-secret://aws.boxe.dev/role/" + *role
	} else if uri == "" {
		uri = "boxe-secret://k8s.boxe.dev/" + *secretNS + "/" + *secretName
	}
	// Static keys are the k8s provider's.
	serverID, err := credprovider.AWSServerID(*td, "boxe-system")
	defaultAddr := "boxe-credprovider-aws.boxe-system.svc:9443"
	// The server is pinned by the address when one is given (to send a URI
	// to the provider of the other kind), else by the URI's provider.
	if (*addr == "" && strings.HasPrefix(uri, "boxe-secret://k8s.boxe.dev/")) || strings.HasPrefix(*addr, "boxe-credprovider-k8s.") {
		serverID, err = credprovider.ServerID(*td, "boxe-system")
		defaultAddr = "boxe-credprovider-k8s.boxe-system.svc:9443"
	}
	if err != nil {
		return nil, err
	}
	if *addr == "" {
		*addr = defaultAddr
	}
	conn, err := grpc.NewClient(*addr, grpc.WithTransportCredentials(credentials.NewTLS(src.ClientConfig(tlsconfig.AuthorizeIDs(serverID)))))
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := credproviderv1.NewCredentialProviderServiceClient(conn).FetchAWSCredentials(ctx, &credproviderv1.FetchAWSCredentialsRequest{
		Uri: uri, SandboxSpiffeId: *sandbox, SandboxName: *name, SandboxUid: *uid,
	})
	st := status.Convert(err)
	r := &fetchResult{OK: err == nil, Code: st.Code().String(), Details: len(st.Details())}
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
	sum := sha256.Sum256([]byte(resp.GetAccessKeyId()))
	r.KeyIDSHA256 = hex.EncodeToString(sum[:])
	r.HasSecret, r.HasSession = resp.GetSecretAccessKey() != "", resp.GetSessionToken() != ""
	if resp.GetExpireTime() != nil {
		r.Expire = resp.GetExpireTime().AsTime().UTC().Format(time.RFC3339)
	}
	if *reveal {
		r.Revealed = &revealed{resp.GetAccessKeyId(), resp.GetSecretAccessKey(), resp.GetSessionToken()}
	}
	if *verify != "" {
		c, err := newAWSClient(*verify, *ca)
		if err != nil {
			return nil, err
		}
		vctx, vcancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer vcancel()
		arn, err := callerIdentity(vctx, c, aws.Credentials{AccessKeyID: resp.GetAccessKeyId(), SecretAccessKey: resp.GetSecretAccessKey(), SessionToken: resp.GetSessionToken()})
		var ae *awsError
		switch {
		case errors.As(err, &ae):
			r.CallerError = ae.Code
		case err != nil:
			r.CallerError = "transport"
		}
		r.CallerARN = arn
	}
	return r, nil
}
