// Command gen records requests made by aws-sdk-go-v2 for the sigv4 round-trip
// tests. Each operation runs twice, once with Placeholder credentials and once
// with the "real" ones (also fake), through an HTTP client that captures the
// request and answers 200 without touching the network. The output is the
// fixture file ../../sdk/go.json.
//
// Run it with ../run.sh, which pins the toolchain in a container.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime/debug"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsmiddleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	ddbtypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

type creds struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token,omitempty"`
}

// Never test/test: the AWS simulator the e2e suites use treats that pair as admin.
var (
	placeholder      = creds{"AKIDBOXEPLACEHOLDER", "boxe-placeholder-secret-not-a-real-key", ""}
	placeholderToken = "boxe-placeholder-session-token"
	real             = creds{"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", ""}
	realToken        = "FwoGZXIvYXdzEXAMPLE//////////wEaDEXAMPLESESSIONTOKEN+/=="
)

type variant struct {
	name              string
	guestTok, realTok string
}

var variants = []variant{
	{"role", "", realToken},
	{"static", "", ""},
	{"guest-token-role", placeholderToken, realToken},
	{"guest-token-static", placeholderToken, ""},
}

type wireRequest struct {
	Method  string      `json:"method"`
	URL     string      `json:"url"`
	Headers [][2]string `json:"headers"`
	Body    string      `json:"body_base64"`
}

type fixtureCase struct {
	Name        string      `json:"name"`
	Placeholder creds       `json:"placeholder_credentials"`
	Real        creds       `json:"real_credentials"`
	Guest       wireRequest `json:"placeholder"`
	Want        wireRequest `json:"real"`
}

type fixture struct {
	SDK      string            `json:"sdk"`
	Versions map[string]string `json:"versions"`
	Cases    []fixtureCase     `json:"cases"`
}

// capture is an HTTP client that records the request and returns 200.
type capture struct{ got []wireRequest }

func (c *capture) Do(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		var err error
		if body, err = io.ReadAll(r.Body); err != nil {
			return nil, err
		}
	}
	w := wireRequest{Method: r.Method, URL: "https://" + r.Host + r.URL.RequestURI(), Body: base64.StdEncoding.EncodeToString(body)}
	if r.Host == "" {
		w.URL = "https://" + r.URL.Host + r.URL.RequestURI()
	}
	names := make([]string, 0, len(r.Header))
	for k := range r.Header {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		for _, v := range r.Header[k] {
			w.Headers = append(w.Headers, [2]string{k, v})
		}
	}
	// net/http writes these from fields, not from Header.
	if r.ContentLength > 0 {
		w.Headers = append(w.Headers, [2]string{"Content-Length", fmt.Sprint(r.ContentLength)})
	}
	for _, te := range r.TransferEncoding {
		w.Headers = append(w.Headers, [2]string{"Transfer-Encoding", te})
	}
	c.got = append(c.got, w)
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
}

// fixedInvocationID replaces the random amz-sdk-invocation-id, which is
// signed, so the placeholder and real runs send the same headers.
func fixedInvocationID(s *middleware.Stack) error {
	return s.Build.Insert(middleware.BuildMiddlewareFunc("FixedInvocationID",
		func(ctx context.Context, in middleware.BuildInput, next middleware.BuildHandler) (middleware.BuildOutput, middleware.Metadata, error) {
			if req, ok := in.Request.(*smithyhttp.Request); ok && req.Header.Get("Amz-Sdk-Invocation-Id") != "" {
				req.Header.Set("Amz-Sdk-Invocation-Id", "00000000-0000-4000-8000-000000000000")
			}
			return next.HandleBuild(ctx, in)
		}), (&awsmiddleware.ClientRequestID{}).ID(), middleware.After)
}

type op struct {
	name string
	run  func(ctx context.Context, cfg aws.Config) error
}

func s3op(name string, opt func(*s3.Options), call func(context.Context, *s3.Client) error) op {
	return op{name, func(ctx context.Context, cfg aws.Config) error {
		c := s3.NewFromConfig(cfg, func(o *s3.Options) {
			if opt != nil {
				opt(o)
			}
		})
		return call(ctx, c)
	}}
}

// onlyReader hides Seek, so the SDK has to stream the body.
type onlyReader struct{ io.Reader }

var ops = []op{
	s3op("s3-put-object", nil, func(ctx context.Context, c *s3.Client) error {
		_, err := c.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String("boxe-fixtures"), Key: aws.String("dir/hello world+ü~!.txt"),
			Body: bytes.NewReader([]byte("hello, world\n")), ContentType: aws.String("text/plain"),
			Metadata: map[string]string{"note": "  spaced   value  "}})
		return err
	}),
	s3op("s3-put-object-unseekable", nil, func(ctx context.Context, c *s3.Client) error {
		_, err := c.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String("boxe-fixtures"), Key: aws.String("stream.bin"),
			Body: onlyReader{bytes.NewReader(bytes.Repeat([]byte("x"), 9000))}, ContentLength: aws.Int64(9000)})
		return err
	}),
	s3op("s3-get-object", nil, func(ctx context.Context, c *s3.Client) error {
		_, err := c.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String("boxe-fixtures"), Key: aws.String("a/b c/d%e.txt"),
			Range: aws.String("bytes=0-9"), ResponseContentType: aws.String("text/plain; charset=utf-8"),
			ResponseContentDisposition: aws.String(`attachment; filename="x y.txt"`)})
		return err
	}),
	s3op("s3-list-objects-v2", nil, func(ctx context.Context, c *s3.Client) error {
		_, err := c.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String("boxe-fixtures"), Prefix: aws.String("a b/ü"),
			Delimiter: aws.String("/"), MaxKeys: aws.Int32(7), StartAfter: aws.String("a b/=&?"), EncodingType: s3types.EncodingTypeUrl})
		return err
	}),
	s3op("s3-list-objects-path-style", func(o *s3.Options) { o.UsePathStyle = true }, func(ctx context.Context, c *s3.Client) error {
		_, err := c.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String("boxe-fixtures"), Prefix: aws.String("p/"), FetchOwner: aws.Bool(true)})
		return err
	}),
	s3op("s3-get-object-dualstack", func(o *s3.Options) { o.EndpointOptions.UseDualStackEndpoint = aws.DualStackEndpointStateEnabled }, func(ctx context.Context, c *s3.Client) error {
		_, err := c.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String("boxe-fixtures"), Key: aws.String("k")})
		return err
	}),
	s3op("s3-head-object-fips", func(o *s3.Options) { o.EndpointOptions.UseFIPSEndpoint = aws.FIPSEndpointStateEnabled }, func(ctx context.Context, c *s3.Client) error {
		_, err := c.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String("boxe-fixtures"), Key: aws.String("k")})
		return err
	}),
	s3op("s3-delete-objects", nil, func(ctx context.Context, c *s3.Client) error {
		_, err := c.DeleteObjects(ctx, &s3.DeleteObjectsInput{Bucket: aws.String("boxe-fixtures"), Delete: &s3types.Delete{
			Objects: []s3types.ObjectIdentifier{{Key: aws.String("one")}, {Key: aws.String("two")}}}})
		return err
	}),
	s3op("s3-create-multipart-upload", nil, func(ctx context.Context, c *s3.Client) error {
		_, err := c.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String("boxe-fixtures"), Key: aws.String("big.bin")})
		return err
	}),
	{"sts-get-caller-identity", func(ctx context.Context, cfg aws.Config) error {
		_, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		return err
	}},
	{"sts-get-caller-identity-fips", func(ctx context.Context, cfg aws.Config) error {
		_, err := sts.NewFromConfig(cfg, func(o *sts.Options) { o.EndpointOptions.UseFIPSEndpoint = aws.FIPSEndpointStateEnabled }).
			GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		return err
	}},
	{"sts-get-caller-identity-global", func(ctx context.Context, cfg aws.Config) error {
		cfg.Region = "aws-global"
		_, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		return err
	}},
	{"dynamodb-get-item", func(ctx context.Context, cfg aws.Config) error {
		_, err := dynamodb.NewFromConfig(cfg).GetItem(ctx, &dynamodb.GetItemInput{TableName: aws.String("boxe"),
			Key: map[string]ddbtypes.AttributeValue{"pk": &ddbtypes.AttributeValueMemberS{Value: "a b"}}})
		return err
	}},
	{"ec2-describe-instances", func(ctx context.Context, cfg aws.Config) error {
		_, err := ec2.NewFromConfig(cfg).DescribeInstances(ctx, &ec2.DescribeInstancesInput{
			Filters: []ec2types.Filter{
				{Name: aws.String("tag:Name"), Values: []string{"b", "a", "a b"}},
				{Name: aws.String("instance-state-name"), Values: []string{"running"}},
			},
			InstanceIds: []string{"i-2", "i-1"}})
		return err
	}},
	{"lambda-list-functions", func(ctx context.Context, cfg aws.Config) error {
		_, err := lambda.NewFromConfig(cfg).ListFunctions(ctx, &lambda.ListFunctionsInput{MaxItems: aws.Int32(5), Marker: aws.String("m/+ =")})
		return err
	}},
	{"iam-list-users", func(ctx context.Context, cfg aws.Config) error {
		_, err := iam.NewFromConfig(cfg).ListUsers(ctx, &iam.ListUsersInput{PathPrefix: aws.String("/team/")})
		return err
	}},
	{"route53-list-hosted-zones", func(ctx context.Context, cfg aws.Config) error {
		_, err := route53.NewFromConfig(cfg).ListHostedZones(ctx, &route53.ListHostedZonesInput{MaxItems: aws.Int32(3)})
		return err
	}},
}

func record(ctx context.Context, o op, c creds) (wireRequest, error) {
	cap := &capture{}
	cfg := aws.Config{
		Region:           "us-west-2",
		Credentials:      credentials.NewStaticCredentialsProvider(c.AccessKeyID, c.SecretAccessKey, c.SessionToken),
		HTTPClient:       cap,
		RetryMaxAttempts: 1,
		APIOptions:       []func(*middleware.Stack) error{fixedInvocationID},
	}
	if strings.HasSuffix(o.name, "-fips") {
		cfg.Region = "us-east-1"
	}
	_ = o.run(ctx, cfg) // the empty 200 often fails to deserialise; only the request matters
	if len(cap.got) != 1 {
		return wireRequest{}, fmt.Errorf("%s: captured %d requests", o.name, len(cap.got))
	}
	return cap.got[0], nil
}

func main() {
	ctx := context.Background()
	f := fixture{SDK: "aws-sdk-go-v2", Versions: map[string]string{}}
	if bi, ok := debug.ReadBuildInfo(); ok {
		f.Versions["go"] = bi.GoVersion
		for _, d := range bi.Deps {
			if strings.HasPrefix(d.Path, "github.com/aws/") {
				f.Versions[d.Path] = d.Version
			}
		}
	}
	for _, o := range ops {
		for _, v := range variants {
			g, r := placeholder, real
			g.SessionToken, r.SessionToken = v.guestTok, v.realTok
			gw, err := record(ctx, o, g)
			if err != nil {
				fail(err)
			}
			rw, err := record(ctx, o, r)
			if err != nil {
				fail(err)
			}
			f.Cases = append(f.Cases, fixtureCase{Name: o.name + "/" + v.name, Placeholder: g, Real: r, Guest: gw, Want: rw})
		}
	}
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")
	if err := out.Encode(f); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
