package sigv4

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

func TestCanonicalQuery(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"", ""},
		{"b=2&a=1", "a=1&b=2"},
		// Repeated keys sort by value, whatever order they came in.
		{"Filter.1.Value=b&Filter.1.Value=a&Action=X", "Action=X&Filter.1.Value=a&Filter.1.Value=b"},
		{"a=3&a=1&a=2&a=1", "a=1&a=1&a=2&a=3"},
		// Uppercase sorts before lowercase (byte order); "a" before "a-b" before "aa".
		{"aa=1&a-b=1&a=1&B=1", "B=1&a=1&a-b=1&aa=1"},
		// Keys without a value, empty values, empty parameters.
		{"uploads", "uploads="},
		{"delete=&x", "delete=&x="},
		{"a=1&&b=2&", "a=1&b=2"},
		// Encoding is normalised: unreserved characters decoded, the rest
		// uppercase %XX, a space only as %20 (a raw '+' is refused, D9).
		{"k=%7e%2fv", "k=~%2Fv"},
		{"k=a%2Bb&k2=a%20b", "k=a%2Bb&k2=a%20b"},
		{"k=a b", "k=a%20b"},
		{"%E1%88%B4=1&Z=2", "%E1%88%B4=1&Z=2"},
		{"ሴ=1", "%E1%88%B4=1"},
		{"prefix=a%20b%2F%C3%BC&list-type=2", "list-type=2&prefix=a%20b%2F%C3%BC"},
		// '=' inside a value.
		{"a==b=", "a=%3Db%3D"},
	} {
		got, err := canonicalQuery(tc.raw)
		if err != nil || got != tc.want {
			t.Errorf("canonicalQuery(%q) = %q, %v; want %q", tc.raw, got, err, tc.want)
		}
	}
}

// TestQueryRequestsAgainstGoSDK signs GET and query-API requests with
// repeated and unordered parameters, and compares the signature with
// aws-sdk-go-v2's signer over the same request.
func TestQueryRequestsAgainstGoSDK(t *testing.T) {
	for _, tc := range []struct {
		name, method, host, path, service, body string
	}{
		{"iam GET query API, unordered", "GET", "iam.amazonaws.com", "/?Version=2010-05-08&Action=ListUsers&PathPrefix=%2Fteam%2F", "iam", ""},
		{"ec2 GET, repeated filter values", "GET", "ec2.us-east-1.amazonaws.com",
			"/?Filter.1.Value.2=b&Action=DescribeInstances&Filter.1.Name=tag%3AName&Filter.1.Value.1=a%20b&Version=2016-11-15&InstanceId.2=i-1&InstanceId.1=i-2", "ec2", ""},
		{"sqs GET, repeated key", "GET", "sqs.us-east-1.amazonaws.com", "/123456789012/q?Action=ReceiveMessage&AttributeName=b&AttributeName=a&AttributeName=All", "sqs", ""},
		{"lambda REST GET", "GET", "lambda.us-east-1.amazonaws.com", "/2015-03-31/functions/?MaxItems=5&Marker=x%2By", "lambda", ""},
		{"route53 GET, path with escapes", "GET", "route53.amazonaws.com", "/2013-04-01/hostedzone/Z1%2FA/rrset?name=a.example.com.&type=A&maxitems=1", "route53", ""},
		{"sts query POST", "POST", "sts.us-east-1.amazonaws.com", "/", "sts", "Action=GetCallerIdentity&Version=2011-06-15"},
		{"sts GET query API", "GET", "sts.us-east-1.amazonaws.com", "/?Version=2011-06-15&Action=GetCallerIdentity", "sts", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			region := "us-east-1"
			hreq, err := http.NewRequest(tc.method, "https://"+tc.host+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if tc.body != "" {
				hreq.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
			}
			hash := hexSHA256([]byte(tc.body))
			err = v4.NewSigner().SignHTTP(context.Background(), aws.Credentials{
				AccessKeyID: testCreds.AccessKeyID, SecretAccessKey: testCreds.SecretAccessKey, SessionToken: testCreds.SessionToken,
			}, hreq, hash, tc.service, region, testNow)
			if err != nil {
				t.Fatal(err)
			}
			want := hreq.Header.Get("Authorization")
			signed := strings.Split(strings.Split(strings.Split(want, "SignedHeaders=")[1], ",")[0], ";")

			req := Request{Method: tc.method, Authority: tc.host, Path: tc.path}
			if tc.body != "" {
				req.Headers = append(req.Headers, Header{"content-type", "application/x-www-form-urlencoded; charset=utf-8"},
					Header{"content-length", "43"})
			}
			req.Headers = append(req.Headers, Header{"authorization", guestAuth(region, tc.service, signed...)})
			in, err := Parse(req, Options{EndOfStream: tc.body == ""})
			if err != nil {
				t.Fatal(err)
			}
			var m Mutation
			if in.Body == BodyBuffer {
				m, err = in.SignBody(testCreds, testNow, []byte(tc.body))
			} else {
				m, err = in.Sign(testCreds, testNow)
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := m.Set[0].Value; got != want {
				t.Fatalf("Authorization\n got: %s\nwant: %s", got, want)
			}
		})
	}
}

// TestRawPlusRefused pins decision D9: a raw '+' anywhere in the query is an
// error, never a guess.
func TestRawPlusRefused(t *testing.T) {
	for _, raw := range []string{"k=a+b", "a+b=1", "+", "x=1&k=+"} {
		if got, err := canonicalQuery(raw); !errors.Is(err, ErrPath) {
			t.Errorf("canonicalQuery(%q) = %q, %v; want ErrPath", raw, got, err)
		}
	}
}
