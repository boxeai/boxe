package sigv4

import (
	"encoding/base64"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// sdkFixture is a file written by a generator under testdata/gen/.
type sdkFixture struct {
	SDK      string            `json:"sdk"`
	Versions map[string]string `json:"versions"`
	Cases    []struct {
		Name        string         `json:"name"`
		Placeholder sdkCredentials `json:"placeholder_credentials"`
		Real        sdkCredentials `json:"real_credentials"`
		Guest       sdkRequest     `json:"placeholder"`
		Want        sdkRequest     `json:"real"`
	} `json:"cases"`
}

type sdkCredentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token"`
}

type sdkRequest struct {
	Method  string      `json:"method"`
	URL     string      `json:"url"`
	Headers [][2]string `json:"headers"`
	Body    string      `json:"body_base64"`
}

func (r sdkRequest) request(t *testing.T) (Request, []byte) {
	t.Helper()
	rest, ok := strings.CutPrefix(r.URL, "https://")
	if !ok {
		t.Fatalf("url %q is not https", r.URL)
	}
	i := strings.IndexAny(rest, "/?")
	authority, path := rest, "/"
	if i >= 0 {
		authority, path = rest[:i], rest[i:]
		if path[0] == '?' {
			path = "/" + path
		}
	}
	req := Request{Method: r.Method, Authority: authority, Path: path}
	for _, h := range r.Headers {
		req.Headers = append(req.Headers, Header{Name: h[0], Value: h[1]})
	}
	body, err := base64.StdEncoding.DecodeString(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return req, body
}

func headerSet(hs []Header) []string {
	out := make([]string, 0, len(hs))
	for _, h := range hs {
		out = append(out, strings.ToLower(h.Name)+": "+h.Value)
	}
	slices.Sort(out)
	return out
}

// TestSDKRoundTrip re-signs requests that the Go, Python and JavaScript AWS
// SDKs made with Placeholder keys, using the "real" keys and the time the
// same SDK signed with them, and requires the result to equal, header for
// header, what that SDK sent with the real keys.
func TestSDKRoundTrip(t *testing.T) {
	files, err := filepath.Glob("testdata/sdk/*.json")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"testdata/sdk/go.json", "testdata/sdk/js.json", "testdata/sdk/python.json"}
	if !slices.Equal(files, want) {
		t.Fatalf("fixtures %v, want %v", files, want)
	}
	for _, file := range files {
		var f sdkFixture
		readJSON(t, file, &f)
		if len(f.Cases) == 0 {
			t.Fatalf("%s: no cases", file)
		}
		passed := 0
		modes := map[string]int{}
		for _, c := range f.Cases {
			t.Run(f.SDK+"/"+c.Name, func(t *testing.T) {
				greq, gbody := c.Guest.request(t)
				rreq, rbody := c.Want.request(t)
				if greq.Method != rreq.Method || greq.Authority != rreq.Authority || greq.Path != rreq.Path || string(gbody) != string(rbody) {
					t.Fatalf("the SDK's two requests differ beyond signing:\n%s %s\n%s %s", greq.Method, c.Guest.URL, rreq.Method, c.Want.URL)
				}
				in, err := Parse(greq, Options{EndOfStream: len(gbody) == 0})
				if err != nil {
					t.Fatalf("Parse: %v", err)
				}
				var now time.Time
				for _, h := range rreq.Headers {
					if strings.EqualFold(h.Name, "x-amz-date") {
						if now, err = time.Parse(timeLayout, h.Value); err != nil {
							t.Fatal(err)
						}
					}
				}
				creds := Credentials{AccessKeyID: c.Real.AccessKeyID, SecretAccessKey: c.Real.SecretAccessKey, SessionToken: c.Real.SessionToken}
				var m Mutation
				switch in.Body {
				case BodyStream:
					m, err = in.Sign(creds, now)
					modes["stream:"+in.PayloadHash[:min(len(in.PayloadHash), 18)]]++
				case BodyBuffer:
					m, err = in.SignBody(creds, now, gbody)
					modes["buffer"]++
				}
				if err != nil {
					t.Fatalf("sign: %v", err)
				}
				got, exp := headerSet(m.Apply(greq.Headers)), headerSet(rreq.Headers)
				if !slices.Equal(got, exp) {
					t.Fatalf("re-signed headers differ from the SDK's\n got: %q\nwant: %q", got, exp)
				}
				passed++
			})
		}
		t.Logf("%s (%v): %d of %d requests re-signed to the SDK's own output; body modes %v", f.SDK, sdkVersion(f), passed, len(f.Cases), modes)
	}
}

func sdkVersion(f sdkFixture) string {
	for _, k := range []string{"github.com/aws/aws-sdk-go-v2/service/s3", "botocore", "@aws-sdk/client-s3"} {
		if v, ok := f.Versions[k]; ok {
			return k + " " + v
		}
	}
	return "?"
}
