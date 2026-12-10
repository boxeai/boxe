package sigv4

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
	"time"
)

// vectorContext is a test case's context.json.
type vectorContext struct {
	Credentials struct {
		AccessKeyID     string `json:"access_key_id"`
		SecretAccessKey string `json:"secret_access_key"`
		Token           string `json:"token"`
	} `json:"credentials"`
	Normalize        bool      `json:"normalize"`
	Region           string    `json:"region"`
	Service          string    `json:"service"`
	SignBody         bool      `json:"sign_body"`
	Timestamp        time.Time `json:"timestamp"`
	OmitSessionToken bool      `json:"omit_session_token"`
}

// parseRawRequest reads an HTTP/1.1 request in the suite's request.txt
// format. The request target may contain raw spaces; header lines starting
// with whitespace continue the previous header.
func parseRawRequest(t *testing.T, raw string) (method, target string, headers []Header, body string) {
	t.Helper()
	head, body, _ := strings.Cut(raw, "\n\n")
	lines := strings.Split(head, "\n")
	method, rest, _ := strings.Cut(lines[0], " ")
	i := strings.LastIndex(rest, " HTTP/")
	if i < 0 {
		t.Fatalf("bad request line %q", lines[0])
	}
	target = rest[:i]
	for _, l := range lines[1:] {
		if l == "" {
			continue
		}
		if l[0] == ' ' || l[0] == '\t' {
			headers[len(headers)-1].Value += " " + l
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			t.Fatalf("bad header line %q", l)
		}
		headers = append(headers, Header{Name: k, Value: v})
	}
	return method, target, headers, body
}

// TestAWSTestSuite runs AWS's published SigV4 test suite (header signing)
// through the public path: the unsigned request gets a placeholder
// Authorization over the same headers the reference signer signs, is parsed,
// and is re-signed with the suite's credentials and time. The canonical
// request, string to sign and signature must equal the suite's.
func loadVectorArchive(t *testing.T, archivePath string) (dirs []string, files map[string]string) {
	t.Helper()
	f, err := os.Open(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	files = map[string]string{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		clean := path.Clean(hdr.Name)
		files[clean] = string(b)
		if path.Base(clean) == "context.json" {
			dirs = append(dirs, path.Dir(clean))
		}
	}
	slices.Sort(dirs)
	return dirs, files
}

func TestAWSTestSuite(t *testing.T) {
	dirs, files := loadVectorArchive(t, "testdata/aws-sig-v4-test-suite/v4.tar.gz")
	if len(dirs) != 38 {
		t.Fatalf("got %d vectors, want 38", len(dirs))
	}
	readMem := func(t *testing.T, name string) string {
		t.Helper()
		v, ok := files[name]
		if !ok {
			t.Fatalf("missing archive entry %q", name)
		}
		return v
	}
	ran := 0
	for _, dir := range dirs {
		t.Run(path.Base(dir), func(t *testing.T) {
			var vc vectorContext
			if err := json.Unmarshal([]byte(readMem(t, path.Join(dir, "context.json"))), &vc); err != nil {
				t.Fatalf("context.json: %v", err)
			}
			raw := readMem(t, path.Join(dir, "request.txt"))
			method, target, headers, body := parseRawRequest(t, raw)

			if vc.SignBody {
				sum := sha256.Sum256([]byte(body))
				headers = append(headers, Header{Name: "x-amz-content-sha256", Value: hex.EncodeToString(sum[:])})
			}
			var names []string
			var authority string
			for _, h := range headers {
				n := strings.ToLower(h.Name)
				if n == "host" {
					authority = h.Value
				}
				if !slices.Contains(names, n) {
					names = append(names, n)
				}
			}
			names = append(names, "x-amz-date")
			slices.Sort(names)
			names = slices.Compact(names)
			headers = append(headers, Header{Name: "Authorization", Value: placeholderAuth(vc.Timestamp, vc.Region, vc.Service, names)})

			in, err := Parse(Request{Method: method, Authority: authority, Path: target, Headers: headers},
				Options{EndOfStream: body == "", Endpoint: &Endpoint{Region: vc.Region, Service: vc.Service}})
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if !vc.Normalize {
				// The suite's unnormalised cases are the S3 path rules.
				path, _, _ := strings.Cut(target, "?")
				in.normalize = false
				if in.uri, err = canonicalURI(path, false); err != nil {
					t.Fatal(err)
				}
			}
			creds := Credentials{AccessKeyID: vc.Credentials.AccessKeyID, SecretAccessKey: vc.Credentials.SecretAccessKey}
			if !vc.OmitSessionToken {
				// omit_session_token: the reference adds the token after
				// signing; boxe always signs it, so that case is checked
				// for the signature without it.
				creds.SessionToken = vc.Credentials.Token
			}
			hash := in.PayloadHash
			if in.Body == BodyBuffer {
				sum := sha256.Sum256([]byte(body))
				hash = hex.EncodeToString(sum[:])
			}
			m, s, err := in.sign(creds, vc.Timestamp, hash)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			if want := readMem(t, path.Join(dir, "header-canonical-request.txt")); s.canonicalRequest != want {
				t.Errorf("canonical request\n got: %q\nwant: %q", s.canonicalRequest, want)
			}
			if want := readMem(t, path.Join(dir, "header-string-to-sign.txt")); s.stringToSign != want {
				t.Errorf("string to sign\n got: %q\nwant: %q", s.stringToSign, want)
			}
			if want := readMem(t, path.Join(dir, "header-signature.txt")); s.signature != want {
				t.Errorf("signature got %s want %s", s.signature, want)
			}
			wantAuth := ""
			for l := range strings.SplitSeq(readMem(t, path.Join(dir, "header-signed-request.txt")), "\n") {
				if v, ok := strings.CutPrefix(l, "Authorization:"); ok {
					wantAuth = v
				}
			}
			if got := m.Set[0].Value; got != wantAuth {
				t.Errorf("Authorization\n got: %s\nwant: %s", got, wantAuth)
			}
			ran++
		})
	}
	t.Logf("%d AWS SigV4 test suite vectors passed", ran)
	if ran != len(dirs) {
		t.Errorf("%d of %d vectors passed", ran, len(dirs))
	}
}

func placeholderAuth(ts time.Time, region, service string, signed []string) string {
	return "AWS4-HMAC-SHA256 Credential=AKIDPLACEHOLDER/" + ts.UTC().Format(dateLayout) + "/" + region + "/" + service +
		"/aws4_request, SignedHeaders=" + strings.Join(signed, ";") + ", Signature=" + strings.Repeat("0", 64)
}

func readJSON(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}
