package credentialuri

import (
	"regexp"
	"strings"
	"testing"
)

// TestSubstrateRejections: every URI Agent Substrate's validator refuses
// (cmd/ateapi/internal/apivalidation TestCredentialURIValidation there), in
// boxe's scheme, is refused here too, each for its own reason.
func TestSubstrateRejections(t *testing.T) {
	for _, c := range []struct{ name, uri, want string }{
		{"another scheme", "https://k8s.boxe.ai/ns/name/key", "scheme"},
		{"one path segment", "boxe-secret://k8s.boxe.ai/provider", "two segments"},
		{"empty segment", "boxe-secret://k8s.boxe.ai//provider/secret", "empty path segment"},
		{"trailing slash", "boxe-secret://k8s.boxe.ai/provider/secret/", "slash"},
		{"port", "boxe-secret://k8s.boxe.ai:443/provider/secret", "port"},
		{"percent-encoded separator", "boxe-secret://k8s.boxe.ai/provider/sec%2Fret", "percent"},
		{"percent-encoding of any kind", "boxe-secret://k8s.boxe.ai/provider/sec%2Dret", "percent"},
		{"userinfo", "boxe-secret://user@k8s.boxe.ai/a/b", "userinfo"},
		{"userinfo with password", "boxe-secret://u:p@k8s.boxe.ai/a/b", "userinfo"},
		{"query", "boxe-secret://k8s.boxe.ai/a/b?x=1", "query"},
		{"empty query", "boxe-secret://k8s.boxe.ai/a/b?", "query"},
		{"fragment", "boxe-secret://k8s.boxe.ai/a/b#f", "fragment"},
		{"host not a DNS-1123 subdomain", "boxe-secret://k8s_boxe.ai/a/b", "DNS-1123"},
		{"upper-case host", "boxe-secret://K8s.boxe.ai/a/b", "DNS-1123"},
		{"IP host", "boxe-secret://[::1]/a/b", "port"},
		{"no host", "boxe-secret:///a/b", "DNS-1123"},
		{"opaque", "boxe-secret:k8s.boxe.ai/a/b", "<provider>"},
		{"empty", "", "empty"},
		{"too long", "boxe-secret://k8s.boxe.ai/a/" + strings.Repeat("b", maxLength), "longer"},
		// boxe's own, stricter than Substrate.
		{"dot segment", "boxe-secret://k8s.boxe.ai/a/../b", "dot segment"},
		{"single dot segment", "boxe-secret://k8s.boxe.ai/./a/b", "dot segment"},
		{"bracket in path", "boxe-secret://k8s.boxe.ai/a/[b]", "letters, digits"},
		{"space", "boxe-secret://k8s.boxe.ai/a/b c", ""},
		{"non-ASCII", "boxe-secret://k8s.boxe.ai/a/bé", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse(c.uri)
			if err == nil {
				t.Fatalf("Parse(%q) accepted it", c.uri)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("Parse(%q) = %v, want it to mention %q", c.uri, err, c.want)
			}
			if patternRE.MatchString(c.uri) && len(c.uri) <= maxLength {
				t.Errorf("the CRD pattern accepts %q", c.uri)
			}
		})
	}
}

func TestParse(t *testing.T) {
	for _, c := range []struct {
		uri, provider string
		segs          int
	}{
		{"boxe-secret://k8s.boxe.ai/ns1/example-api/token", "k8s.boxe.ai", 3},
		{"boxe-secret://vault.example.com/kv/team-a/openai", "vault.example.com", 3},
		{"boxe-secret://aws.boxe.ai/role/arn:aws:iam::123456789012:role/path/x@y+z=,.", "aws.boxe.ai", 4},
		{"boxe-secret://p/a/b", "p", 2},
		{"boxe-secret://k8s.boxe.ai/.a/...", "k8s.boxe.ai", 2},
	} {
		u, err := Parse(c.uri)
		if err != nil {
			t.Errorf("Parse(%q): %v", c.uri, err)
			continue
		}
		if u.Provider != c.provider || len(u.Segments) != c.segs || u.String() != c.uri {
			t.Errorf("Parse(%q) = %+v", c.uri, u)
		}
		if !patternRE.MatchString(c.uri) {
			t.Errorf("the CRD pattern refuses %q", c.uri)
		}
	}
}

// TestPatternMatchesParse: the CRD pattern and Parse agree on every URI
// made of the grammar's pieces and a few that are not.
func TestPatternMatchesParse(t *testing.T) {
	hosts := []string{"k8s.boxe.ai", "a", "a-b.c", "-a.b", "a..b", "A.b", "a_b"}
	segs := []string{"x", ".", "..", "...", ".x", "a:b", "a@b", "a%41", "a b", "a?b", "a#b", "", "é", "a[b"}
	for _, h := range hosts {
		for _, s1 := range segs {
			for _, s2 := range segs {
				raw := "boxe-secret://" + h + "/" + s1 + "/" + s2
				_, err := Parse(raw)
				if got := patternRE.MatchString(raw); got != (err == nil) {
					t.Errorf("%q: pattern %v, Parse %v", raw, got, err)
				}
			}
		}
	}
	if _, err := regexp.Compile(Pattern); err != nil {
		t.Fatal(err)
	}
}

func TestK8s(t *testing.T) {
	u, _ := Parse("boxe-secret://k8s.boxe.ai/shared/api-keys/openai")
	k, err := ParseK8sSecretKey(u)
	if err != nil || k != (K8sSecretKey{"shared", "api-keys", "openai"}) {
		t.Errorf("%+v %v", k, err)
	}
	if _, err := ParseK8sSecret(u); err == nil {
		t.Error("a three-segment URI read as static keys")
	}
	for _, raw := range []string{
		"boxe-secret://k8s.boxe.ai/a/b",         // two segments
		"boxe-secret://k8s.boxe.ai/a/b/c/d",     // four
		"boxe-secret://k8s.boxe.ai/A/b/c",       // namespace not a label
		"boxe-secret://k8s.boxe.ai/a.b/c/d",     // namespace not a label
		"boxe-secret://k8s.boxe.ai/a/B/c",       // name not a subdomain
		"boxe-secret://k8s.boxe.ai/a/b/c:d",     // key not a Secret key
		"boxe-secret://vault.example.com/a/b/c", // another provider
	} {
		u, err := Parse(raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if _, err := ParseK8sSecretKey(u); err == nil {
			t.Errorf("ParseK8sSecretKey(%s) accepted it", raw)
		}
	}
	u, _ = Parse("boxe-secret://k8s.boxe.ai/shared/minio")
	if s, err := ParseK8sSecret(u); err != nil || s != (K8sSecret{"shared", "minio"}) {
		t.Errorf("%+v %v", s, err)
	}
}

func TestAWSRole(t *testing.T) {
	arn := "arn:aws:iam::123456789012:role/team/boxe-reader"
	u, err := Parse(AWSRole(arn))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParseAWSRole(u); err != nil || got != arn {
		t.Errorf("%q %v", got, err)
	}
	for _, raw := range []string{
		"boxe-secret://aws.boxe.ai/user/arn:aws:iam::123456789012:role/x",
		"boxe-secret://aws.boxe.ai/role/arn:aws:iam::12345:role/x",
		"boxe-secret://aws.boxe.ai/role/arn:aws:iam::123456789012:user/x",
		"boxe-secret://aws.boxe.ai/role/arn:aws:iam::123456789012:role/" + strings.Repeat("x", 65),
		"boxe-secret://k8s.boxe.ai/role/arn:aws:iam::123456789012:role/x",
	} {
		u, err := Parse(raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if _, err := ParseAWSRole(u); err == nil {
			t.Errorf("ParseAWSRole(%s) accepted it", raw)
		}
	}
}
