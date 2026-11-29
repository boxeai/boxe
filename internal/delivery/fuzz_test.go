package delivery

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/util/validation"
)

// FuzzParseRequest feeds the delivery request parser (contract step 2)
// arbitrary CONNECT shapes from the Ingress Gateway. headers is "name:
// value" lines. Whatever it returns, even on failure (for the event), every
// field it filled passed its check; an accepted request is a classic HTTP/2
// CONNECT whose authority is exactly <pod UID>:<port>.
func FuzzParseRequest(f *testing.F) {
	good := HeaderNamespace + ": team\n" + HeaderName + ": agent-1.v2\n" + HeaderSandboxUID + ": " + string(sbxUID)
	for _, s := range []struct {
		method, authority, path, headers string
		major                            uint8
	}{
		{"CONNECT", string(podUID) + ":8080", "", good, 2},
		{"CONNECT", string(podUID) + ":08080", "", good, 2},
		{"CONNECT", string(podUID) + ":+80", "", good, 2},
		{"CONNECT", string(podUID) + ":0", "", good, 2},
		{"CONNECT", string(podUID) + ":65536", "", good, 2},
		{"CONNECT", string(podUID) + ":8080:1", "", good, 2},
		{"CONNECT", "22222222-2222-4222-8222-22222222222A:8080", "", good, 2},
		{"CONNECT", "10.244.1.7:8080", "", good, 2},
		{"CONNECT", string(podUID) + ":8080", "/x", good, 2},
		{"CONNECT", string(podUID) + ":8080", "", good + "\n:protocol: websocket", 2},
		{"CONNECT", string(podUID) + ":8080", "", good + "\n" + HeaderName + ": b", 2},
		{"CONNECT", string(podUID) + ":8080", "", good, 1},
		{"GET", string(podUID) + ":8080", "", good, 2},
		{"CONNECT", string(podUID) + ":8080", "", HeaderNamespace + ": Team\n" + HeaderName + ": a..b\n" + HeaderSandboxUID + ": nope", 2},
	} {
		f.Add(s.method, s.authority, s.path, s.headers, s.major)
	}
	f.Fuzz(func(t *testing.T, method, authority, path, headers string, major uint8) {
		r := &http.Request{Method: method, Host: authority, URL: &url.URL{Host: authority, Path: path}, ProtoMajor: int(major), Header: http.Header{}}
		for line := range strings.SplitSeq(headers, "\n") {
			if k, v, ok := strings.Cut(line, ": "); ok {
				r.Header[http.CanonicalHeaderKey(k)] = append(r.Header[http.CanonicalHeaderKey(k)], v)
			}
		}
		tg, ok := parseRequest(r)
		if tg.PodUID != "" && !uidRE.MatchString(string(tg.PodUID)) {
			t.Fatalf("pod UID %q", tg.PodUID)
		}
		if tg.SandboxUID != "" && !uidRE.MatchString(string(tg.SandboxUID)) {
			t.Fatalf("sandbox UID %q", tg.SandboxUID)
		}
		if tg.Namespace != "" && len(validation.IsDNS1123Label(tg.Namespace)) != 0 {
			t.Fatalf("namespace %q", tg.Namespace)
		}
		if tg.SandboxName != "" && len(validation.IsDNS1123Subdomain(tg.SandboxName)) != 0 {
			t.Fatalf("sandbox name %q", tg.SandboxName)
		}
		if !ok {
			return
		}
		if method != http.MethodConnect || major != 2 || path != "" || r.Header.Get(":protocol") != "" {
			t.Fatalf("accepted %s HTTP/%d path %q", method, major, path)
		}
		if tg.Port == 0 || authority != string(tg.PodUID)+":"+strconv.Itoa(int(tg.Port)) {
			t.Fatalf("accepted authority %q as %+v", authority, tg)
		}
		if tg.Namespace == "" || tg.SandboxName == "" || tg.SandboxUID == "" {
			t.Fatalf("accepted without a target header: %+v", tg)
		}
		for _, h := range []string{HeaderNamespace, HeaderName, HeaderSandboxUID} {
			if len(r.Header.Values(h)) != 1 {
				t.Fatalf("accepted %d values of %s", len(r.Header.Values(h)), h)
			}
		}
	})
}
