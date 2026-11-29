package ingress

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/ingresspolicy"
	"github.com/samueltorres/boxe/internal/personauth"
	"github.com/samueltorres/boxe/internal/personauth/oidctest"
)

const (
	loginHost = "login.sandboxes.internal"
	// bHost is another Sandbox's hostname (claim bob-1, Sandbox coding-y).
	bHost = "8080-bob-1.research.sandboxes.internal"
	alice = "oidc:alice@example.com"
)

type peopleHarness struct {
	*harness
	idp   *oidctest.IdP
	srv   *httptest.Server
	clock time.Time
}

func newPeopleHarness(t *testing.T) *peopleHarness {
	t.Helper()
	h := newHarness(t)
	h.c.pods[teamNS+"/coding-x"].Annotations[AnnotationCreator] = alice
	// The target alice-1 (created by alice): its creator on 8080, team-b
	// on 9000. 7070 is named by a rule no Person matches.
	h.pol.list = append(h.pol.list, &v1alpha1.IngressPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: teamNS, Name: "people"},
		Spec: v1alpha1.IngressPolicySpec{
			SandboxSelector: v1alpha1.SandboxLabelSelector{MatchLabels: map[string]string{"boxe.dev/profile": "coding"}},
			Rules: []v1alpha1.IngressRule{
				{Ports: []v1alpha1.Port{8080}, From: []v1alpha1.CallerSelector{{Creator: &v1alpha1.CreatorSelector{}}}},
				{Ports: []v1alpha1.Port{9000}, From: []v1alpha1.CallerSelector{{Groups: []v1alpha1.Group{"team-b"}}}},
			},
		},
	})
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ph := &peopleHarness{harness: h, clock: time.Now()}
	ph.srv = httptest.NewUnstartedServer(nil)
	ph.srv.StartTLS()
	t.Cleanup(ph.srv.Close)
	ph.idp = oidctest.New(oidctest.Config{Issuer: ph.srv.URL, ClientID: "boxe", ClientSecret: "s",
		RedirectURIs: []string{"https://" + loginHost + personauth.CallbackPath}, AccessTokenAudience: "boxe-cli",
		Users: map[string]oidctest.User{
			"alice": {Claims: map[string]any{"sub": "id-alice", "email": "alice@example.com", "email_verified": true, "groups": []string{"team-a"}}},
			"bob":   {Claims: map[string]any{"sub": "id-bob", "email": "bob@example.com", "email_verified": true, "groups": []string{"team-b"}}},
		}}, key)
	ph.idp.Now = func() time.Time { return ph.clock }
	ph.srv.Config.Handler = ph.idp
	a, err := personauth.New(personauth.Config{Issuer: ph.srv.URL, ClientID: "boxe", ClientSecret: "s",
		Audiences: []string{"boxe", "boxe-cli"}, LoginHost: loginHost, Key: make([]byte, personauth.KeySize),
		Mapping:    personauth.Mapping{UsernameClaim: "email", UsernamePrefix: "oidc:", GroupsClaim: "groups"},
		HTTPClient: ph.srv.Client(), Now: func() time.Time { return ph.clock }})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.s.People = a
	return ph
}

func (h *peopleHarness) bearer(r req, user, aud string) req {
	h.t.Helper()
	tok, err := h.idp.Sign(user, aud, "")
	if err != nil {
		h.t.Fatal(err)
	}
	r.hdrs["authorization"] = []string{"Bearer " + tok}
	return r
}

func browserReq(h *harness, host, path string) req {
	r := h.request(host)
	r.hdrs[":path"] = []string{path}
	r.hdrs["accept"] = []string{"text/html,application/xhtml+xml"}
	return r
}

// immediate returns the gateway's own answer, its headers by name, and
// the single event it wrote.
func (h *peopleHarness) immediate(r req) (*extprocv3.ImmediateResponse, map[string][]string, map[string]any) {
	h.t.Helper()
	resp := h.handle(r)
	im := resp.GetImmediateResponse()
	if im == nil {
		h.t.Fatalf("want an immediate response, got %v", resp)
	}
	hd := map[string][]string{}
	for _, o := range im.GetHeaders().GetSetHeaders() {
		hd[o.GetHeader().GetKey()] = append(hd[o.GetHeader().GetKey()], string(o.GetHeader().GetRawValue()))
	}
	evs := h.out.events(h.t)
	if len(evs) != 1 {
		h.t.Fatalf("events %v", evs)
	}
	return im, hd, evs[0]
}

// refusedWith asserts a refusal: status, wire reason and event reason.
func (h *peopleHarness) refusedWith(r req, status int, wire string, reason Reason) map[string][]string {
	h.t.Helper()
	im, hd, ev := h.immediate(r)
	if int(im.GetStatus().GetCode()) != status || hd[HeaderDenyReason][0] != wire || ev["reason"] != string(reason) {
		h.t.Fatalf("got %d %v event %v, want %d %s (%s)", im.GetStatus().GetCode(), hd[HeaderDenyReason], ev["reason"], status, wire, reason)
	}
	return hd
}

func callerHeader(t *testing.T, mut *extprocv3.HeaderMutation) string {
	t.Helper()
	for _, s := range mut.GetSetHeaders() {
		if s.GetHeader().GetKey() == HeaderCaller {
			return string(s.GetHeader().GetRawValue())
		}
	}
	t.Fatal("no boxe-caller")
	return ""
}

func setValue(mut *extprocv3.HeaderMutation, name string) (string, bool) {
	for _, s := range mut.GetSetHeaders() {
		if s.GetHeader().GetKey() == name {
			return string(s.GetHeader().GetRawValue()), true
		}
	}
	return "", false
}

func TestPersonBearer(t *testing.T) {
	h := newPeopleHarness(t)
	// Alice, the creator, on 8080 (creator: {}), with an ID token.
	r := h.bearer(h.request(webHost), "alice", "boxe")
	mut, md := h.allowed(r)
	want := `kind=person, issuer="` + h.srv.URL + `", subject="id-alice", username="oidc:alice@example.com", email="alice@example.com", email-verified=?1, groups=("team-a")`
	if got := callerHeader(t, mut); got != want {
		t.Fatalf("boxe-caller %s\nwant %s", got, want)
	}
	// The bearer token it authenticated with is not forwarded.
	if !slices.Contains(mut.GetRemoveHeaders(), "authorization") {
		t.Fatalf("authorization forwarded: %v", mut.GetRemoveHeaders())
	}
	if !strings.Contains(md["event"].(string), `"username":"oidc:alice@example.com"`) ||
		!strings.Contains(md["event"].(string), `"kind":"person"`) || !strings.Contains(md["event"].(string), `"kind":"creator"`) {
		t.Fatalf("event %s", md["event"])
	}
	// Bob, in team-b, on 9000, with an access token for the CLI audience.
	h.allowed(h.bearer(h.request("9000-alice-1.research.sandboxes.internal"), "bob", "boxe-cli"))
	// Bob is not the creator: 8080 refused, uniformly (D66).
	h.refusedWith(h.bearer(h.request(webHost), "bob", "boxe"), 403, WireNotAllowed, ReasonCallerNotAllowed)
	// Alice is not in team-b; but she is the target's creator, so she is
	// told the precise reason (D66).
	h.refusedWith(h.bearer(h.request("9000-alice-1.research.sandboxes.internal"), "alice", "boxe"), 403,
		string(ReasonCallerNotAllowed), ReasonCallerNotAllowed)
	// A hostname naming nothing: not_allowed even for alice (no creator).
	h.refusedWith(h.bearer(h.request("8080-nobody.research.sandboxes.internal"), "alice", "boxe"), 403, WireNotAllowed, ReasonSandboxNotFound)
	// A port the rules admit but the template does not declare is only
	// told to admitted Callers (D62): unchanged for People.
}

func TestPersonBearerRefusals(t *testing.T) {
	h := newPeopleHarness(t)
	h.refusedWith(h.bearer(h.request(webHost), "alice", "kubernetes"), 401, string(ReasonPersonTokenWrongAudience), ReasonPersonTokenWrongAudience)
	r := h.request(webHost)
	r.hdrs["authorization"] = []string{"Bearer garbage"}
	h.refusedWith(r, 401, string(ReasonPersonTokenInvalid), ReasonPersonTokenInvalid)
	r = h.bearer(h.request(webHost), "alice", "boxe")
	r.hdrs["authorization"] = append(r.hdrs["authorization"], "Bearer x")
	h.refusedWith(r, 401, string(ReasonPersonTokenInvalid), ReasonPersonTokenInvalid)
	r = h.request(webHost)
	r.hdrs["authorization"] = []string{"Basic YTpi"}
	hd := h.refusedWith(r, 401, string(ReasonCallerUnauthenticated), ReasonCallerUnauthenticated)
	if hd["www-authenticate"][0] != `Bearer realm="boxe"` {
		t.Fatalf("headers %v", hd)
	}
	exp := h.bearer(h.request(webHost), "alice", "boxe")
	h.clock = h.clock.Add(2 * time.Hour)
	h.refusedWith(exp, 401, string(ReasonPersonTokenExpired), ReasonPersonTokenExpired)
}

// login drives the browser flow through the ext_proc for user on host and
// returns the session cookie's value.
func (h *peopleHarness) login(host, user string) string {
	h.t.Helper()
	im, hd, ev := h.immediate(browserReq(h.harness, host, "/app?x=1"))
	if im.GetStatus().GetCode() != 302 || ev["reason"] != string(ReasonLoginRequired) || hd[HeaderDenyReason][0] != "login_required" {
		h.t.Fatalf("login start: %v %v", im, ev)
	}
	bind, _ := http.ParseSetCookie(hd["set-cookie"][0])
	u, _ := url.Parse(hd["location"][0])
	q := u.Query()
	q.Set("login_hint", user)
	u.RawQuery = q.Encode()
	c := h.srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Get(u.String())
	if err != nil {
		h.t.Fatal(err)
	}
	resp.Body.Close()
	cb, _ := url.Parse(resp.Header.Get("Location"))
	// The callback, on the login host.
	r := h.request(loginHost)
	r.hdrs[":path"] = []string{cb.RequestURI()}
	im, hd, ev = h.immediate(r)
	if im.GetStatus().GetCode() != 302 || ev["reason"] != string(ReasonLoginCallback) {
		h.t.Fatalf("callback: %v %v", im, ev)
	}
	land, _ := url.Parse(hd["location"][0])
	if land.Host != host || land.Path != personauth.LandingPath {
		h.t.Fatalf("landing %s", land)
	}
	// The landing, on the Sandbox's hostname, with the login cookie.
	r = h.request(host)
	r.hdrs[":path"] = []string{land.RequestURI()}
	r.hdrs["cookie"] = []string{"theme=dark; " + personauth.LoginCookie + "=" + bind.Value}
	im, hd, ev = h.immediate(r)
	if im.GetStatus().GetCode() != 302 || ev["reason"] != string(ReasonSessionStarted) || hd["location"][0] != "https://"+host+"/app?x=1" {
		h.t.Fatalf("landing: %v %v %v", im, hd, ev)
	}
	for _, v := range hd["set-cookie"] {
		c, err := http.ParseSetCookie(v)
		if err != nil {
			h.t.Fatal(err)
		}
		if c.Name == personauth.SessionCookie {
			if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" ||
				strings.Contains(strings.ToLower(v), "domain") {
				h.t.Fatalf("session cookie %s", v)
			}
			return c.Value
		}
	}
	h.t.Fatalf("no session cookie in %v", hd)
	return ""
}

func TestBrowserLogin(t *testing.T) {
	h := newPeopleHarness(t)
	// Unauthenticated: a browser is sent to login, anything else refused.
	h.refusedWith(h.request(webHost), 401, string(ReasonCallerUnauthenticated), ReasonCallerUnauthenticated)
	post := browserReq(h.harness, webHost, "/")
	post.hdrs[":method"] = []string{"POST"}
	h.refusedWith(post, 401, string(ReasonCallerUnauthenticated), ReasonCallerUnauthenticated)

	v := h.login(webHost, "alice")
	r := h.request(webHost)
	r.hdrs["cookie"] = []string{"a=1; " + personauth.SessionCookie + "=" + v, "b=2"}
	r.hdrs["authorization"] = []string{"Bearer app-level"}
	mut, _ := h.allowed(r)
	if !strings.Contains(callerHeader(t, mut), `username="oidc:alice@example.com"`) {
		t.Fatalf("boxe-caller %s", callerHeader(t, mut))
	}
	// The gateway's cookie is removed, the application's kept; with a
	// session, Authorization is the application's and passes (D61).
	if c, ok := setValue(mut, "cookie"); !ok || c != "a=1; b=2" {
		t.Fatalf("cookie rewritten to %q", c)
	}
	if slices.Contains(mut.GetRemoveHeaders(), "authorization") {
		t.Fatal("an application Authorization was removed")
	}
	// Only the session cookie: Cookie removed.
	r = h.request(webHost)
	r.hdrs["cookie"] = []string{personauth.SessionCookie + "=" + v}
	mut, _ = h.allowed(r)
	if !slices.Contains(mut.GetRemoveHeaders(), "cookie") {
		t.Fatalf("cookie forwarded: %v", mut)
	}

	// A cookie issued for A's hostname is refused on B's, even where the
	// rules would admit alice.
	r = h.request(bHost)
	r.hdrs["cookie"] = []string{personauth.SessionCookie + "=" + v}
	h.refusedWith(r, 401, string(ReasonSessionInvalid), ReasonSessionInvalid)
	// And on another port of the same Sandbox (another hostname).
	r = h.request("9000-alice-1.research.sandboxes.internal")
	r.hdrs["cookie"] = []string{personauth.SessionCookie + "=" + v}
	h.refusedWith(r, 401, string(ReasonSessionInvalid), ReasonSessionInvalid)
	// A browser with it is sent to login again (whose landing replaces it).
	br := browserReq(h.harness, bHost, "/")
	br.hdrs["cookie"] = []string{personauth.SessionCookie + "=" + v}
	im, hd, ev := h.immediate(br)
	if im.GetStatus().GetCode() != 302 || ev["reason"] != string(ReasonLoginRequired) || len(hd["set-cookie"]) != 1 {
		t.Fatalf("%v %v %v", im, hd, ev)
	}

	// Two session cookies.
	r = h.request(webHost)
	r.hdrs["cookie"] = []string{personauth.SessionCookie + "=" + v + "; " + personauth.SessionCookie + "=" + v}
	h.refusedWith(r, 401, string(ReasonSessionInvalid), ReasonSessionInvalid)

	// Expiry.
	h.clock = h.clock.Add(personauth.DefaultSessionTTL)
	r = h.request(webHost)
	r.hdrs["cookie"] = []string{personauth.SessionCookie + "=" + v}
	h.refusedWith(r, 401, string(ReasonSessionExpired), ReasonSessionExpired)
}

func TestLoginEndpoints(t *testing.T) {
	h := newPeopleHarness(t)
	r := h.request(loginHost)
	r.hdrs[":path"] = []string{"/elsewhere"}
	h.refusedWith(r, 404, string(ReasonHostUnknown), ReasonHostUnknown)
	r = h.request(loginHost)
	r.hdrs[":path"] = []string{"/callback?code=x&state=y"}
	h.refusedWith(r, 401, string(ReasonLoginFailed), ReasonLoginFailed)
	r = h.request(webHost)
	r.hdrs[":path"] = []string{personauth.LandingPath + "?ticket=forged"}
	h.refusedWith(r, 401, string(ReasonLoginFailed), ReasonLoginFailed)
	// A ticket made for A's hostname does not land on B's.
	im, hd, _ := h.immediate(browserReq(h.harness, webHost, "/"))
	_ = im
	u, _ := url.Parse(hd["location"][0])
	q := u.Query()
	q.Set("login_hint", "alice")
	u.RawQuery = q.Encode()
	c := h.srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Get(u.String())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	cb, _ := url.Parse(resp.Header.Get("Location"))
	r = h.request(loginHost)
	r.hdrs[":path"] = []string{cb.RequestURI()}
	_, hd2, _ := h.immediate(r)
	land, _ := url.Parse(hd2["location"][0])
	bind, _ := http.ParseSetCookie(hd["set-cookie"][0])
	r = h.request(bHost)
	r.hdrs[":path"] = []string{land.RequestURI()}
	r.hdrs["cookie"] = []string{personauth.LoginCookie + "=" + bind.Value}
	h.refusedWith(r, 401, string(ReasonLoginFailed), ReasonLoginFailed)
}

// D61: exactly one credential; each pair of the gateway's credentials is
// refused, and an application's Authorization or Cookie with a Service or
// Sandbox credential passes unchanged.
func TestCredentialPairs(t *testing.T) {
	h := newPeopleHarness(t)
	session := h.login(webHost, "alice")
	tok := h.bobToken(DefaultAudience, h.now)
	withSession := func(r req) req {
		r.hdrs["cookie"] = append(r.hdrs["cookie"], personauth.SessionCookie+"="+session)
		return r
	}
	for name, r := range map[string]req{
		"certificate and Sandbox Token":  h.asSandbox(h.asService(h.request(webHost), runnerID), tok),
		"certificate and session cookie": withSession(h.asService(h.request(webHost), runnerID)),
		"Sandbox Token and session":      withSession(h.asSandbox(h.request(webHost), tok)),
		"all three":                      withSession(h.asSandbox(h.asService(h.request(webHost), runnerID), tok)),
	} {
		t.Run(name, func(t *testing.T) {
			h.t = t
			h.refusedWith(r, 401, string(ReasonCallerAmbiguous), ReasonCallerAmbiguous)
		})
	}
	h.t = t
	unchanged := func(name string, mut *extprocv3.HeaderMutation, kind string) {
		t.Helper()
		if !strings.HasPrefix(callerHeader(t, mut), "kind="+kind) {
			t.Fatalf("%s: caller %s", name, callerHeader(t, mut))
		}
		if slices.Contains(mut.GetRemoveHeaders(), "authorization") || slices.Contains(mut.GetRemoveHeaders(), "cookie") {
			t.Fatalf("%s: removed %v", name, mut.GetRemoveHeaders())
		}
		if _, ok := setValue(mut, "cookie"); ok {
			t.Fatalf("%s: cookie rewritten", name)
		}
	}
	// A bearer token is the gateway's only alone: with a certificate or a
	// Sandbox Token, Authorization belongs to the application, even when it
	// holds a valid token of the issuer.
	r := h.bearer(h.asService(h.request(webHost), runnerID), "alice", "boxe")
	r.hdrs["cookie"] = []string{"app=1"}
	mut, _ := h.allowed(r)
	unchanged("certificate + Authorization + Cookie", mut, "service")
	r = h.bearer(h.asSandbox(h.request(webHost), tok), "alice", "boxe")
	r.hdrs["cookie"] = []string{"app=1"}
	mut, _ = h.allowed(r)
	unchanged("Sandbox Token + Authorization + Cookie", mut, "sandbox")
	r = h.asService(h.request(webHost), runnerID)
	r.hdrs["authorization"] = []string{"Bearer not-a-jwt"}
	mut, _ = h.allowed(r)
	unchanged("certificate + an application bearer", mut, "service")
	// With a session, a bearer token (even another Person's) is ignored
	// and passes to the application.
	r = withSession(h.bearer(h.request(webHost), "bob", "boxe"))
	mut, _ = h.allowed(r)
	if !strings.Contains(callerHeader(t, mut), `subject="id-alice"`) || slices.Contains(mut.GetRemoveHeaders(), "authorization") {
		t.Fatalf("session + bearer: %s %v", callerHeader(t, mut), mut.GetRemoveHeaders())
	}
	// A bearer Person with an application Cookie: Cookie untouched,
	// Authorization (the Person's token) removed.
	r = h.bearer(h.request(webHost), "alice", "boxe")
	r.hdrs["cookie"] = []string{"app=1"}
	mut, _ = h.allowed(r)
	if _, ok := setValue(mut, "cookie"); ok || slices.Contains(mut.GetRemoveHeaders(), "cookie") || !slices.Contains(mut.GetRemoveHeaders(), "authorization") {
		t.Fatalf("bearer + cookie: %v", mut)
	}
	// The login cookie is never forwarded, whoever the Caller.
	r = h.asService(h.request(webHost), runnerID)
	r.hdrs["cookie"] = []string{"app=1; " + personauth.LoginCookie + "=x"}
	mut, _ = h.allowed(r)
	if c, _ := setValue(mut, "cookie"); c != "app=1" {
		t.Fatalf("login cookie forwarded: %q", c)
	}
}

func TestIssuerUnavailable(t *testing.T) {
	h := newHarness(t)
	a, err := personauth.New(personauth.Config{Issuer: "https://127.0.0.1:1", ClientID: "boxe", LoginHost: loginHost,
		Key: make([]byte, personauth.KeySize), Mapping: personauth.Mapping{UsernameClaim: "sub"}})
	if err != nil {
		t.Fatal(err)
	}
	h.s.People = a
	ph := &peopleHarness{harness: h}
	r := h.request(webHost)
	r.hdrs["authorization"] = []string{"Bearer x.y.z"}
	ph.refusedWith(r, 503, string(ReasonOIDCUnavailable), ReasonOIDCUnavailable)
	ph.refusedWith(browserReq(h, webHost, "/"), 503, string(ReasonOIDCUnavailable), ReasonOIDCUnavailable)
	// Services and Sandboxes are unaffected.
	h.allowed(h.asService(h.request(webHost), runnerID))
}

func TestPersonCallerHeader(t *testing.T) {
	c, ok := PersonCaller(&ingresspolicy.Person{Issuer: "https://i", Subject: `a"b\c`, Email: "é@x", Groups: []string{"g1", "ü"}})
	if !ok || c.Header != `kind=person, issuer="https://i", subject="a\"b\\c", groups=("g1")` {
		t.Fatalf("%v %q", ok, c.Header)
	}
	if _, ok := PersonCaller(&ingresspolicy.Person{Issuer: "https://i", Subject: "ü"}); ok {
		t.Fatal("a subject an sf-string cannot carry must be refused")
	}
}
