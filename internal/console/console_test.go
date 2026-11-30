package console

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	authnv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	metafake "k8s.io/client-go/metadata/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/credprovider"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
	"github.com/samueltorres/boxe/internal/sandboxcli"
)

// --- the guard (ADR 0007) ---

func guarded(t *testing.T) (http.Handler, string, string) {
	t.Helper()
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4321}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })
	return newGuard("secret-token", addr, next), "127.0.0.1:4321", "secret-token"
}

func do(h http.Handler, method, host, path string, mut func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.Host = host
	if mut != nil {
		mut(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func withCookie(tok string) func(*http.Request) {
	return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: cookieName, Value: tok}) }
}

func TestGuardRefusesAForeignHost(t *testing.T) {
	h, _, tok := guarded(t)
	for _, host := range []string{"evil.example:4321", "127.0.0.1:9999", "attacker.localhost:4321", ""} {
		if w := do(h, "GET", host, "/api/session", withCookie(tok)); w.Code != http.StatusMisdirectedRequest {
			t.Errorf("Host %q: %d, want 421", host, w.Code)
		}
	}
	if w := do(h, "GET", "localhost:4321", "/api/session", withCookie(tok)); w.Code != http.StatusTeapot {
		t.Errorf("localhost:<port> refused: %d", w.Code)
	}
}

func TestGuardNeedsTheSessionCookie(t *testing.T) {
	h, host, tok := guarded(t)
	if w := do(h, "GET", host, "/api/session", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("no cookie: %d, want 401", w.Code)
	}
	if w := do(h, "GET", host, "/api/session", withCookie("guess")); w.Code != http.StatusUnauthorized {
		t.Errorf("wrong cookie: %d, want 401", w.Code)
	}
	if w := do(h, "GET", host, "/", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("page without cookie: %d, want 401", w.Code)
	}
	// The launch URL trades the token for the cookie and drops it from the URL.
	w := do(h, "GET", host, "/?t="+tok, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("launch URL: %d %q", w.Code, w.Header().Get("Location"))
	}
	c := w.Result().Cookies()
	if len(c) != 1 || c[0].Value != tok || !c[0].HttpOnly || c[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie %+v", c)
	}
	if w := do(h, "GET", host, "/?t=wrong", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("wrong launch token: %d", w.Code)
	}
	if w := do(h, "GET", host, "/api/session", withCookie(tok)); w.Code != http.StatusTeapot {
		t.Errorf("with cookie: %d", w.Code)
	}
}

func TestGuardRefusesAWriteWithoutTheConsoleHeader(t *testing.T) {
	h, host, tok := guarded(t)
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		if w := do(h, m, host, "/api/sandboxes", withCookie(tok)); w.Code != http.StatusForbidden {
			t.Errorf("%s without header: %d, want 403", m, w.Code)
		}
		w := do(h, m, host, "/api/sandboxes", func(r *http.Request) { withCookie(tok)(r); r.Header.Set(writeHeader, "1") })
		if w.Code != http.StatusTeapot {
			t.Errorf("%s with header: %d", m, w.Code)
		}
	}
	if w := do(h, "OPTIONS", host, "/api/sandboxes", withCookie(tok)); w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("the server answered CORS")
	}
}

func TestListenOnlyOnLoopback(t *testing.T) {
	for _, a := range []string{"0.0.0.0:0", ":0", "192.168.1.10:0", "[::]:0", "example.com:0"} {
		if ln, err := listenLoopback(a); err == nil {
			ln.Close()
			t.Errorf("%s accepted", a)
		}
	}
	for _, a := range []string{"127.0.0.1:0", "localhost:0"} {
		ln, err := listenLoopback(a)
		if err != nil {
			t.Errorf("%s: %v", a, err)
			continue
		}
		ln.Close()
	}
}

// --- the API over fake clusters ---

type fixture struct {
	api    *API
	h      http.Handler
	kube   *kubefake.Clientset
	cancel context.CancelFunc
}

func claim(ns, name, uid, pool, creator string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": sandboxcli.ClaimGVR.GroupVersion().String(), "kind": "SandboxClaim",
		"metadata": map[string]any{"name": name, "namespace": ns, "uid": uid, "creationTimestamp": time.Now().UTC().Format(time.RFC3339),
			"annotations": map[string]any{sandboxcli.AnnotationCreator: creator}},
		"spec": map[string]any{"warmPoolRef": map[string]any{"name": pool}},
	}}
	return u
}

func object(gvr schema.GroupVersionResource, kind, ns, name string, spec map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": gvr.GroupVersion().String(), "kind": kind,
		"metadata": map[string]any{"name": name, "namespace": ns}, "spec": spec}}
}

func sandboxPod(ns, name, claimUID string, ready bool) *corev1.Pod {
	st := corev1.ConditionFalse
	if ready {
		st = corev1.ConditionTrue
	}
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, UID: types.UID("pod-" + claimUID),
		Labels: map[string]string{sandboxbinding.LabelClaimUID: claimUID, "boxe.dev/profile": "coding"}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: st}}}}
}

func newFixture(t *testing.T, objs []runtime.Object, pods []runtime.Object, secrets []runtime.Object, allow func(authzv1.ResourceAttributes) (bool, string)) *fixture {
	t.Helper()
	scheme := runtime.NewScheme()
	// The fake tracker would file a Sandbox under the guessed resource
	// "sandboxs": create boxe Sandboxes under their real one.
	var preset, boxes []runtime.Object
	for _, o := range objs {
		if u, ok := o.(*unstructured.Unstructured); ok && u.GetKind() == "Sandbox" {
			boxes = append(boxes, u)
			continue
		}
		preset = append(preset, o)
	}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, sandboxcli.ListKinds, preset...)
	for _, o := range boxes {
		u := o.(*unstructured.Unstructured)
		if _, err := dyn.Resource(sandboxcli.BoxeSandboxGVR).Namespace(u.GetNamespace()).Create(context.Background(), u, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	kube := kubefake.NewClientset(pods...)
	// No handler may read a Secret's data: any typed Secret read fails the
	// test. Secrets are reached only through the metadata client.
	kube.PrependReactor("*", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		t.Errorf("a Secret was read with its data: %s %s", a.GetVerb(), a.GetResource())
		return true, nil, nil
	})
	kube.PrependReactor("create", "selfsubjectreviews", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, &authnv1.SelfSubjectReview{Status: authnv1.SelfSubjectReviewStatus{UserInfo: authnv1.UserInfo{Username: "maria", Groups: []string{"research-team"}}}}, nil
	})
	kube.PrependReactor("create", "selfsubjectaccessreviews", func(a k8stesting.Action) (bool, runtime.Object, error) {
		rev := a.(k8stesting.CreateAction).GetObject().(*authzv1.SelfSubjectAccessReview)
		ok, why := true, ""
		if allow != nil {
			ok, why = allow(*rev.Spec.ResourceAttributes)
		}
		rev.Status = authzv1.SubjectAccessReviewStatus{Allowed: ok, Reason: why}
		return true, rev, nil
	})
	ms := metafake.NewTestScheme()
	_ = metav1.AddMetaToScheme(ms)
	meta := metafake.NewSimpleMetadataClient(ms, secrets...)
	ctx, cancel := context.WithCancel(context.Background())
	cache := NewCache(dyn, kube, meta, nil)
	cache.Start(ctx, 5*time.Second)
	api := &API{Clients: &sandboxcli.Clients{Kube: kube, Dynamic: dyn, Namespace: "research"}, Cache: cache, Events: NewEvents(),
		Site: sandboxcli.Site{TrustDomain: "acme.dev", IngressDomain: "sandboxes.internal"}}
	f := &fixture{api: api, h: api.Handler(), kube: kube, cancel: cancel}
	t.Cleanup(cancel)
	return f
}

func (f *fixture) call(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	r := httptest.NewRequest(method, path, rd)
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w.Code, w.Body.Bytes()
}

func secretMeta(ns, name string, enabled bool) *metav1.PartialObjectMetadata {
	l := map[string]string{}
	if enabled {
		l[credentialLabel] = "true"
	}
	return &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: l}}
}

func egressObj(ns, name, secret string) *unstructured.Unstructured {
	return object(sandboxcli.EgressGVR, "EgressPolicy", ns, name, map[string]any{
		"sandboxSelector": map[string]any{"matchLabels": map[string]any{"boxe.dev/profile": "coding"}},
		"rules": []any{map[string]any{"https": map[string]any{
			"hosts":  []any{"api.github.com"},
			"routes": []any{map[string]any{"methods": []any{"GET"}, "paths": []any{"/repos/acme/*"}}},
			"effects": map[string]any{"replaceHeaders": []any{map[string]any{"header": "Authorization", "prefix": "Bearer ",
				"credentialUri": "boxe-secret://k8s.boxe.dev/" + ns + "/" + secret + "/token"}}},
		}}},
	})
}

func standardObjects() []runtime.Object {
	return []runtime.Object{
		claim("research", "review-bot", "u1", "coding", "maria"),
		claim("research", "other-bot", "u2", "coding", "jon"),
		object(sandboxcli.PoolGVR, "SandboxWarmPool", "research", "coding", map[string]any{"replicas": int64(2), "sandboxTemplateRef": map[string]any{"name": "coding-agent"}}),
		object(sandboxcli.TemplateGVR, "SandboxTemplate", "research", "coding-agent", map[string]any{"podTemplate": map[string]any{
			"metadata": map[string]any{"labels": map[string]any{"boxe.dev/profile": "coding"}},
			"spec":     map[string]any{"containers": []any{map[string]any{"name": "main", "image": "x", "ports": []any{map[string]any{"containerPort": int64(8080)}}}}}}}),
		egressObj("research", "coding", "github-readonly"),
	}
}

func TestNoHandlerReadsSecretData(t *testing.T) {
	f := newFixture(t, standardObjects(), []runtime.Object{sandboxPod("research", "p1", "u1", true)},
		[]runtime.Object{secretMeta("research", "github-readonly", false), secretMeta("research", "unrelated", false)}, nil)
	for _, p := range []string{"/api/session", "/api/overview", "/api/sandboxes", "/api/credentials", "/api/templates", "/api/egresspolicies", "/api/ingresspolicies", "/api/warmpools"} {
		if code, body := f.call(t, "GET", p, nil); code != http.StatusOK {
			t.Errorf("GET %s: %d %s", p, code, body)
		}
	}
	code, body := f.call(t, "GET", "/api/credentials", nil)
	if code != 200 {
		t.Fatal(code)
	}
	var creds struct {
		Secrets []struct {
			Name            string
			Exists, Enabled bool
			UsedBy          []secretUse
		}
	}
	_ = json.Unmarshal(body, &creds)
	if len(creds.Secrets) != 1 || creds.Secrets[0].Name != "github-readonly" || !creds.Secrets[0].Exists || creds.Secrets[0].Enabled || len(creds.Secrets[0].UsedBy) != 1 {
		t.Errorf("credentials: %s", body)
	}
	if strings.Contains(string(body), "unrelated") {
		t.Error("a Secret no policy uses and not enabled for boxe was listed")
	}
	_, ov := f.call(t, "GET", "/api/overview", nil)
	if !strings.Contains(string(ov), "secret-not-enabled") {
		t.Errorf("overview does not flag the unlabelled Secret: %s", ov)
	}
	// No grant table: nothing is granted, not even the policy's own
	// namespace (D91), and the overview says so.
	if !strings.Contains(string(ov), "secret-not-granted") || !strings.Contains(string(body), `"granted":false`) {
		t.Errorf("an ungranted namespace is not flagged: %s\n%s", body, ov)
	}
}

func TestCredentialsFollowURIsAndGrants(t *testing.T) {
	objs := standardObjects()
	// A Secret in another namespace, granted; and an AWS role.
	shared := egressObj("research", "shared", "gh-shared").Object
	rule := shared["spec"].(map[string]any)["rules"].([]any)[0].(map[string]any)["https"].(map[string]any)
	rule["hosts"] = []any{"api.example.com"}
	rule["effects"] = map[string]any{"replaceHeaders": []any{map[string]any{"header": "x-api-key",
		"credentialUri": "boxe-secret://k8s.boxe.dev/shared-keys/gh-shared/token"}}}
	aws := egressObj("research", "aws", "").Object
	rule = aws["spec"].(map[string]any)["rules"].([]any)[0].(map[string]any)["https"].(map[string]any)
	rule["hosts"] = []any{"s3.amazonaws.com"}
	rule["effects"] = map[string]any{"resignAwsSigV4": map[string]any{
		"credentialUri": "boxe-secret://aws.boxe.dev/role/arn:aws:iam::123456789012:role/research"}}
	objs = append(objs, &unstructured.Unstructured{Object: shared}, &unstructured.Unstructured{Object: aws})
	grants := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: credprovider.GrantsConfigMap, Namespace: systemNamespace},
		Data: map[string]string{"research": "- shared-keys\n"}}
	f := newFixture(t, objs, []runtime.Object{grants},
		[]runtime.Object{secretMeta("research", "github-readonly", true), secretMeta("shared-keys", "gh-shared", true)}, nil)
	code, body := f.call(t, "GET", "/api/credentials", nil)
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	var creds struct {
		Secrets []struct {
			Namespace, Name string
			Exists          bool
			UsedBy          []secretUse
		}
		Roles []struct {
			ARN       string
			Namespace string
		}
		Grants struct {
			Readable bool
			Grants   map[string][]string
		}
	}
	if err := json.Unmarshal(body, &creds); err != nil {
		t.Fatal(err)
	}
	granted := map[string]bool{}
	for _, s := range creds.Secrets {
		for _, u := range s.UsedBy {
			if u.Granted == nil {
				t.Fatalf("grant unknown with a readable table: %s", body)
			}
			granted[s.Namespace+"/"+s.Name] = *u.Granted
		}
	}
	if len(granted) != 2 || granted["research/github-readonly"] || !granted["shared-keys/gh-shared"] {
		t.Errorf("grants per Secret %v: %s", granted, body)
	}
	if !creds.Grants.Readable || len(creds.Grants.Grants["research"]) != 1 {
		t.Errorf("grant table: %s", body)
	}
	if len(creds.Roles) != 1 || creds.Roles[0].ARN != "arn:aws:iam::123456789012:role/research" || creds.Roles[0].Namespace != "research" {
		t.Errorf("roles: %s", body)
	}
}

func boxeSandbox(ns, name, template, creator string, phase v1alpha1.SandboxPhase) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": sandboxcli.BoxeSandboxGVR.GroupVersion().String(), "kind": "Sandbox",
		"metadata": map[string]any{"name": name, "namespace": ns, "uid": "b-" + name, "generation": int64(1),
			"creationTimestamp": time.Now().UTC().Format(time.RFC3339), "annotations": map[string]any{sandboxcli.AnnotationCreator: creator}},
		"spec": map[string]any{"template": template},
		"status": map[string]any{"phase": string(phase), "observedGeneration": int64(1),
			"conditions": []any{map[string]any{"type": "Ready", "status": "True", "reason": "Ready", "message": "", "lastTransitionTime": time.Now().UTC().Format(time.RFC3339)}}},
	}}
}

func TestBoxeSandboxesAreListedOnce(t *testing.T) {
	owned := claim("research", "boxe-bot", "u3", "coding", "maria")
	owned.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "Sandbox", Name: "boxe-bot", UID: "b-boxe-bot", Controller: ptr(true)}})
	objs := append(standardObjects(), boxeSandbox("research", "boxe-bot", "coding-agent", "maria", v1alpha1.SandboxReady), owned)
	f := newFixture(t, objs, nil, nil, nil)
	_, body := f.call(t, "GET", "/api/sandboxes?q=boxe-bot", nil)
	var out struct {
		Items []SandboxRow
		Total int
	}
	_ = json.Unmarshal(body, &out)
	if out.Total != 1 || out.Items[0].Template != "coding-agent" || out.Items[0].State != "Running" || out.Items[0].Creator != "maria" {
		t.Errorf("boxe Sandbox row: %s", body)
	}
	code, body := f.call(t, "GET", "/api/sandboxes/research/boxe-bot", nil)
	if code != 200 || !strings.Contains(string(body), `"kind":"Sandbox"`) {
		t.Errorf("get: %d %s", code, body)
	}
}

func ptr[T any](v T) *T { return &v }

func TestPermissionsComeFromAccessReviews(t *testing.T) {
	f := newFixture(t, standardObjects(), nil, nil, func(a authzv1.ResourceAttributes) (bool, string) {
		if a.Resource == "egresspolicies" {
			return false, "no RBAC rule"
		}
		return true, ""
	})
	code, body := f.call(t, "GET", "/api/session", nil)
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	var s struct {
		User struct{ Username string }
		Can  map[string]map[string]Permission
	}
	if err := json.Unmarshal(body, &s); err != nil {
		t.Fatal(err)
	}
	if s.User.Username != "maria" {
		t.Errorf("user %q", s.User.Username)
	}
	p := s.Can["research"]["writeEgressPolicy"]
	if p.Allowed || !strings.Contains(p.Reason, "egresspolicies") || !strings.Contains(p.Reason, "no RBAC rule") {
		t.Errorf("writeEgressPolicy: %+v", p)
	}
	if !s.Can["research"]["createSandbox"].Allowed {
		t.Errorf("createSandbox refused: %+v", s.Can["research"])
	}
}

func TestSandboxListFiltersAndCounts(t *testing.T) {
	f := newFixture(t, standardObjects(), []runtime.Object{sandboxPod("research", "p1", "u1", true)}, nil, nil)
	e, _ := parseEvent(line(time.Now(), "research", "review-bot", "request", "deny", false))
	f.api.Events.add(e)
	code, body := f.call(t, "GET", "/api/sandboxes?owner=me", nil)
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	var out struct {
		Items          []SandboxRow
		Total          int
		Mine, Everyone int
		Counts         map[string]int
	}
	_ = json.Unmarshal(body, &out)
	if out.Total != 1 || out.Mine != 1 || out.Everyone != 2 || out.Items[0].Name != "review-bot" {
		t.Fatalf("owner=me: %s", body)
	}
	if r := out.Items[0]; r.State != "Running" || r.Template != "coding-agent" || r.Blocked != 1 || r.Requests != 1 {
		t.Errorf("row %+v", r)
	}
	_, body = f.call(t, "GET", "/api/sandboxes?state=Starting", nil)
	_ = json.Unmarshal(body, &out)
	if out.Total != 1 || out.Items[0].Name != "other-bot" || out.Counts["Running"] != 1 || out.Counts["Starting"] != 1 {
		t.Errorf("state=Starting: %s", body)
	}
	_, body = f.call(t, "GET", "/api/sandboxes?q=OTHER", nil)
	_ = json.Unmarshal(body, &out)
	if out.Total != 1 || out.Items[0].Name != "other-bot" {
		t.Errorf("q=OTHER: %s", body)
	}
	_, body = f.call(t, "GET", "/api/sandboxes?blocked=1", nil)
	_ = json.Unmarshal(body, &out)
	if out.Total != 1 || out.Items[0].Name != "review-bot" {
		t.Errorf("blocked=1: %s", body)
	}
}

func TestExplainUsesTheClusterPolicies(t *testing.T) {
	f := newFixture(t, standardObjects(), nil, nil, nil)
	code, body := f.call(t, "POST", "/api/explain", map[string]any{"namespace": "research", "labels": map[string]string{"boxe.dev/profile": "coding"},
		"request": "DELETE https://api.github.com/repos/acme/boxe"})
	if code != 200 || !strings.Contains(string(body), `"reason":"NoMatchingRoute"`) {
		t.Fatalf("%d %s", code, body)
	}
	// With a draft that allows it, the same request is allowed.
	draft := egressObj("research", "coding", "github-readonly").Object
	rules := draft["spec"].(map[string]any)["rules"].([]any)
	rules[0].(map[string]any)["https"].(map[string]any)["routes"] = []any{map[string]any{"methods": []any{"GET", "DELETE"}, "paths": []any{"/repos/acme/*"}}}
	code, body = f.call(t, "POST", "/api/explain", map[string]any{"namespace": "research", "labels": map[string]string{"boxe.dev/profile": "coding"},
		"request": "DELETE https://api.github.com/repos/acme/boxe", "draft": draft})
	if code != 200 || !strings.Contains(string(body), `"decision":"allow"`) {
		t.Fatalf("with draft: %d %s", code, body)
	}
}

func TestEgressCheckReportsAConflictWithTheCluster(t *testing.T) {
	f := newFixture(t, standardObjects(), nil, nil, nil)
	draft := egressObj("research", "team-baseline", "").Object
	rule := draft["spec"].(map[string]any)["rules"].([]any)[0].(map[string]any)["https"].(map[string]any)
	delete(rule, "effects") // no credential where the cluster's policy has one: a conflict
	code, body := f.call(t, "POST", "/api/egresspolicies/check", map[string]any{"object": draft})
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	var out struct {
		Invalid  []fieldMessage
		Findings []finding
		YAML     string
	}
	_ = json.Unmarshal(body, &out)
	var conflict bool
	for _, fd := range out.Findings {
		if fd.Severity == "error" {
			conflict = true
		}
	}
	if !conflict || !strings.Contains(out.YAML, "kind: EgressPolicy") {
		t.Errorf("check: %s", body)
	}
}

func TestTemplateRenderAddsWhatBoxeNeeds(t *testing.T) {
	f := newFixture(t, standardObjects(), nil, nil, nil)
	spec := TemplateSpec{Namespace: "research", Name: "pr-reviewer", Profile: "coding", Image: "boxe/sandbox-base:dev", Memory: "4Gi", CPU: "2",
		Ports: []int32{8080}, Docker: true, Env: []envVar{{"GITHUB_TOKEN", "ghp_real"}}, Readiness: []string{"boxe-guest-ready"}, WarmPool: 2}
	code, body := f.call(t, "POST", "/api/templates/render", map[string]any{"spec": spec})
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	s := string(body)
	for _, want := range []string{`"runtimeClassName":"kata-qemu"`, `"automountServiceAccountToken":false`, `"networkPolicyManagement":"Unmanaged"`,
		`"SSL_CERT_FILE"`, `"boxe.dev/sandbox-node":"true"`, `"exec":{"command":["boxe-guest-ready"]}`, `"replicas":2`, `GITHUB_TOKEN looks like a credential`} {
		if !strings.Contains(s, want) {
			t.Errorf("render lacks %s", want)
		}
	}
	spec.Memory = ""
	_, body = f.call(t, "POST", "/api/templates/render", map[string]any{"spec": spec})
	if !strings.Contains(string(body), `"field":"memory"`) {
		t.Errorf("no memory accepted: %s", body)
	}
}

func TestSPAServesIndexForClientRoutes(t *testing.T) {
	files := fstest.MapFS{"index.html": {Data: []byte("<html>console</html>")}, "assets/app.js": {Data: []byte("js")}}
	h := spa(files)
	for path, want := range map[string]string{"/": "console", "/sandboxes": "console", "/assets/app.js": "js"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %q", path, w.Body.String())
		}
	}
}
