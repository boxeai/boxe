package console

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	authnv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	metafake "k8s.io/client-go/metadata/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/credprovider"
	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/sandboxcli"
)

// --- the guard (docs/dev/design-decisions.md, "The console is a local web UI") ---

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
	dyn    *dynfake.FakeDynamicClient
	cancel context.CancelFunc
}

// claim is a SandboxClaim: a boxe Sandbox's backend, never a row of its own.
func claim(ns, name, uid, pool, creator string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "extensions.agents.x-k8s.io/v1beta1", "kind": "SandboxClaim",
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
	var preset, boxes, classes []runtime.Object
	for _, o := range objs {
		if u, ok := o.(*unstructured.Unstructured); ok && u.GetKind() == "Sandbox" {
			boxes = append(boxes, u)
			continue
		}
		if u, ok := o.(*unstructured.Unstructured); ok && u.GetKind() == "SandboxClass" {
			classes = append(classes, u)
			continue
		}
		// A ConfigMap (the k8s provider's namespace policy) is a core
		// object, served by the typed client.
		if cm, ok := o.(*corev1.ConfigMap); ok {
			pods = append(pods, cm)
			continue
		}
		preset = append(preset, o)
	}
	listKinds := map[schema.GroupVersionResource]string{sandboxcli.ClassGVR: "SandboxClassList"}
	for k, v := range sandboxcli.ListKinds {
		listKinds[k] = v
	}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds, preset...)
	for _, o := range boxes {
		u := o.(*unstructured.Unstructured)
		if _, err := dyn.Resource(sandboxcli.BoxeSandboxGVR).Namespace(u.GetNamespace()).Create(context.Background(), u, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	for _, o := range classes {
		if _, err := dyn.Resource(sandboxcli.ClassGVR).Create(context.Background(), o.(*unstructured.Unstructured), metav1.CreateOptions{}); err != nil {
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
	f.dyn = dyn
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

func secretMeta(ns, name string) *metav1.PartialObjectMetadata {
	return &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}}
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

// standardObjects: Sandbox review-bot (maria's, Ready) and other-bot
// (jon's, starting), both of class coding; SandboxPool coding's warm pool
// and template; an EgressPolicy.
func standardObjects() []runtime.Object {
	pool := object(sandboxcli.PoolGVR, "SandboxWarmPool", "research", "coding", map[string]any{"replicas": int64(2), "sandboxTemplateRef": map[string]any{"name": "coding-agent"}})
	pool.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "SandboxPool", Name: "coding", UID: "p-coding", Controller: ptr(true)}})
	return []runtime.Object{
		boxeSandbox("research", "review-bot", "coding", "maria", v1alpha1.SandboxReady),
		boxeSandbox("research", "other-bot", "coding", "jon", v1alpha1.SandboxPending),
		pool,
		object(sandboxcli.TemplateGVR, "SandboxTemplate", "research", "coding-agent", map[string]any{"podTemplate": map[string]any{
			"metadata": map[string]any{"labels": map[string]any{"boxe.dev/profile": "coding"}},
			"spec":     map[string]any{"containers": []any{map[string]any{"name": "main", "image": "x", "ports": []any{map[string]any{"containerPort": int64(8080)}}}}}}}),
		egressObj("research", "coding", "github-readonly"),
	}
}

func TestNoHandlerReadsSecretData(t *testing.T) {
	f := newFixture(t, standardObjects(), []runtime.Object{sandboxPod("research", "p1", "u1", true)},
		[]runtime.Object{secretMeta("research", "github-readonly"), secretMeta("research", "unrelated")}, nil)
	for _, p := range []string{"/api/session", "/api/overview", "/api/sandboxes", "/api/credentials", "/api/classes?namespace=research", "/api/egresspolicies", "/api/ingresspolicies", "/api/warmpools"} {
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
			Name   string
			Exists bool
			UsedBy []secretUse
		}
	}
	_ = json.Unmarshal(body, &creds)
	if len(creds.Secrets) != 1 || creds.Secrets[0].Name != "github-readonly" || !creds.Secrets[0].Exists || len(creds.Secrets[0].UsedBy) != 1 {
		t.Errorf("credentials: %s", body)
	}
	if strings.Contains(string(body), "unrelated") {
		t.Error("a Secret no policy uses was listed")
	}
	if strings.Contains(string(body), `"enabled"`) {
		t.Errorf("credentials still carry enabled: %s", body)
	}
	_, ov := f.call(t, "GET", "/api/overview", nil)
	if strings.Contains(string(ov), "secret-missing") {
		t.Errorf("overview flags an existing Secret as missing: %s", ov)
	}
	// No grant table: nothing is granted, not even the policy's own
	// namespace, and the overview says so.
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
	// The k8s provider's namespace policy grants research shared-keys.
	objs = append(objs, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: credprovider.InstallNamespace, Name: credprovider.NamespacePolicyConfigMap},
		Data:       map[string]string{credprovider.NamespacePolicyKey: "policies: [{namespace: research, allowedNamespaces: [shared-keys]}]"},
	})
	f := newFixture(t, objs, nil,
		[]runtime.Object{secretMeta("research", "github-readonly"), secretMeta("shared-keys", "gh-shared")}, nil)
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

func boxeSandbox(ns, name, class, creator string, phase v1alpha1.SandboxPhase) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": sandboxcli.BoxeSandboxGVR.GroupVersion().String(), "kind": "Sandbox",
		"metadata": map[string]any{"name": name, "namespace": ns, "uid": "b-" + name, "generation": int64(1),
			"creationTimestamp": time.Now().UTC().Format(time.RFC3339), "annotations": map[string]any{sandboxcli.AnnotationCreator: creator}},
		"spec": map[string]any{"className": class},
		"status": map[string]any{"phase": string(phase), "observedGeneration": int64(1),
			"conditions": []any{map[string]any{"type": "Ready", "status": "True", "reason": "Ready", "message": "", "lastTransitionTime": time.Now().UTC().Format(time.RFC3339)}}},
	}}
}

// A Sandbox is listed once, by its boxe Sandbox: its claim, or any other
// claim, is no row.
func TestBoxeSandboxesAreListedOnce(t *testing.T) {
	owned := claim("research", "boxe-bot", "u3", "coding", "maria")
	owned.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "Sandbox", Name: "boxe-bot", UID: "b-boxe-bot", Controller: ptr(true)}})
	objs := append(standardObjects(), boxeSandbox("research", "boxe-bot", "agent", "maria", v1alpha1.SandboxReady), owned,
		claim("research", "stray", "u4", "coding", "maria"))
	f := newFixture(t, objs, nil, nil, nil)
	_, body := f.call(t, "GET", "/api/sandboxes?q=boxe-bot", nil)
	var out struct {
		Items []SandboxRow
		Total int
	}
	_ = json.Unmarshal(body, &out)
	if out.Total != 1 || out.Items[0].Class != "agent" || out.Items[0].State != "Running" || out.Items[0].Creator != "maria" {
		t.Errorf("boxe Sandbox row: %s", body)
	}
	_, body = f.call(t, "GET", "/api/sandboxes?class=agent&owner=all", nil)
	_ = json.Unmarshal(body, &out)
	if out.Total != 1 || out.Items[0].Name != "boxe-bot" {
		t.Errorf("class=agent: %s", body)
	}
	code, body := f.call(t, "GET", "/api/sandboxes/research/boxe-bot", nil)
	if code != 200 || !strings.Contains(string(body), `"kind":"Sandbox"`) {
		t.Errorf("get: %d %s", code, body)
	}
	_, body = f.call(t, "GET", "/api/sandboxes?owner=all", nil)
	_ = json.Unmarshal(body, &out)
	if out.Total != 3 || strings.Contains(string(body), "stray") {
		t.Errorf("all: %s", body)
	}
	if code, body := f.call(t, "GET", "/api/sandboxes/research/stray", nil); code != http.StatusNotFound {
		t.Errorf("get a claim of no boxe Sandbox: %d %s", code, body)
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
	if r := out.Items[0]; r.State != "Running" || r.Class != "coding" || r.Blocked != 1 || r.Requests != 1 {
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

// --- SandboxClasses ---

func sandboxClass(name string, spec map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": sandboxcli.ClassGVR.GroupVersion().String(), "kind": "SandboxClass",
		"metadata": map[string]any{"name": name, "generation": int64(1)},
		"spec":     spec,
		"status": map[string]any{"conditions": []any{map[string]any{"type": "Accepted", "status": "True", "reason": "Accepted",
			"message": "", "observedGeneration": int64(1), "lastTransitionTime": time.Now().UTC().Format(time.RFC3339)}}},
	}}
}

func classObjects() []runtime.Object {
	return []runtime.Object{
		sandboxClass("agent", map[string]any{"runtimeClassName": "kata-qemu",
			"image":     map[string]any{"default": "boxe/sandbox-base:dev", "allowed": []any{"*"}},
			"resources": map[string]any{"default": map[string]any{"cpu": "1", "memory": "1Gi"}, "max": map[string]any{"cpu": "4", "memory": "8Gi"}},
			"labels":    map[string]any{"boxe.dev/profile": "coding"},
			"env":       []any{map[string]any{"name": "BOXE_DOCKER", "value": "off"}}}),
		sandboxClass("locked", map[string]any{"runtimeClassName": "kata-qemu",
			"image":     map[string]any{"default": "ghcr.io/acme/notebook:1"},
			"resources": map[string]any{"default": map[string]any{"cpu": "1", "memory": "1Gi"}}}),
		sandboxClass("docker", map[string]any{"runtimeClassName": "kata-qemu",
			"image":     map[string]any{"default": "boxe/sandbox-base:dev", "allowed": []any{"*"}},
			"resources": map[string]any{"default": map[string]any{"cpu": "2", "memory": "2Gi"}},
			"security":  map[string]any{"level": "Privileged"},
			"disk":      map[string]any{"mountPath": "/var/lib/boxe/docker-store", "size": "20Gi"}}),
	}
}

func TestClassesListsOnlyTheClassesTheUserMayUse(t *testing.T) {
	f := newFixture(t, append(standardObjects(), classObjects()...), nil, nil, func(a authzv1.ResourceAttributes) (bool, string) {
		if a.Resource == "sandboxclasses" && a.Verb == "use" {
			return a.Namespace == "research" && a.Name != "docker", "no use grant"
		}
		return true, ""
	})
	code, body := f.call(t, "GET", "/api/classes?namespace=research", nil)
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	var out sandboxcli.Classes
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range out.Classes {
		names = append(names, c.Name)
	}
	if strings.Join(names, ",") != "agent,locked" {
		t.Fatalf("classes %v, want agent,locked: %s", names, body)
	}
	a := out.Classes[0]
	if a.Level != "NonRoot" || a.Labels["boxe.dev/class"] != "agent" || a.Labels["boxe.dev/profile"] != "coding" ||
		len(a.EgressPolicies) != 1 || a.MaxMemory != "8Gi" || len(a.AllowedImages) != 1 || a.AllowedImages[0] != "*" || len(a.Env) != 1 {
		t.Errorf("agent: %+v", a)
	}
	if l := out.Classes[1]; len(l.AllowedImages) != 0 || l.MaxCPU != "1" {
		t.Errorf("locked: %+v", l)
	}
	if code, body := f.call(t, "GET", "/api/classes?namespace=ci", nil); code != 200 || strings.Contains(string(body), `"name":"agent"`) {
		t.Errorf("ci, where no class may be used: %d %s", code, body)
	}
	if code, _ := f.call(t, "GET", "/api/classes", nil); code != http.StatusUnprocessableEntity {
		t.Errorf("no namespace: %d", code)
	}
	for _, m := range []string{"POST", "PUT", "DELETE"} {
		if code, _ := f.call(t, m, "/api/classes", map[string]any{}); code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
			t.Errorf("%s /api/classes: %d, want no write endpoint", m, code)
		}
	}
	if code, _ := f.call(t, "GET", "/api/templates", nil); code != http.StatusNotFound {
		t.Errorf("GET /api/templates: %d, want 404", code)
	}
}

func TestCreateSandboxWritesOnlyTheClassFields(t *testing.T) {
	f := newFixture(t, append(standardObjects(), classObjects()...), nil, nil, nil)
	// Fields the request has no place for are dropped: no labels,
	// annotations, template or security reach the object. Ports are the
	// Sandbox's own.
	req := map[string]any{"namespace": "research", "name": "pr-1", "className": "agent", "image": "ghcr.io/acme/opencode:1.4",
		"env": []any{map[string]any{"name": "MODEL", "value": "sonnet"}}, "cpu": "2", "memory": "2Gi", "args": []any{"sleep", "infinity"},
		"template": "coding-agent", "labels": map[string]any{"boxe.dev/profile": "admin"}, "ports": []any{22}, "security": map[string]any{"level": "Privileged"}}
	code, body := f.call(t, "POST", "/api/sandboxes", req)
	if code != http.StatusCreated {
		t.Fatalf("%d %s", code, body)
	}
	u, err := f.dyn.Resource(sandboxcli.BoxeSandboxGVR).Namespace("research").Get(context.Background(), "pr-1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	spec, _, _ := unstructured.NestedMap(u.Object, "spec")
	var keys []string
	for k := range spec {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != "args,className,env,image,ports,resources" {
		t.Errorf("spec keys %v: %v", keys, spec)
	}
	if ports, _, _ := unstructured.NestedSlice(u.Object, "spec", "ports"); len(ports) != 1 || ports[0] != int64(22) {
		t.Errorf("ports %v", ports)
	}
	if res, _, _ := unstructured.NestedStringMap(u.Object, "spec", "resources"); res["cpu"] != "2" || res["memory"] != "2Gi" {
		t.Errorf("resources %v", res)
	}
	if len(u.GetLabels()) != 0 || len(u.GetAnnotations()) != 0 {
		t.Errorf("metadata carries labels %v or annotations %v", u.GetLabels(), u.GetAnnotations())
	}

	// Out of the class's bounds: refused before anything is written, with
	// the reason and the field.
	for _, c := range []struct {
		req           map[string]any
		reason, field string
	}{
		{map[string]any{"namespace": "research", "name": "x1", "className": "locked", "image": "python:3"}, v1alpha1.ReasonImageNotAllowed, "image"},
		{map[string]any{"namespace": "research", "name": "x2", "className": "agent", "memory": "64Gi"}, v1alpha1.ReasonResourcesNotAllowed, "resources"},
		{map[string]any{"namespace": "research", "name": "x3", "className": "agent", "env": []any{map[string]any{"name": "BOXE_DOCKER", "value": "on"}}}, v1alpha1.ReasonEnvNotAllowed, "env"},
		{map[string]any{"namespace": "research", "name": "x4", "className": "agent", "env": []any{map[string]any{"name": "SSL_CERT_FILE", "value": "/x"}}}, v1alpha1.ReasonEnvNotAllowed, "env"},
		{map[string]any{"namespace": "research", "name": "x5", "className": "nope"}, v1alpha1.ReasonClassNotFound, "className"},
	} {
		code, body := f.call(t, "POST", "/api/sandboxes", c.req)
		var e struct {
			Error struct{ Message, Reason, Field string }
		}
		_ = json.Unmarshal(body, &e)
		if code != http.StatusUnprocessableEntity || e.Error.Reason != c.reason || e.Error.Field != c.field || e.Error.Message == "" {
			t.Errorf("%v: %d %s", c.req, code, body)
		}
		if _, err := f.dyn.Resource(sandboxcli.BoxeSandboxGVR).Namespace("research").Get(context.Background(), c.req["name"].(string), metav1.GetOptions{}); err == nil {
			t.Errorf("%v was written", c.req)
		}
	}
	if code, body := f.call(t, "POST", "/api/sandboxes", map[string]any{"namespace": "research", "name": "x6"}); code != http.StatusUnprocessableEntity || !strings.Contains(string(body), `"field":"className"`) {
		t.Errorf("no class: %d %s", code, body)
	}
	// No use grant: admission refuses, and the page is told so as such.
	f.dyn.PrependReactor("create", "sandboxes", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(sandboxcli.BoxeSandboxGVR.GroupResource(), "x7",
			errors.New("ValidatingAdmissionPolicy 'boxe-sandbox-class-use' with binding 'boxe-sandbox-class-use' denied request: you may not use SandboxClass agent in research"))
	})
	code, body = f.call(t, "POST", "/api/sandboxes", map[string]any{"namespace": "research", "name": "x7", "className": "agent"})
	if code != http.StatusForbidden || !strings.Contains(string(body), `"reason":"Forbidden"`) || !strings.Contains(string(body), "admission refused the Sandbox") ||
		!strings.Contains(string(body), "may not use SandboxClass agent") {
		t.Errorf("use refused: %d %s", code, body)
	}
}

func TestWarmPoolsHideTheEmptyPoolsOfClassMadeSandboxes(t *testing.T) {
	rendered := object(sandboxcli.PoolGVR, "SandboxWarmPool", "research", "boxe-b-boxe-bot", map[string]any{"replicas": int64(0), "sandboxTemplateRef": map[string]any{"name": "boxe-b-boxe-bot"}})
	rendered.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "Sandbox", Name: "boxe-bot", UID: "b-boxe-bot", Controller: ptr(true)}})
	f := newFixture(t, append(standardObjects(), rendered), nil, nil, nil)
	code, body := f.call(t, "GET", "/api/warmpools?namespace=research", nil)
	if code != 200 || !strings.Contains(string(body), `"name":"coding"`) || strings.Contains(string(body), "boxe-b-boxe-bot") {
		t.Errorf("%d %s", code, body)
	}
}

func TestSessionHasNoTemplatePermission(t *testing.T) {
	f := newFixture(t, standardObjects(), nil, nil, nil)
	_, body := f.call(t, "GET", "/api/session", nil)
	if strings.Contains(string(body), "writeTemplate") || !strings.Contains(string(body), `"createSandbox"`) {
		t.Errorf("session: %s", body)
	}
}

// TestIngressCheckCountsTheSandboxesPorts: a port counts as declared
// when a boxe Sandbox the policy selects (through its class's labels)
// declares it in its own spec; a class no longer declares ports.
func TestIngressCheckCountsTheSandboxesPorts(t *testing.T) {
	sb := boxeSandbox("research", "web", "agent", "maria", v1alpha1.SandboxReady)
	_ = unstructured.SetNestedSlice(sb.Object, []any{int64(8080)}, "spec", "ports")
	f := newFixture(t, append(append(standardObjects(), classObjects()...), sb), nil, nil, nil)
	check := func(port int64) []finding {
		t.Helper()
		code, body := f.call(t, "POST", "/api/ingresspolicies/check", map[string]any{"object": map[string]any{
			"metadata": map[string]any{"name": "web", "namespace": "research"},
			"spec": map[string]any{"sandboxSelector": map[string]any{"matchLabels": map[string]any{"boxe.dev/class": "agent"}},
				"rules": []any{map[string]any{"ports": []any{port}, "from": []any{map[string]any{"creator": map[string]any{}}}}}},
		}})
		if code != http.StatusOK {
			t.Fatalf("%d %s", code, body)
		}
		var out struct {
			Invalid  []fieldMessage
			Findings []finding
		}
		if err := json.Unmarshal(body, &out); err != nil || len(out.Invalid) != 0 {
			t.Fatalf("%v %s", err, body)
		}
		return out.Findings
	}
	if got := check(8080); len(got) != 0 {
		t.Errorf("port 8080, declared by Sandbox web: %+v", got)
	}
	if got := check(9090); len(got) != 1 || got[0].Code != "port-not-declared" {
		t.Errorf("port 9090, declared by none: %+v", got)
	}
}

// A cluster policy holding a field this build does not know (a
// misspelled matchLabels, which the API server keeps) is shown
// Invalid, computed, whatever its status, the way the gateways refuse it,
// and the explain decides nothing while it is there. The same for an
// IngressPolicy.
func TestPolicyWithUnknownFieldReportedInvalid(t *testing.T) {
	typo := egressObj("research", "typo", "github-readonly")
	typo.Object["spec"].(map[string]any)["sandboxSelector"] = map[string]any{"matchLabel": map[string]any{"boxe.dev/profile": "coding"}}
	ingTypo := object(sandboxcli.IngressGVR, "IngressPolicy", "research", "ing-typo", map[string]any{
		"sandboxSelector": map[string]any{"matchLabel": map[string]any{"boxe.dev/profile": "coding"}},
		"rules":           []any{map[string]any{"ports": []any{int64(8080)}, "from": []any{map[string]any{"spiffeIDs": []any{"spiffe://example.org/x"}}}}},
	})
	f := newFixture(t, append(standardObjects(), typo, ingTypo), nil, nil, nil)

	code, body := f.call(t, "GET", "/api/egresspolicies?namespace=research", nil)
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	var items []egressItem
	if err := json.Unmarshal(body, &items); err != nil {
		t.Fatal(err)
	}
	seen := map[string]PolicyStatus{}
	for _, it := range items {
		seen[it.Status.Name] = it.Status
	}
	if st := seen["research/typo"]; st.Accepted != "False" || st.Reason != v1alpha1.ReasonInvalid || st.Source != "computed" || !strings.Contains(st.Message, "matchLabel") {
		t.Errorf("typo: %+v, want Invalid, computed, naming the field", st)
	}
	if st := seen["research/coding"]; st.Reason == v1alpha1.ReasonInvalid {
		t.Errorf("coding: %+v", st)
	}

	code, body = f.call(t, "POST", "/api/explain", map[string]any{"namespace": "research", "labels": map[string]string{"boxe.dev/profile": "coding"},
		"request": "GET https://api.github.com/repos/acme/boxe"})
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), "research/typo") {
		t.Errorf("explain with an Invalid cluster policy: %d %s", code, body)
	}

	code, body = f.call(t, "GET", "/api/ingresspolicies?namespace=research", nil)
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	var ing []ingressItem
	if err := json.Unmarshal(body, &ing); err != nil {
		t.Fatal(err)
	}
	if len(ing) != 1 || ing[0].Status.Accepted != "False" || ing[0].Status.Reason != v1alpha1.ReasonInvalid || ing[0].Status.Source != "computed" {
		t.Errorf("ingress: %s", body)
	}
}
