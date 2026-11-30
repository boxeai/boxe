package console

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	authnv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policyschema"
	"github.com/samueltorres/boxe/internal/sandboxcli"
)

// API is the console's HTTP API (docs/contracts/console-api.md).
type API struct {
	Clients *sandboxcli.Clients
	Cache   *Cache
	Events  *Events
	Site    sandboxcli.Site
	// Context and Server name the kubeconfig context and API server.
	Context, Server, Version string
	Now                      func() time.Time

	permMu sync.Mutex
	perms  map[string]permEntry
}

type permEntry struct {
	p  Permission
	at time.Time
}

// Permission is one SelfSubjectAccessReview's answer.
type Permission struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
}

// Handler returns the API's routes.
func (a *API) Handler() http.Handler {
	if a.Now == nil {
		a.Now = time.Now
	}
	m := http.NewServeMux()
	m.HandleFunc("GET /api/session", a.session)
	m.HandleFunc("GET /api/health", a.health)
	m.HandleFunc("GET /api/overview", a.overview)

	m.HandleFunc("GET /api/sandboxes", a.listSandboxes)
	m.HandleFunc("POST /api/sandboxes", a.createSandbox)
	m.HandleFunc("GET /api/sandboxes/{namespace}/{name}", a.getSandbox)
	m.HandleFunc("DELETE /api/sandboxes/{namespace}/{name}", a.deleteSandbox)
	m.HandleFunc("GET /api/warmpools", a.warmPools)

	m.HandleFunc("GET /api/events/recent", a.recentEvents)
	m.HandleFunc("GET /api/events/stream", a.streamEvents)
	m.HandleFunc("POST /api/explain", a.explain)

	m.HandleFunc("GET /api/egresspolicies", a.listEgress)
	m.HandleFunc("POST /api/egresspolicies/check", a.checkEgress)
	m.HandleFunc("POST /api/egresspolicies", a.writeEgress)
	m.HandleFunc("GET /api/egresspolicies/{namespace}/{name}", a.getEgress)
	m.HandleFunc("PUT /api/egresspolicies/{namespace}/{name}", a.writeEgress)
	m.HandleFunc("DELETE /api/egresspolicies/{namespace}/{name}", a.deleteEgress)

	m.HandleFunc("GET /api/ingresspolicies", a.listIngress)
	m.HandleFunc("POST /api/ingresspolicies/check", a.checkIngress)
	m.HandleFunc("POST /api/ingresspolicies", a.writeIngress)
	m.HandleFunc("GET /api/ingresspolicies/{namespace}/{name}", a.getIngress)
	m.HandleFunc("PUT /api/ingresspolicies/{namespace}/{name}", a.writeIngress)
	m.HandleFunc("DELETE /api/ingresspolicies/{namespace}/{name}", a.deleteIngress)

	m.HandleFunc("GET /api/templates", a.listTemplates)
	m.HandleFunc("POST /api/templates/render", a.renderTemplate)
	m.HandleFunc("POST /api/templates", a.writeTemplate)
	m.HandleFunc("PUT /api/templates/{namespace}/{name}", a.writeTemplate)
	m.HandleFunc("DELETE /api/templates/{namespace}/{name}", a.deleteTemplate)

	m.HandleFunc("GET /api/credentials", a.credentials)
	m.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "NotFound", "no such console API: "+r.Method+" "+r.URL.Path, "")
	})
	return m
}

// namespaceParam is ?namespace=, checked against the console's scope.
func (a *API) namespaceParam(r *http.Request) string {
	return strings.TrimSpace(r.URL.Query().Get("namespace"))
}

// --- session ---

func (a *API) session(w http.ResponseWriter, r *http.Request) {
	type user struct {
		Username string   `json:"username"`
		Groups   []string `json:"groups"`
	}
	out := struct {
		User            user                             `json:"user"`
		Context         string                           `json:"context"`
		Server          string                           `json:"server"`
		Version         string                           `json:"version"`
		TrustDomain     string                           `json:"trustDomain"`
		IngressDomain   string                           `json:"ingressDomain"`
		IngressAudience string                           `json:"ingressAudience"`
		Namespaces      []string                         `json:"namespaces"`
		Can             map[string]map[string]Permission `json:"can"`
		Warnings        []string                         `json:"warnings"`
	}{Context: a.Context, Server: a.Server, Version: a.Version, TrustDomain: a.Site.TrustDomain, IngressDomain: a.Site.IngressDomain,
		Namespaces: a.Cache.TeamNamespaces(), Can: map[string]map[string]Permission{}, Warnings: append([]string{}, a.Site.Warnings...)}
	out.User.Groups = []string{}
	if rev, err := a.Clients.Kube.AuthenticationV1().SelfSubjectReviews().Create(r.Context(), &authnv1.SelfSubjectReview{}, metav1.CreateOptions{}); err == nil {
		out.User = user{Username: rev.Status.UserInfo.Username, Groups: rev.Status.UserInfo.Groups}
		if out.User.Groups == nil {
			out.User.Groups = []string{}
		}
	} else {
		out.Warnings = append(out.Warnings, "cannot tell who you are (SelfSubjectReview): "+err.Error())
	}
	for _, ns := range out.Namespaces {
		out.Can[ns] = a.permissions(r.Context(), ns)
	}
	for kind, why := range a.Cache.Unavailable() {
		out.Warnings = append(out.Warnings, fmt.Sprintf("%s are not shown: %s", kind, why))
	}
	if n, err := a.Events.Status(); err != "" && n == 0 {
		out.Warnings = append(out.Warnings, "activity is unavailable: "+err)
	}
	sort.Strings(out.Warnings)
	writeJSON(w, http.StatusOK, out)
}

// permissions asks the API server what the user may do in ns, as each
// action the UI offers needs it. Answers are kept for a minute.
func (a *API) permissions(ctx context.Context, ns string) map[string]Permission {
	ask := func(key, verb, group, resource, sub, namespace string) Permission {
		k := strings.Join([]string{verb, group, resource, sub, namespace}, "|")
		a.permMu.Lock()
		if a.perms == nil {
			a.perms = map[string]permEntry{}
		}
		if e, ok := a.perms[k]; ok && a.Now().Sub(e.at) < time.Minute {
			a.permMu.Unlock()
			return e.p
		}
		a.permMu.Unlock()
		p := a.review(ctx, verb, group, resource, sub, namespace)
		a.permMu.Lock()
		a.perms[k] = permEntry{p: p, at: a.Now()}
		a.permMu.Unlock()
		return p
	}
	// Sandboxes are created and deleted as boxe Sandboxes (P8.1), as
	// boxectl sandbox does.
	boxe := v1alpha1.GroupVersion.Group
	out := map[string]Permission{
		"createSandbox":      ask("createSandbox", "create", boxe, sandboxcli.BoxeSandboxGVR.Resource, "", ns),
		"deleteSandbox":      ask("deleteSandbox", "delete", boxe, sandboxcli.BoxeSandboxGVR.Resource, "", ns),
		"exec":               ask("exec", "create", "", "pods", "exec", ns),
		"writeEgressPolicy":  ask("writeEgressPolicy", "create", boxe, "egresspolicies", "", ns),
		"writeIngressPolicy": ask("writeIngressPolicy", "create", boxe, "ingresspolicies", "", ns),
		"writeTemplate":      ask("writeTemplate", "create", sandboxcli.TemplateGVR.Group, "sandboxtemplates", "", ns),
		"readEvents":         ask("readEvents", "get", "", "pods", "log", systemNamespace),
	}
	if t := out["writeTemplate"]; t.Allowed {
		if p := ask("writePool", "create", sandboxcli.PoolGVR.Group, "sandboxwarmpools", "", ns); !p.Allowed {
			out["writeTemplate"] = Permission{Reason: "you can write templates but not their warm pools in " + ns}
		}
	}
	return out
}

func (a *API) review(ctx context.Context, verb, group, resource, sub, ns string) Permission {
	rev, err := a.Clients.Kube.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authzv1.SelfSubjectAccessReview{
		Spec: authzv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authzv1.ResourceAttributes{
			Namespace: ns, Verb: verb, Group: group, Resource: resource, Subresource: sub}},
	}, metav1.CreateOptions{})
	what := resource
	if sub != "" {
		what += "/" + sub
	}
	if err != nil {
		return Permission{Reason: fmt.Sprintf("cannot check whether you may %s %s in %s: %v", verb, what, ns, err)}
	}
	if rev.Status.Allowed {
		return Permission{Allowed: true}
	}
	reason := fmt.Sprintf("your Kubernetes permissions do not allow %s on %s in %s", verb, what, ns)
	if rev.Status.Reason != "" {
		reason += " (" + rev.Status.Reason + ")"
	}
	return Permission{Reason: reason}
}

// --- health ---

func (a *API) health(w http.ResponseWriter, r *http.Request) {
	type item struct {
		Name   string `json:"name"`
		OK     bool   `json:"ok"`
		Detail string `json:"detail"`
	}
	var items []item
	state := "ok"
	degrade := func() {
		if state == "ok" {
			state = "degraded"
		}
	}
	sentinel := func(label string, present bool, closes bool) {
		if present {
			items = append(items, item{label, true, "present"})
			return
		}
		items = append(items, item{label, false, "missing: the gateway trusts no policy list until it is re-applied"})
		if closes {
			state = "closed"
		} else {
			degrade()
		}
	}
	egressSentinel, ingressSentinel := false, false
	for _, p := range a.Cache.EgressPolicies(systemNamespace) {
		if policyschema.Egress.IsSentinel(p.Namespace, p.Name) {
			egressSentinel = true
		}
	}
	for _, p := range a.Cache.IngressPolicies(systemNamespace) {
		if policyschema.Ingress.IsSentinel(p.Namespace, p.Name) {
			ingressSentinel = true
		}
	}
	sentinel("EgressPolicy schema sentinel", egressSentinel, true)
	sentinel("IngressPolicy schema sentinel", ingressSentinel, false)

	ctx := r.Context()
	if deps, err := a.Clients.Kube.AppsV1().Deployments(systemNamespace).List(ctx, metav1.ListOptions{}); err != nil {
		items = append(items, item{"boxe Deployments", false, "cannot read: " + err.Error()})
		degrade()
	} else {
		for _, d := range deps.Items {
			want := int32(1)
			if d.Spec.Replicas != nil {
				want = *d.Spec.Replicas
			}
			ok := d.Status.ReadyReplicas >= want
			items = append(items, item{d.Name, ok, fmt.Sprintf("%d of %d ready", d.Status.ReadyReplicas, want)})
			if !ok {
				degrade()
			}
		}
	}
	if dss, err := a.Clients.Kube.AppsV1().DaemonSets(systemNamespace).List(ctx, metav1.ListOptions{}); err == nil {
		for _, d := range dss.Items {
			ok := d.Status.NumberReady >= d.Status.DesiredNumberScheduled
			items = append(items, item{d.Name, ok, fmt.Sprintf("%d of %d nodes ready", d.Status.NumberReady, d.Status.DesiredNumberScheduled)})
			if !ok {
				degrade()
			}
		}
	}
	if nodes, err := a.Clients.Kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{}); err != nil {
		items = append(items, item{"Sandbox nodes", false, "cannot read nodes: " + err.Error()})
	} else {
		var tainted []string
		for _, n := range nodes.Items {
			for _, t := range n.Spec.Taints {
				if t.Key == "boxe.dev/not-enforcing" {
					tainted = append(tainted, n.Name)
				}
			}
		}
		if len(tainted) > 0 {
			items = append(items, item{"Sandbox nodes", false, "not enforcing yet, so they take no Sandboxes: " + strings.Join(tainted, ", ")})
			degrade()
		} else {
			items = append(items, item{"Sandbox nodes", true, "every node is enforcing"})
		}
	}
	if n, err := a.Events.Status(); err != "" {
		items = append(items, item{"Decision events", false, err})
		degrade()
	} else {
		items = append(items, item{"Decision events", n > 0, fmt.Sprintf("following %d producer containers", n)})
		if n == 0 {
			degrade()
		}
	}
	writeJSON(w, http.StatusOK, struct {
		State string `json:"state"`
		Items []item `json:"items"`
	}{state, items})
}
