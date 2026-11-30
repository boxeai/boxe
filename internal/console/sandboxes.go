package console

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
	"github.com/samueltorres/boxe/internal/sandboxcli"
)

// SandboxRow is one Sandbox in the list: a boxe Sandbox, or a SandboxClaim
// written directly.
type SandboxRow struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// Class is a boxe Sandbox's SandboxClass; Template a direct claim's.
	Class     string `json:"class,omitempty"`
	Template  string `json:"template,omitempty"`
	State     string `json:"state"`
	Detail    string `json:"detail,omitempty"`
	Creator   string `json:"creator"`
	CreatedAt string `json:"createdAt"`
	Requests  int    `json:"requests"`
	Blocked   int    `json:"blocked"`
}

// rows builds a row per boxe Sandbox in ns ("" for all), and one per
// SandboxClaim no boxe Sandbox owns, from the caches.
func (a *API) rows(ns string) []SandboxRow {
	poolTemplate := map[string]string{} // ns/pool -> template
	for _, p := range a.Cache.Pools(ns) {
		t, _, _ := unstructured.NestedString(p.Object, "spec", "sandboxTemplateRef", "name")
		poolTemplate[p.GetNamespace()+"/"+p.GetName()] = t
	}
	podsByClaim := map[string][]*corev1.Pod{}
	for _, p := range a.Cache.Pods(ns) {
		if uid := p.Labels[sandboxbinding.LabelClaimUID]; uid != "" {
			podsByClaim[uid] = append(podsByClaim[uid], p)
		}
	}
	tallies := a.Events.Tallies()
	var out []SandboxRow
	for _, sb := range a.Cache.Boxes(ns) {
		row := SandboxRow{Namespace: sb.Namespace, Name: sb.Name, Class: sb.Spec.ClassName,
			Creator: sb.Annotations[sandboxcli.AnnotationCreator], CreatedAt: sb.CreationTimestamp.UTC().Format(time.RFC3339)}
		row.State, row.Detail = boxeState(sb)
		t := tallies[row.Namespace+"/"+row.Name]
		row.Requests, row.Blocked = t.Requests, t.Blocked
		out = append(out, row)
	}
	for _, c := range a.Cache.Claims(ns) {
		if sandboxcli.OwnedByBoxe(c.GetOwnerReferences()) {
			continue // its boxe Sandbox has the row
		}
		pool, _, _ := unstructured.NestedString(c.Object, "spec", "warmPoolRef", "name")
		row := SandboxRow{Namespace: c.GetNamespace(), Name: c.GetName(), Template: poolTemplate[c.GetNamespace()+"/"+pool],
			Creator: c.GetAnnotations()[sandboxcli.AnnotationCreator], CreatedAt: c.GetCreationTimestamp().UTC().Format(time.RFC3339)}
		if row.Template == "" {
			row.Template = pool
		}
		row.State, row.Detail = claimState(c, podsByClaim[string(c.GetUID())])
		t := tallies[row.Namespace+"/"+row.Name]
		row.Requests, row.Blocked = t.Requests, t.Blocked
		out = append(out, row)
	}
	return out
}

// boxeState is the list's short state for a boxe Sandbox, from the status
// boxe-controller wrote: Running when its phase is Ready (bound, with a
// current certificate), Problem when it is Failed (no claim made), Starting
// otherwise.
func boxeState(sb *v1alpha1.Sandbox) (string, string) {
	if sb.DeletionTimestamp != nil {
		return "Starting", "being deleted"
	}
	ready := meta.FindStatusCondition(sb.Status.Conditions, v1alpha1.ConditionReady)
	switch {
	case len(sb.Status.Conditions) == 0:
		return "Starting", "boxe-controller has not reported on it yet"
	case sb.Status.ObservedGeneration < sb.Generation:
		return "Starting", "boxe-controller has not reported on its latest change yet"
	case sb.Status.Phase == v1alpha1.SandboxFailed:
		if c := meta.FindStatusCondition(sb.Status.Conditions, v1alpha1.ConditionClaimed); c != nil && c.Message != "" {
			return "Problem", c.Message
		}
		return "Problem", "boxe-controller made no claim for it"
	case sb.Status.Phase == v1alpha1.SandboxReady:
		return "Running", ""
	case ready != nil && ready.Message != "":
		return "Starting", ready.Message
	}
	return "Starting", "waiting for a VM to be bound"
}

// claimState is the list's short state: Running when the claim's one live
// pod is running and ready (its readiness is the Guest's own exec probe),
// Problem when the binding is ambiguous or the pod failed, Starting
// otherwise. The Sandbox page shows the full summary, certificate included.
func claimState(c *unstructured.Unstructured, pods []*corev1.Pod) (string, string) {
	if c.GetDeletionTimestamp() != nil {
		return "Starting", "being deleted"
	}
	var live []*corev1.Pod
	for _, p := range pods {
		if p.DeletionTimestamp == nil && p.Status.Phase != corev1.PodSucceeded {
			live = append(live, p)
		}
	}
	switch {
	case len(live) == 0:
		return "Starting", "waiting for a VM to be bound"
	case len(live) > 1:
		return "Problem", fmt.Sprintf("%d pods carry this claim; boxe gives it no identity until one remains", len(live))
	}
	p := live[0]
	if p.Status.Phase == corev1.PodFailed {
		return "Problem", "the VM's pod failed: " + p.Status.Reason
	}
	if p.Status.Phase != corev1.PodRunning {
		return "Starting", "pod " + strings.ToLower(string(p.Status.Phase))
	}
	for _, cond := range p.Status.Conditions {
		if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
			return "Running", ""
		}
	}
	return "Starting", "the Guest is not ready yet"
}

func (a *API) listSandboxes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	all := a.rows(a.namespaceParam(r))
	me := a.username(r)
	everyone, mine := len(all), 0
	for _, row := range all {
		if row.Creator == me {
			mine++
		}
	}
	text := strings.ToLower(strings.TrimSpace(q.Get("q")))
	var filtered []SandboxRow
	for _, row := range all {
		if q.Get("owner") == "me" && row.Creator != me {
			continue
		}
		if c := q.Get("class"); c != "" && row.Class != c {
			continue
		}
		if q.Get("blocked") == "1" && row.Blocked == 0 {
			continue
		}
		if text != "" && !strings.Contains(strings.ToLower(row.Name), text) && !strings.Contains(strings.ToLower(row.Creator), text) {
			continue
		}
		filtered = append(filtered, row)
	}
	counts := map[string]int{"all": len(filtered), "Running": 0, "Starting": 0, "Problem": 0}
	var items []SandboxRow
	for _, row := range filtered {
		counts[row.State]++
		if st := q.Get("state"); st == "" || st == "all" || st == row.State {
			items = append(items, row)
		}
	}
	switch q.Get("sort") {
	case "oldest":
		sort.SliceStable(items, func(i, j int) bool { return items[i].CreatedAt < items[j].CreatedAt })
	case "name":
		sort.SliceStable(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	case "blocked":
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].Blocked != items[j].Blocked {
				return items[i].Blocked > items[j].Blocked
			}
			return items[i].Name < items[j].Name
		})
	default:
		sort.SliceStable(items, func(i, j int) bool { return items[i].CreatedAt > items[j].CreatedAt })
	}
	size := intParam(q.Get("size"), 50, 1, 500)
	page := intParam(q.Get("page"), 0, 0, 1<<20)
	total := len(items)
	from := min(page*size, total)
	to := min(from+size, total)
	writeJSON(w, http.StatusOK, struct {
		Items    []SandboxRow   `json:"items"`
		Total    int            `json:"total"`
		Counts   map[string]int `json:"counts"`
		Mine     int            `json:"mine"`
		Everyone int            `json:"everyone"`
	}{nonNil(items[from:to]), total, counts, mine, everyone})
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func intParam(s string, def, lo, hi int) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return max(lo, min(hi, n))
}

// username is who the user is, as the API server says (cached by session).
func (a *API) username(r *http.Request) string {
	a.permMu.Lock()
	if e, ok := a.perms["whoami"]; ok {
		a.permMu.Unlock()
		return e.p.Reason
	}
	a.permMu.Unlock()
	name := ""
	if rev, err := a.Clients.Kube.AuthenticationV1().SelfSubjectReviews().Create(r.Context(), selfReview(), createOpts); err == nil {
		name = rev.Status.UserInfo.Username
		a.permMu.Lock()
		if a.perms == nil {
			a.perms = map[string]permEntry{}
		}
		a.perms["whoami"] = permEntry{p: Permission{Reason: name}, at: a.Now()}
		a.permMu.Unlock()
	}
	return name
}

type sandboxDetail struct {
	sandboxcli.Summary
	CreatedAt string  `json:"createdAt"`
	Ports     []int32 `json:"ports"`
	// RowState and StateDetail are the list's Running, Starting or
	// Problem, from the same caches as the list.
	RowState    string `json:"rowState"`
	StateDetail string `json:"stateDetail,omitempty"`
}

func (a *API) getSandbox(w http.ResponseWriter, r *http.Request) {
	ns, name := r.PathValue("namespace"), r.PathValue("name")
	s, err := a.Clients.Get(r.Context(), ns, name, a.Site, a.Now())
	if err != nil {
		if apierrors.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "NotFound", fmt.Sprintf("no Sandbox %s in %s", name, ns), "")
			return
		}
		writeKubeError(w, err, "")
		return
	}
	d := sandboxDetail{Summary: s, Ports: []int32{}, RowState: "Starting"}
	for _, row := range a.rows(ns) {
		if row.Name == name {
			d.CreatedAt, d.RowState, d.StateDetail = row.CreatedAt, row.State, row.Detail
		}
	}
	for _, h := range s.Hostnames {
		d.Ports = append(d.Ports, h.Port)
	}
	writeJSON(w, http.StatusOK, d)
}

func (a *API) createSandbox(w http.ResponseWriter, r *http.Request) {
	var in sandboxcli.CreateRequest
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "ConsoleError", err.Error(), "")
		return
	}
	if errs := validation.IsDNS1123Label(in.Name); len(errs) > 0 {
		writeError(w, http.StatusUnprocessableEntity, "Invalid", "the name: "+strings.Join(errs, "; "), "name")
		return
	}
	if in.Namespace == "" || in.Class == "" {
		writeError(w, http.StatusUnprocessableEntity, "Invalid", "choose a team and a class", "className")
		return
	}
	if err := a.Clients.CreateSandbox(r.Context(), in); err != nil {
		if reason, field, ok := precheckRefusal(err); ok {
			writeError(w, http.StatusUnprocessableEntity, reason, err.Error(), field)
			return
		}
		writeKubeError(w, err, err.Error())
		return
	}
	s, err := a.Clients.Get(r.Context(), in.Namespace, in.Name, a.Site, a.Now())
	if err != nil {
		s = sandboxcli.Summary{Kind: sandboxcli.KindBoxeSandbox, Name: in.Name, Namespace: in.Namespace, Class: in.Class, State: "NotBound"}
	}
	writeJSON(w, http.StatusCreated, sandboxDetail{Summary: s, CreatedAt: a.Now().UTC().Format(time.RFC3339), Ports: []int32{},
		RowState: "Starting", StateDetail: "boxe-controller has not reported on it yet"})
}

func (a *API) deleteSandbox(w http.ResponseWriter, r *http.Request) {
	if _, err := a.Clients.DeleteSandbox(r.Context(), r.PathValue("namespace"), r.PathValue("name")); err != nil {
		writeKubeError(w, err, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) warmPools(w http.ResponseWriter, r *http.Request) {
	type pool struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
		Template  string `json:"template"`
		Replicas  int64  `json:"replicas"`
		Ready     int    `json:"ready"`
	}
	ns := a.namespaceParam(r)
	ready := map[string]int{} // ns/pool -> unclaimed ready pods
	for _, p := range a.Cache.Pods(ns) {
		if pool := p.Labels[sandboxbinding.LabelWarmPoolSandbox]; pool != "" && p.Labels[sandboxbinding.LabelClaimUID] == "" && p.Status.Phase == corev1.PodRunning {
			ready[p.Namespace+"/"+pool]++
		}
	}
	out := []pool{}
	for _, u := range a.Cache.Pools(ns) {
		// DECISION(P8.4): the empty pool boxe-controller renders for each
		// class-made Sandbox (boxe-<uid>, replicas 0, D120) is plumbing,
		// not a warm pool anyone chose; only hand-written pools are shown.
		if ownedByBoxeSandbox(u) {
			continue
		}
		t, _, _ := unstructured.NestedString(u.Object, "spec", "sandboxTemplateRef", "name")
		n, _, _ := unstructured.NestedInt64(u.Object, "spec", "replicas")
		out = append(out, pool{u.GetNamespace(), u.GetName(), t, n, ready[u.GetNamespace()+"/"+u.GetName()]})
	}
	writeJSON(w, http.StatusOK, out)
}

// --- events ---

func eventMatches(e event, ns, sandbox string) bool {
	if sandbox != "" {
		sns, sname, _ := strings.Cut(sandbox, "/")
		return e.Namespace == sns && e.Name == sname
	}
	return ns == "" || e.Namespace == ns
}

func (a *API) recentEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ns, sandbox := a.namespaceParam(r), q.Get("sandbox")
	limit := intParam(q.Get("limit"), 200, 1, keepEvents)
	snap := a.Events.Snapshot()
	items := []json.RawMessage{}
	for i := len(snap) - 1; i >= 0 && len(items) < limit; i-- {
		if eventMatches(snap[i], ns, sandbox) {
			items = append(items, snap[i].Raw)
		}
	}
	writeJSON(w, http.StatusOK, struct {
		Items []json.RawMessage `json:"items"`
	}{items})
}

func (a *API) streamEvents(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "ConsoleError", "streaming is not supported here", "")
		return
	}
	ns, sandbox := a.namespaceParam(r), r.URL.Query().Get("sandbox")
	ch, stop := a.Events.Subscribe()
	defer stop()
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, ": boxe console events\n\n")
	fl.Flush()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		case e := <-ch:
			if !eventMatches(e, ns, sandbox) {
				continue
			}
			_, _ = fmt.Fprintf(w, "event: decision\ndata: %s\n\n", e.Raw)
			fl.Flush()
		}
	}
}

// --- overview ---

func (a *API) overview(w http.ResponseWriter, r *http.Request) {
	ns := a.namespaceParam(r)
	rows := a.rows(ns)
	type point struct {
		T          string `json:"t"`
		Allowed    int    `json:"allowed"`
		Blocked    int    `json:"blocked"`
		WouldBlock int    `json:"wouldBlock"`
	}
	type top struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
		Class     string `json:"class,omitempty"`
		Template  string `json:"template,omitempty"`
		Requests  int    `json:"requests"`
		Blocked   int    `json:"blocked"`
	}
	now := a.Now().UTC().Truncate(time.Minute)
	series := make([]point, 60)
	for i := range series {
		series[i].T = now.Add(time.Duration(i-59) * time.Minute).Format(time.RFC3339)
	}
	var requests, blocked, would int
	since := a.Now().UTC()
	for _, e := range a.Events.Snapshot() {
		// Only decisions naming a Sandbox: a refused tunnel whose certificate
		// did not verify is no Sandbox's request, and would make the totals
		// disagree with the per-Sandbox numbers.
		if !e.counted() || e.Name == "" || (ns != "" && e.Namespace != ns) {
			continue
		}
		if e.Time.Before(since) {
			since = e.Time
		}
		requests++
		if e.Decision == "deny" {
			blocked++
		}
		if e.WouldDeny {
			would++
		}
		i := 59 - int(now.Sub(e.Time.UTC().Truncate(time.Minute))/time.Minute)
		if i < 0 || i > 59 {
			continue
		}
		switch {
		case e.Decision == "deny":
			series[i].Blocked++
		default:
			series[i].Allowed++
			if e.WouldDeny {
				series[i].WouldBlock++
			}
		}
	}
	running := 0
	var tops []top
	for _, row := range rows {
		if row.State == "Running" {
			running++
		}
		if row.Blocked > 0 {
			tops = append(tops, top{row.Namespace, row.Name, row.Class, row.Template, row.Requests, row.Blocked})
		}
	}
	sort.SliceStable(tops, func(i, j int) bool { return tops[i].Blocked > tops[j].Blocked })
	if len(tops) > 8 {
		tops = tops[:8]
	}
	notes := a.attention(ns)
	rejected := 0
	for _, it := range notes {
		if it.Kind == "policy-conflict" {
			rejected++
		}
	}
	writeJSON(w, http.StatusOK, struct {
		Running          int         `json:"running"`
		Other            int         `json:"other"`
		Requests         int         `json:"requests"`
		Blocked          int         `json:"blocked"`
		WouldBlock       int         `json:"wouldBlock"`
		Since            string      `json:"since"`
		PoliciesRejected int         `json:"policiesRejected"`
		Series           []point     `json:"series"`
		MostBlocked      []top       `json:"mostBlocked"`
		Attention        []attention `json:"attention"`
	}{running, len(rows) - running, requests, blocked, would, since.Format(time.RFC3339), rejected, series, nonNil(tops), notes})
}
