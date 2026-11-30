package console

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"

	authnv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	klabels "k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/credentialuri"
	"github.com/samueltorres/boxe/internal/credprovider"
	"github.com/samueltorres/boxe/internal/ctl"
	"github.com/samueltorres/boxe/internal/ingresspolicy"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/policyschema"
	"github.com/samueltorres/boxe/internal/sandboxcli"
)

const fieldManager = "boxectl-console"

var createOpts = metav1.CreateOptions{FieldManager: fieldManager}

func selfReview() *authnv1.SelfSubjectReview { return &authnv1.SelfSubjectReview{} }

// PolicyStatus is a policy's Accepted condition, as the summary shows it.
type PolicyStatus = sandboxcli.PolicyStatus

func acceptedOf(conds []metav1.Condition, generation, observed int64) PolicyStatus {
	ps := PolicyStatus{Accepted: "Unknown", Source: "status"}
	c := meta.FindStatusCondition(conds, "Accepted")
	if c == nil || observed < generation {
		ps.Reason = "Pending"
		ps.Message = "boxe has not written a status for this generation yet"
		return ps
	}
	ps.Accepted, ps.Reason, ps.Message = string(c.Status), c.Reason, c.Message
	return ps
}

// egressPolicies are the cluster's EgressPolicies in ns ("" all), without
// the schema sentinel, which is never a policy, and the problems of each
// the Egress Gateway rejects as Invalid for a field this build does not
// know (Q218).
func (a *API) egressPolicies(ns string) ([]*v1alpha1.EgressPolicy, map[policy.PolicyRef][]string) {
	var out []*v1alpha1.EgressPolicy
	all, invalid := a.Cache.EgressPolicies(ns)
	for _, p := range all {
		if !policyschema.Egress.IsSentinel(p.Namespace, p.Name) {
			out = append(out, p)
		}
	}
	return out, invalid
}

func (a *API) ingressPolicies(ns string) ([]*v1alpha1.IngressPolicy, map[ingresspolicy.PolicyRef]error) {
	var out []*v1alpha1.IngressPolicy
	all, invalid := a.Cache.IngressPolicies(ns)
	for _, p := range all {
		if !policyschema.Ingress.IsSentinel(p.Namespace, p.Name) {
			out = append(out, p)
		}
	}
	return out, invalid
}

// undecodable shows a policy the gateway refuses for a field this build
// does not know (Q218) as Invalid, computed, unless its status already says
// it is not accepted: a status not yet written, or written True by an older
// boxe-controller, would present it as open (as boxectl, P5.6).
func undecodable(st PolicyStatus, problem string) PolicyStatus {
	if problem == "" || st.Accepted == string(metav1.ConditionFalse) {
		return st
	}
	st.Accepted, st.Reason, st.Message, st.Source = string(metav1.ConditionFalse), v1alpha1.ReasonInvalid, problem, "computed"
	return st
}

// runningLabels are the selection labels of each running Sandbox pod, by
// namespace, for "selects n running Sandboxes".
func (a *API) runningLabels(ns string) map[string][]map[string]string {
	out := map[string][]map[string]string{}
	for _, p := range a.Cache.Pods(ns) {
		if p.Labels["agents.x-k8s.io/claim-uid"] == "" || p.Status.Phase != "Running" {
			continue
		}
		l := map[string]string{}
		for k, v := range p.Labels {
			if strings.HasPrefix(k, "boxe.dev/") {
				l[k] = v
			}
		}
		out[p.Namespace] = append(out[p.Namespace], l)
	}
	return out
}

type egressItem struct {
	Object  *v1alpha1.EgressPolicy `json:"object"`
	Status  PolicyStatus           `json:"status"`
	Selects int                    `json:"selects"`
}

func (a *API) egressItem(p *v1alpha1.EgressPolicy, problems []string, labels map[string][]map[string]string) egressItem {
	st := undecodable(acceptedOf(p.Status.Conditions, p.Generation, p.Status.ObservedGeneration), strings.Join(problems, "; "))
	st.Name, st.Mode = p.Namespace+"/"+p.Name, string(p.Spec.EnforcementMode)
	if st.Mode == "" {
		st.Mode = string(v1alpha1.EnforcementModeEnforce)
	}
	n := 0
	for _, l := range labels[p.Namespace] {
		if sel, _ := policy.Select([]*v1alpha1.EgressPolicy{p}, p.Namespace, l); len(sel) == 1 {
			n++
		}
	}
	p.ManagedFields = nil
	return egressItem{Object: p, Status: st, Selects: n}
}

func (a *API) listEgress(w http.ResponseWriter, r *http.Request) {
	ns := a.namespaceParam(r)
	labels := a.runningLabels(ns)
	pols, invalid := a.egressPolicies(ns)
	// ?labels=k=v,...: only the policies that select a Sandbox in ns with
	// these labels, as the gateway would select them.
	if raw := r.URL.Query().Get("labels"); raw != "" {
		sel, err := klabels.ConvertSelectorToLabelsMap(raw)
		if err != nil || ns == "" {
			writeError(w, http.StatusBadRequest, "ConsoleError", "labels needs a namespace and k=v,... pairs", "labels")
			return
		}
		pols, _ = policy.Select(pols, ns, sel)
	}
	out := []egressItem{}
	for _, p := range pols {
		out = append(out, a.egressItem(p, invalid[policy.PolicyRef{Namespace: p.Namespace, Name: p.Name}], labels))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) getEgress(w http.ResponseWriter, r *http.Request) {
	ns, name := r.PathValue("namespace"), r.PathValue("name")
	pols, invalid := a.egressPolicies(ns)
	for _, p := range pols {
		if p.Name == name {
			writeJSON(w, http.StatusOK, a.egressItem(p, invalid[policy.PolicyRef{Namespace: p.Namespace, Name: p.Name}], a.runningLabels(ns)))
			return
		}
	}
	writeError(w, http.StatusNotFound, "NotFound", fmt.Sprintf("no EgressPolicy %s in %s", name, ns), "")
}

type fieldMessage struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

type finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

// withDraft returns the cluster's policies with draft in place of original
// (or of the policy with its own name), or added.
func withDraft(all []*v1alpha1.EgressPolicy, draft *v1alpha1.EgressPolicy, original *ref) []*v1alpha1.EgressPolicy {
	out := make([]*v1alpha1.EgressPolicy, 0, len(all)+1)
	for _, p := range all {
		if original != nil && p.Namespace == original.Namespace && p.Name == original.Name {
			continue
		}
		if p.Namespace == draft.Namespace && p.Name == draft.Name {
			continue
		}
		out = append(out, p)
	}
	return append(out, draft)
}

type ref struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

func (a *API) checkEgress(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Object   json.RawMessage `json:"object"`
		Original *ref            `json:"original"`
	}
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "ConsoleError", err.Error(), "")
		return
	}
	var draft v1alpha1.EgressPolicy
	if err := json.Unmarshal(in.Object, &draft); err != nil {
		writeError(w, http.StatusBadRequest, "ConsoleError", "the policy is not an EgressPolicy: "+err.Error(), "")
		return
	}
	if draft.Name == "" {
		draft.Name = "untitled"
	}
	cluster, _ := a.egressPolicies("")
	invalid, findings, err := ctl.LintPolicies(withDraft(cluster, &draft, in.Original))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "Invalid", err.Error(), "")
		return
	}
	mine := draft.Namespace + "/" + draft.Name
	out := struct {
		Invalid  []fieldMessage `json:"invalid"`
		Findings []finding      `json:"findings"`
		YAML     string         `json:"yaml"`
	}{Invalid: []fieldMessage{}, Findings: []finding{}}
	for _, f := range invalid {
		if f.Policy == mine {
			out.Invalid = append(out.Invalid, fieldMessage{f.Field, f.Message})
		}
	}
	for _, f := range findings {
		if f.Policy == mine || strings.Contains(f.Message, mine) {
			out.Findings = append(out.Findings, finding{f.Code, string(f.Severity), f.Message})
		}
	}
	out.YAML = egressYAML(&draft)
	writeJSON(w, http.StatusOK, out)
}

func egressYAML(p *v1alpha1.EgressPolicy) string {
	doc := map[string]any{"apiVersion": v1alpha1.GroupVersion.String(), "kind": "EgressPolicy",
		"metadata": map[string]any{"name": p.Name, "namespace": p.Namespace}, "spec": p.Spec}
	y, err := yaml.Marshal(doc)
	if err != nil {
		return ""
	}
	return string(y)
}

// writeObject creates (POST) or replaces (PUT) a policy object as the user.
func (a *API) writeObject(w http.ResponseWriter, r *http.Request, gvr schema.GroupVersionResource, kind string, decode func(map[string]any) error, item func(*unstructured.Unstructured)) {
	var in struct {
		Object map[string]any `json:"object"`
	}
	if err := readJSON(r, &in); err != nil || in.Object == nil {
		msg := "send {\"object\": ...}"
		if err != nil {
			msg = err.Error()
		}
		writeError(w, http.StatusBadRequest, "ConsoleError", msg, "")
		return
	}
	u := &unstructured.Unstructured{Object: in.Object}
	u.SetAPIVersion(v1alpha1.GroupVersion.String())
	u.SetKind(kind)
	unstructured.RemoveNestedField(u.Object, "status")
	unstructured.RemoveNestedField(u.Object, "metadata", "managedFields")
	if r.Method == http.MethodPut {
		ns, name := r.PathValue("namespace"), r.PathValue("name")
		if u.GetNamespace() != ns || u.GetName() != name {
			writeError(w, http.StatusUnprocessableEntity, "Invalid", "a policy's team and name cannot change; create a new one instead", "metadata.name")
			return
		}
	}
	if err := decode(u.Object); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "Invalid", err.Error(), "")
		return
	}
	res := a.Clients.Dynamic.Resource(gvr).Namespace(u.GetNamespace())
	var out *unstructured.Unstructured
	var err error
	code := http.StatusOK
	if r.Method == http.MethodPost {
		out, err = res.Create(r.Context(), u, createOpts)
		code = http.StatusCreated
	} else {
		out, err = res.Update(r.Context(), u, metav1.UpdateOptions{FieldManager: fieldManager})
	}
	if err != nil {
		writeKubeError(w, err, "")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	item(out)
}

func (a *API) writeEgress(w http.ResponseWriter, r *http.Request) {
	a.writeObject(w, r, sandboxcli.EgressGVR, "EgressPolicy",
		func(o map[string]any) error {
			var p v1alpha1.EgressPolicy
			if err := runtime.DefaultUnstructuredConverter.FromUnstructuredWithValidation(o, &p, true); err != nil {
				return fmt.Errorf("not an EgressPolicy this boxectl knows: %w", err)
			}
			if invalid, _, err := ctl.LintPolicies([]*v1alpha1.EgressPolicy{&p}); err != nil {
				return err
			} else if len(invalid) > 0 {
				var msgs []string
				for _, f := range invalid {
					msgs = append(msgs, strings.TrimSpace(f.Field+" "+f.Message))
				}
				return fmt.Errorf("the API server would refuse it: %s", strings.Join(msgs, "; "))
			}
			return nil
		},
		func(u *unstructured.Unstructured) {
			p, problems := policy.Decode(u)
			_ = json.NewEncoder(w).Encode(a.egressItem(p, problems, a.runningLabels(p.Namespace)))
		})
}

func (a *API) deleteEgress(w http.ResponseWriter, r *http.Request) {
	a.deleteObject(w, r, sandboxcli.EgressGVR)
}

func (a *API) deleteObject(w http.ResponseWriter, r *http.Request, gvr schema.GroupVersionResource) {
	if err := a.Clients.Dynamic.Resource(gvr).Namespace(r.PathValue("namespace")).Delete(r.Context(), r.PathValue("name"), metav1.DeleteOptions{}); err != nil {
		writeKubeError(w, err, "")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- explain ---

func (a *API) explain(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Namespace string                 `json:"namespace"`
		Labels    map[string]string      `json:"labels"`
		Request   string                 `json:"request"`
		AsEnforce bool                   `json:"asEnforce"`
		Draft     *v1alpha1.EgressPolicy `json:"draft"`
	}
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "ConsoleError", err.Error(), "")
		return
	}
	if in.Namespace == "" {
		writeError(w, http.StatusUnprocessableEntity, "Invalid", "choose the Sandbox's team", "namespace")
		return
	}
	policies, unknown := a.egressPolicies("")
	// A cluster policy the gateway rejects for a field this build does not
	// know (Q218) is not seen by the explain, which loads typed policies:
	// no decision is made, as for any other invalid policy.
	if len(unknown) > 0 {
		var msgs []string
		for _, ref := range slices.SortedFunc(maps.Keys(unknown), func(x, y policy.PolicyRef) int { return strings.Compare(x.String(), y.String()) }) {
			if policyschema.Egress.IsSentinel(ref.Namespace, ref.Name) {
				continue
			}
			msgs = append(msgs, ref.String()+": "+strings.Join(unknown[ref], "; "))
		}
		if len(msgs) > 0 {
			writeError(w, http.StatusUnprocessableEntity, "Invalid", "cannot decide while a policy is invalid: "+strings.Join(msgs, "; "), "")
			return
		}
	}
	if in.Draft != nil {
		if in.Draft.Name == "" {
			in.Draft.Name = "untitled"
		}
		policies = withDraft(policies, in.Draft, nil)
	}
	ex, invalid, err := ctl.ExplainPolicies(policies, in.Namespace, in.Labels, in.Request, in.AsEnforce)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "Invalid", err.Error(), "request")
		return
	}
	if len(invalid) > 0 {
		var msgs []string
		for _, f := range invalid {
			msgs = append(msgs, f.Policy+": "+strings.TrimSpace(f.Field+" "+f.Message))
		}
		writeError(w, http.StatusUnprocessableEntity, "Invalid", "cannot decide while a policy is invalid: "+strings.Join(msgs, "; "), "")
		return
	}
	writeJSON(w, http.StatusOK, ex)
}

// --- Ingress Policies ---

type ingressItem struct {
	Object  *v1alpha1.IngressPolicy `json:"object"`
	Status  PolicyStatus            `json:"status"`
	Selects int                     `json:"selects"`
}

func (a *API) ingressItem(p *v1alpha1.IngressPolicy, invalid error, labels map[string][]map[string]string) ingressItem {
	st := acceptedOf(p.Status.Conditions, p.Generation, p.Status.ObservedGeneration)
	if invalid != nil {
		st = undecodable(st, invalid.Error())
	}
	st.Name = p.Namespace + "/" + p.Name
	for _, rule := range p.Spec.Rules {
		for _, port := range rule.Ports {
			st.Ports = append(st.Ports, int32(port))
		}
	}
	n := 0
	for _, l := range labels[p.Namespace] {
		if sel, _ := ingresspolicy.Select([]*v1alpha1.IngressPolicy{p}, p.Namespace, l); len(sel) == 1 {
			n++
		}
	}
	p.ManagedFields = nil
	return ingressItem{Object: p, Status: st, Selects: n}
}

func (a *API) listIngress(w http.ResponseWriter, r *http.Request) {
	ns := a.namespaceParam(r)
	labels := a.runningLabels(ns)
	out := []ingressItem{}
	pols, invalid := a.ingressPolicies(ns)
	for _, p := range pols {
		out = append(out, a.ingressItem(p, invalid[ingresspolicy.PolicyRef{Namespace: p.Namespace, Name: p.Name}], labels))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) getIngress(w http.ResponseWriter, r *http.Request) {
	ns, name := r.PathValue("namespace"), r.PathValue("name")
	pols, invalid := a.ingressPolicies(ns)
	for _, p := range pols {
		if p.Name == name {
			writeJSON(w, http.StatusOK, a.ingressItem(p, invalid[ingresspolicy.PolicyRef{Namespace: p.Namespace, Name: p.Name}], a.runningLabels(ns)))
			return
		}
	}
	writeError(w, http.StatusNotFound, "NotFound", fmt.Sprintf("no IngressPolicy %s in %s", name, ns), "")
}

func (a *API) checkIngress(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Object map[string]any `json:"object"`
	}
	if err := readJSON(r, &in); err != nil || in.Object == nil {
		writeError(w, http.StatusBadRequest, "ConsoleError", "send {\"object\": ...}", "")
		return
	}
	out := struct {
		Invalid  []fieldMessage `json:"invalid"`
		Findings []finding      `json:"findings"`
		YAML     string         `json:"yaml"`
	}{Invalid: []fieldMessage{}, Findings: []finding{}}
	in.Object["apiVersion"], in.Object["kind"] = v1alpha1.GroupVersion.String(), "IngressPolicy"
	if err := ingresspolicy.Check(in.Object); err != nil {
		out.Invalid = append(out.Invalid, fieldMessage{"spec", err.Error()})
	} else if p, err := ingresspolicy.Decode(in.Object); err == nil {
		// Ports no template or class the policy selects declares are
		// refused by the gateway and the node anyway (D26).
		declared := map[int32]bool{}
		for _, t := range a.Cache.Templates(p.Namespace) {
			labels, _, _ := unstructured.NestedStringMap(t.Object, "spec", "podTemplate", "metadata", "labels")
			if sel, _ := ingresspolicy.Select([]*v1alpha1.IngressPolicy{p}, p.Namespace, labels); len(sel) == 1 {
				for _, port := range templatePorts(t) {
					declared[port] = true
				}
			}
		}
		// Q216: a boxe Sandbox's ports are its own, so its spec counts,
		// also before its template is rendered. The boxe.dev/sandbox label
		// is per Sandbox and absent here, so a policy selecting one Sandbox
		// by name is checked against the rendered templates above only.
		for _, c := range a.boxeSandboxPorts(r, p.Namespace) {
			if sel, _ := ingresspolicy.Select([]*v1alpha1.IngressPolicy{p}, p.Namespace, c.labels); len(sel) == 1 {
				for _, port := range c.ports {
					declared[port] = true
				}
			}
		}
		for _, rule := range p.Spec.Rules {
			for _, port := range rule.Ports {
				if !declared[int32(port)] {
					out.Findings = append(out.Findings, finding{"port-not-declared", "warning",
						fmt.Sprintf("port %d is not declared by any Sandbox or template this policy selects, so connections to it are refused", port)})
				}
			}
		}
	}
	delete(in.Object, "status")
	if y, err := yaml.Marshal(in.Object); err == nil {
		out.YAML = string(y)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) writeIngress(w http.ResponseWriter, r *http.Request) {
	a.writeObject(w, r, sandboxcli.IngressGVR, "IngressPolicy", ingresspolicy.Check,
		func(u *unstructured.Unstructured) {
			p, err := ingresspolicy.Decode(u.Object)
			if err != nil {
				_ = json.NewEncoder(w).Encode(map[string]any{"object": u.Object})
				return
			}
			_ = json.NewEncoder(w).Encode(a.ingressItem(p, nil, a.runningLabels(p.Namespace)))
		})
}

func (a *API) deleteIngress(w http.ResponseWriter, r *http.Request) {
	a.deleteObject(w, r, sandboxcli.IngressGVR)
}

// --- attention and credentials ---

type attention struct {
	Kind   string `json:"kind"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Link   string `json:"link,omitempty"`
}

// credentialRef is one credentialUri an EgressPolicy rule names (P5.9,
// D90): in a replaceHeaders entry, or as resignAwsSigV4's.
type credentialRef struct {
	Namespace, Policy string // the policy's
	Rule              int
	Header            string // the replaced header, or "Authorization (SigV4)"
	URI               string
	SigV4             bool
}

// credentialRefs lists every credentialUri the EgressPolicies in ns name.
// sandboxJwt entries and sandboxToken name no credential and are left out.
func (a *API) credentialRefs(ns string) []credentialRef {
	var out []credentialRef
	pols, _ := a.egressPolicies(ns)
	for _, p := range pols {
		for i, rule := range p.Spec.Rules {
			var e *v1alpha1.Effects
			switch {
			case rule.HTTPS != nil:
				e = rule.HTTPS.Effects
			case rule.HTTP != nil:
				e = rule.HTTP.Effects
			}
			if e == nil {
				continue
			}
			for _, h := range e.ReplaceHeaders {
				if h.CredentialURI != "" {
					out = append(out, credentialRef{p.Namespace, p.Name, i, h.Header, h.CredentialURI, false})
				}
			}
			if e.ResignAWSSigV4 != nil && e.ResignAWSSigV4.CredentialURI != "" {
				out = append(out, credentialRef{p.Namespace, p.Name, i, "Authorization (SigV4)", e.ResignAWSSigV4.CredentialURI, true})
			}
		}
	}
	return out
}

type secretUse struct {
	Policy string `json:"policy"`
	Rule   int    `json:"rule"`
	Header string `json:"header"`
	Key    string `json:"key"`
	URI    string `json:"uri"`
	// Granted is whether the k8s provider's grant table lets the policy's
	// namespace read Secrets in the Secret's (D91). Absent when the console
	// cannot read the table.
	Granted *bool `json:"granted,omitempty"`
}

// secretUses lists, by Secret (namespace/name), every use of a
// boxe-secret://k8s.boxe.dev URI the EgressPolicies in ns name. The
// Secret's namespace is the URI's, which need not be the policy's.
func (a *API) secretUses(ns string) map[string][]secretUse {
	grants, known, _ := a.Cache.Grants()
	out := map[string][]secretUse{}
	for _, r := range a.credentialRefs(ns) {
		u, err := credentialuri.Parse(r.URI)
		if err != nil || u.Provider != credentialuri.ProviderK8s {
			continue
		}
		var secretNS, name, key string
		if r.SigV4 {
			ks, err := credentialuri.ParseK8sSecret(u)
			if err != nil {
				continue
			}
			secretNS, name, key = ks.Namespace, ks.Name, "AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY"
		} else {
			ks, err := credentialuri.ParseK8sSecretKey(u)
			if err != nil {
				continue
			}
			secretNS, name, key = ks.Namespace, ks.Name, ks.Key
		}
		use := secretUse{Policy: r.Namespace + "/" + r.Policy, Rule: r.Rule, Header: r.Header, Key: key, URI: r.URI}
		if known {
			g := slices.Contains(grants[r.Namespace], secretNS)
			use.Granted = &g
		}
		out[secretNS+"/"+name] = append(out[secretNS+"/"+name], use)
	}
	return out
}

const credentialLabel = "boxe.dev/credential"

func (a *API) attention(ns string) []attention {
	out := []attention{}
	egressPols, egressInvalid := a.egressPolicies(ns)
	for _, p := range egressPols {
		st := undecodable(acceptedOf(p.Status.Conditions, p.Generation, p.Status.ObservedGeneration),
			strings.Join(egressInvalid[policy.PolicyRef{Namespace: p.Namespace, Name: p.Name}], "; "))
		if st.Accepted == "False" {
			out = append(out, attention{"policy-conflict", fmt.Sprintf("EgressPolicy %s/%s allows nothing", p.Namespace, p.Name),
				st.Reason + ": " + st.Message, "#policies/" + p.Namespace + "/" + p.Name})
		}
	}
	ingressPols, ingressInvalid := a.ingressPolicies(ns)
	for _, p := range ingressPols {
		st := acceptedOf(p.Status.Conditions, p.Generation, p.Status.ObservedGeneration)
		if err := ingressInvalid[ingresspolicy.PolicyRef{Namespace: p.Namespace, Name: p.Name}]; err != nil {
			st = undecodable(st, err.Error())
		}
		if st.Accepted == "False" {
			out = append(out, attention{"policy-conflict", fmt.Sprintf("IngressPolicy %s/%s admits nobody", p.Namespace, p.Name),
				st.Reason + ": " + st.Message, "#ingress"})
		}
	}
	secrets := map[string]map[string]string{}
	for _, m := range a.Cache.SecretMeta("") {
		secrets[m.Namespace+"/"+m.Name] = m.Labels
	}
	uses := a.secretUses(ns)
	keys := make([]string, 0, len(uses))
	for k := range uses {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		labels, ok := secrets[k]
		secretNS, _, _ := strings.Cut(k, "/")
		users, ungranted := map[string]bool{}, map[string]bool{}
		for _, u := range uses[k] {
			users[u.Policy] = true
			if u.Granted != nil && !*u.Granted {
				pns, _, _ := strings.Cut(u.Policy, "/")
				ungranted[pns] = true
			}
		}
		names := sortedKeys(users)
		for _, pns := range sortedKeys(ungranted) {
			out = append(out, attention{"secret-not-granted", "Sandboxes in " + pns + " may not read Secrets in " + secretNS,
				strings.Join(names, ", ") + " names Secret " + k + ", but the grant table (" + systemNamespace + "/" + credprovider.GrantsConfigMap +
					") does not grant " + pns + " the namespace " + secretNS + ", so requests that need it are refused (NAMESPACE_NOT_GRANTED). A cluster admin adds the grant.", "#credentials"})
		}
		switch {
		case !a.secretsVisible(secretNS):
			// The console cannot see Secrets there: say nothing rather than guess.
		case !ok:
			out = append(out, attention{"secret-missing", "Secret " + k + " does not exist",
				strings.Join(names, ", ") + " names it, so requests that need it are refused (credential_refused).", "#credentials"})
		case labels[credentialLabel] != "true":
			out = append(out, attention{"secret-not-enabled", "Secret " + k + " is not enabled for boxe",
				strings.Join(names, ", ") + " uses it. Its owner adds the label boxe.dev/credential: \"true\", or requests that need it are refused.", "#credentials"})
		}
	}
	egress, _ := a.egressPolicies(ns)
	bare := 0
	for space, ls := range a.runningLabels(ns) {
		for _, l := range ls {
			if sel, _ := policy.Select(egress, space, l); len(sel) == 0 {
				bare++
			}
		}
	}
	if bare > 0 {
		out = append(out, attention{"no-egress", fmt.Sprintf("%d running Sandboxes can't reach anything", bare),
			"No EgressPolicy selects them, so they have no egress at all, DNS included.", "#sandboxes"})
	}
	if n, err := a.Events.Status(); n == 0 {
		detail := "No decision-event producer is being followed yet."
		if err != "" {
			detail = err
		}
		out = append(out, attention{"events-unavailable", "Activity is unavailable", detail, ""})
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// secretsVisible reports whether the console watches Secrets' metadata in
// ns, so that a Secret missing from its cache does not exist.
func (a *API) secretsVisible(ns string) bool {
	_, down := a.Cache.Unavailable()[a.Cache.secrets.name]
	return !down && inScope(ns, a.Cache.Namespaces)
}

func (a *API) credentials(w http.ResponseWriter, r *http.Request) {
	ns := a.namespaceParam(r)
	type secret struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
		// Visible is false when the console cannot see Secrets in this
		// namespace; Exists and Enabled are then unknown, and false.
		Visible bool        `json:"visible"`
		Exists  bool        `json:"exists"`
		Enabled bool        `json:"enabled"`
		UsedBy  []secretUse `json:"usedBy"`
	}
	type other struct {
		URI      string   `json:"uri"`
		Provider string   `json:"provider"`
		UsedBy   []string `json:"usedBy"`
	}
	type grantTable struct {
		// Readable is whether the console could read the table; Reason
		// says why not.
		Readable bool                `json:"readable"`
		Reason   string              `json:"reason,omitempty"`
		Grants   map[string][]string `json:"grants"`
	}
	type role struct {
		ARN         string   `json:"arn"`
		Namespace   string   `json:"namespace"`
		UsedBy      []string `json:"usedBy"`
		TrustPolicy string   `json:"trustPolicy"`
	}
	uses := a.secretUses(ns)
	byKey := map[string]*secret{}
	for _, m := range a.Cache.SecretMeta(ns) {
		k := m.Namespace + "/" + m.Name
		enabled := m.Labels[credentialLabel] == "true"
		if !enabled && len(uses[k]) == 0 {
			continue // only Secrets boxe could inject, or that a policy names
		}
		byKey[k] = &secret{Namespace: m.Namespace, Name: m.Name, Visible: true, Exists: true, Enabled: enabled, UsedBy: []secretUse{}}
	}
	all := map[string]*metav1.PartialObjectMetadata{}
	for _, m := range a.Cache.SecretMeta("") {
		all[m.Namespace+"/"+m.Name] = m
	}
	for k, u := range uses {
		s, ok := byKey[k]
		if !ok {
			n, name, _ := strings.Cut(k, "/")
			s = &secret{Namespace: n, Name: name, Visible: a.secretsVisible(n), UsedBy: []secretUse{}}
			if m := all[k]; m != nil { // a Secret in another namespace than ns
				s.Visible, s.Exists, s.Enabled = true, true, m.Labels[credentialLabel] == "true"
			}
			byKey[k] = s
		}
		s.UsedBy = append(s.UsedBy, u...)
	}
	secrets := []secret{}
	for _, s := range byKey {
		secrets = append(secrets, *s)
	}
	sort.Slice(secrets, func(i, j int) bool {
		return secrets[i].Namespace+"/"+secrets[i].Name < secrets[j].Namespace+"/"+secrets[j].Name
	})

	roleUse := map[string]map[string]bool{}
	roleNS := map[string]string{}
	otherUse := map[string]map[string]bool{}
	otherProvider := map[string]string{}
	for _, c := range a.credentialRefs(ns) {
		u, err := credentialuri.Parse(c.URI)
		if err == nil && u.Provider == credentialuri.ProviderK8s {
			continue // a Secret, above
		}
		if err == nil && u.Provider == credentialuri.ProviderAWS {
			if arn, err := credentialuri.ParseAWSRole(u); err == nil {
				if roleUse[arn] == nil {
					roleUse[arn] = map[string]bool{}
				}
				roleUse[arn][c.Namespace+"/"+c.Policy] = true
				roleNS[arn] = c.Namespace
				continue
			}
		}
		if otherUse[c.URI] == nil {
			otherUse[c.URI] = map[string]bool{}
		}
		otherUse[c.URI][c.Namespace+"/"+c.Policy] = true
		otherProvider[c.URI] = u.Provider
	}
	others := []other{}
	for uri, users := range otherUse {
		others = append(others, other{URI: uri, Provider: otherProvider[uri], UsedBy: sortedKeys(users)})
	}
	sort.Slice(others, func(i, j int) bool { return others[i].URI < others[j].URI })
	gt := grantTable{Grants: map[string][]string{}}
	if g, ok, reason := a.Cache.Grants(); ok {
		gt.Readable = true
		for k, v := range g {
			if ns == "" || k == ns {
				gt.Grants[k] = v
			}
		}
	} else {
		gt.Reason = reason
	}
	roles := []role{}
	for arn, users := range roleUse {
		var names []string
		for u := range users {
			names = append(names, u)
		}
		sort.Strings(names)
		roles = append(roles, role{ARN: arn, Namespace: roleNS[arn], UsedBy: names, TrustPolicy: a.trustPolicy(arn, roleNS[arn])})
	}
	sort.Slice(roles, func(i, j int) bool { return roles[i].ARN < roles[j].ARN })
	writeJSON(w, http.StatusOK, struct {
		Secrets  []secret   `json:"secrets"`
		Roles    []role     `json:"roles"`
		Others   []other    `json:"others"`
		Grants   grantTable `json:"grants"`
		Issuer   string     `json:"issuer"`
		Audience string     `json:"audience"`
	}{secrets, roles, others, gt, "", "sts.amazonaws.com"})
}

// trustPolicy is the IAM trust policy a role needs so that only this
// Team's Sandboxes can assume it (architecture section 6). The issuer is
// the install's public OIDC issuer, which the console cannot read; the
// placeholder says so.
func (a *API) trustPolicy(arn, ns string) string {
	account := "<account-id>"
	if parts := strings.Split(arn, ":"); len(parts) > 4 && parts[4] != "" {
		account = parts[4]
	}
	td := a.Site.TrustDomain
	if td == "" {
		td = "<trust-domain>"
	}
	issuer := "<issuer-host>"
	doc := map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{map[string]any{
			"Effect":    "Allow",
			"Principal": map[string]any{"Federated": fmt.Sprintf("arn:aws:iam::%s:oidc-provider/%s", account, issuer)},
			"Action":    "sts:AssumeRoleWithWebIdentity",
			"Condition": map[string]any{
				"StringEquals": map[string]any{issuer + ":aud": "sts.amazonaws.com"},
				"StringLike":   map[string]any{issuer + ":sub": fmt.Sprintf("spiffe://%s/ns/%s/sandbox/*", td, ns)},
			},
		}},
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return string(b)
}
