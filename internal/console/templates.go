package console

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	kresource "k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/ingresspolicy"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/sandboxcli"
)

// TemplateSpec is what a person chooses for a kind of Sandbox. Everything
// boxe needs in every template is added by render, never by the page.
type TemplateSpec struct {
	Namespace   string   `json:"namespace"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Profile     string   `json:"profile"`
	Image       string   `json:"image"`
	Memory      string   `json:"memory"`
	CPU         string   `json:"cpu"`
	Ports       []int32  `json:"ports"`
	Docker      bool     `json:"docker"`
	AWS         *awsSpec `json:"aws,omitempty"`
	Env         []envVar `json:"env"`
	Readiness   []string `json:"readiness"`
	WarmPool    int64    `json:"warmPool"`
}

type awsSpec struct {
	Region string `json:"region"`
}

type envVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

const (
	annotationSpec        = "boxe.dev/console-spec"
	annotationDescription = "boxe.dev/description"
	profileLabel          = "boxe.dev/profile"
	trustBundle           = "/etc/boxe/trust/ca-bundle.pem"
	// trustImage runs the init container that joins the trust bundle; it
	// must have sh and cat, which a person's image may lack.
	trustImage = "boxe/sandbox-base:dev"
)

// trustEnv are the variables tools read the trust bundle from
// (architecture section 7, examples/sandbox-base).
var trustEnv = []string{"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO",
	"PIP_CERT", "AWS_CA_BUNDLE", "CARGO_HTTP_CAINFO", "DENO_CERT", "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH", "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE"}

var (
	envName     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	secretish   = regexp.MustCompile(`(?i)(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE|CREDENTIAL)`)
	placeholder = regexp.MustCompile(`(?i)placeholder`)
)

// render builds the SandboxTemplate and SandboxWarmPool for spec, and says
// what is wrong with it (invalid) or worth knowing (warnings).
func (a *API) render(s TemplateSpec) (tmpl, pool *unstructured.Unstructured, invalid, warnings []fieldMessage) {
	bad := func(f, format string, args ...any) {
		invalid = append(invalid, fieldMessage{f, fmt.Sprintf(format, args...)})
	}
	if errs := validation.IsDNS1123Label(s.Name); len(errs) > 0 {
		bad("name", "the name: %s", strings.Join(errs, "; "))
	}
	if s.Namespace == "" {
		bad("namespace", "choose a team")
	}
	if s.Profile == "" {
		bad("profile", "choose the boxe.dev/profile label that picks this template's policies")
	} else if errs := validation.IsValidLabelValue(s.Profile); len(errs) > 0 {
		bad("profile", "the label: %s", strings.Join(errs, "; "))
	}
	if strings.TrimSpace(s.Image) == "" {
		bad("image", "enter an image")
	}
	mem, err := kresource.ParseQuantity(s.Memory)
	if err != nil || mem.Sign() <= 0 {
		bad("memory", "memory is required: Kata sizes the VM from it (for example 4Gi)")
	}
	if s.CPU != "" {
		if q, err := kresource.ParseQuantity(s.CPU); err != nil || q.Sign() <= 0 {
			bad("cpu", "vCPU must be a positive quantity, like 2 or 500m")
		}
	}
	seen := map[int32]bool{}
	for _, p := range s.Ports {
		if p < 1 || p > 65535 {
			bad("ports", "port %d is not between 1 and 65535", p)
		}
		if seen[p] {
			bad("ports", "port %d is listed twice", p)
		}
		seen[p] = true
	}
	for _, e := range s.Env {
		switch {
		case !envName.MatchString(e.Name):
			bad("env", "%q is not a variable name", e.Name)
		case contains(trustEnv, e.Name):
			bad("env", "%s is set by boxe to the trust bundle", e.Name)
		case s.AWS != nil && strings.HasPrefix(e.Name, "AWS_"):
			bad("env", "%s is set by boxe for AWS", e.Name)
		case secretish.MatchString(e.Name) && e.Value != "" && !placeholder.MatchString(e.Value):
			warnings = append(warnings, fieldMessage{"env", e.Name + " looks like a credential. Everything in a template is inside the VM, where boxe assumes it is stolen: put a placeholder here and add the real value with a header credential in an EgressPolicy."})
		}
	}
	if len(s.Readiness) == 0 || strings.TrimSpace(strings.Join(s.Readiness, "")) == "" {
		bad("readiness", "enter the command that says the Sandbox is ready; the node cannot open connections into a Sandbox, so HTTP and TCP checks are refused")
	}
	if s.WarmPool < 0 || s.WarmPool > 100 {
		bad("warmPool", "keep between 0 and 100 VMs warm")
	}
	if s.AWS != nil && s.AWS.Region == "" {
		bad("aws", "choose the AWS region your AWS rules name")
	}
	if s.Profile != "" && s.Namespace != "" {
		if sel, _ := policy.Select(a.egressPolicies(s.Namespace), s.Namespace, map[string]string{profileLabel: s.Profile}); len(sel) == 0 {
			warnings = append(warnings, fieldMessage{"profile", fmt.Sprintf("no EgressPolicy selects %s=%s yet, so Sandboxes from this template will reach nothing, DNS included", profileLabel, s.Profile)})
		}
	}
	if s.Image != "" && !strings.Contains(s.Image, "sandbox-base") {
		warnings = append(warnings, fieldMessage{"image", "an image not built from boxe's base image trusts the egress gateway only through the trust variables; tools that ignore them need " + trustBundle + " installed in the image"})
	}

	labels := map[string]any{profileLabel: s.Profile}
	env := []any{}
	for _, n := range trustEnv {
		env = append(env, map[string]any{"name": n, "value": trustBundle})
	}
	if s.AWS != nil {
		// Placeholder keys so SDKs sign; the gateway re-signs (P3.4).
		for _, kv := range [][2]string{{"AWS_ACCESS_KEY_ID", "AKIABOXEPLACEHOLDER"}, {"AWS_SECRET_ACCESS_KEY", "boxe-placeholder-not-a-secret"},
			{"AWS_REGION", s.AWS.Region}, {"AWS_DEFAULT_REGION", s.AWS.Region}, {"AWS_STS_REGIONAL_ENDPOINTS", "regional"}, {"AWS_EC2_METADATA_DISABLED", "true"}} {
			env = append(env, map[string]any{"name": kv[0], "value": kv[1]})
		}
	}
	for _, e := range s.Env {
		env = append(env, map[string]any{"name": e.Name, "value": e.Value})
	}
	limits := map[string]any{"memory": s.Memory}
	if s.CPU != "" {
		limits["cpu"] = s.CPU
	}
	main := map[string]any{
		"name": "main", "image": s.Image, "env": env,
		"resources":      map[string]any{"limits": limits},
		"readinessProbe": map[string]any{"exec": map[string]any{"command": toAny(s.Readiness)}, "periodSeconds": int64(5), "failureThreshold": int64(60)},
		"volumeMounts":   []any{map[string]any{"name": "trust", "mountPath": "/etc/boxe/trust", "readOnly": true}},
	}
	volumes := []any{
		map[string]any{"name": "trust-src", "projected": map[string]any{"sources": []any{
			map[string]any{"clusterTrustBundle": map[string]any{"signerName": "boxe.dev/public-roots", "labelSelector": map[string]any{}, "path": "public-roots.pem"}},
			map[string]any{"clusterTrustBundle": map[string]any{"signerName": "boxe.dev/egress-mitm", "labelSelector": map[string]any{}, "path": "boxe-mitm.pem"}},
		}}},
		map[string]any{"name": "trust", "emptyDir": map[string]any{"sizeLimit": "8Mi"}},
	}
	if s.Docker {
		main["securityContext"] = map[string]any{"privileged": true} // root inside the VM only
		main["volumeMounts"] = append(main["volumeMounts"].([]any), map[string]any{"name": "docker-store", "mountPath": "/var/lib/boxe/docker-store"})
		volumes = append(volumes, map[string]any{"name": "docker-store", "emptyDir": map[string]any{"sizeLimit": "20Gi"}})
	}
	if len(s.Ports) > 0 {
		var ports []any
		for _, p := range s.Ports {
			ports = append(ports, map[string]any{"containerPort": int64(p), "protocol": "TCP"})
		}
		main["ports"] = ports
	}
	specJSON, _ := json.Marshal(s)
	ann := map[string]any{annotationSpec: string(specJSON)}
	if s.Description != "" {
		ann[annotationDescription] = s.Description
	}
	tmpl = &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": sandboxcli.TemplateGVR.GroupVersion().String(), "kind": "SandboxTemplate",
		"metadata": map[string]any{"name": s.Name, "namespace": s.Namespace, "annotations": ann},
		"spec": map[string]any{
			"networkPolicyManagement": "Unmanaged", // boxe confines the Guest on the node
			"podTemplate": map[string]any{
				"metadata": map[string]any{"labels": labels},
				"spec": map[string]any{
					"runtimeClassName":             "kata-qemu",
					"automountServiceAccountToken": false,
					"enableServiceLinks":           false,
					"nodeSelector":                 map[string]any{"boxe.dev/sandbox-node": "true"},
					"tolerations":                  []any{map[string]any{"key": "boxe.dev/sandbox-node", "operator": "Exists", "effect": "NoSchedule"}},
					"initContainers": []any{map[string]any{
						"name": "trust", "image": trustImage, "command": []any{"sh", "-ec"},
						"args":      []any{"cat /etc/boxe/trust-src/public-roots.pem /etc/boxe/trust-src/boxe-mitm.pem >" + trustBundle},
						"resources": map[string]any{"limits": map[string]any{"memory": "64Mi"}},
						"volumeMounts": []any{
							map[string]any{"name": "trust-src", "mountPath": "/etc/boxe/trust-src", "readOnly": true},
							map[string]any{"name": "trust", "mountPath": "/etc/boxe/trust"},
						},
					}},
					"containers": []any{main},
					"volumes":    volumes,
				},
			},
		},
	}}
	pool = &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": sandboxcli.PoolGVR.GroupVersion().String(), "kind": "SandboxWarmPool",
		"metadata": map[string]any{"name": s.Name, "namespace": s.Namespace},
		"spec":     map[string]any{"replicas": s.WarmPool, "sandboxTemplateRef": map[string]any{"name": s.Name}},
	}}
	return tmpl, pool, nonNil(invalid), nonNil(warnings)
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func yamlDocs(objs ...*unstructured.Unstructured) string {
	var parts []string
	for _, o := range objs {
		y, err := yaml.Marshal(o.Object)
		if err == nil {
			parts = append(parts, string(y))
		}
	}
	return strings.Join(parts, "---\n")
}

func (a *API) renderTemplate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Spec TemplateSpec `json:"spec"`
	}
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "ConsoleError", err.Error(), "")
		return
	}
	t, p, invalid, warnings := a.render(in.Spec)
	writeJSON(w, http.StatusOK, map[string]any{"template": t.Object, "warmPool": p.Object, "yaml": yamlDocs(t, p), "invalid": invalid, "warnings": warnings})
}

type templateItem struct {
	Spec            *TemplateSpec  `json:"spec"`
	Template        map[string]any `json:"template"`
	WarmPool        map[string]any `json:"warmPool"`
	Running         int            `json:"running"`
	Ready           int            `json:"ready"`
	EgressPolicies  []PolicyStatus `json:"egressPolicies"`
	IngressPolicies []PolicyStatus `json:"ingressPolicies"`
}

func templatePorts(t *unstructured.Unstructured) []int32 {
	m, ok, _ := unstructured.NestedMap(t.Object, "spec", "podTemplate", "spec")
	if !ok {
		return nil
	}
	var spec corev1.PodSpec
	if runtime.DefaultUnstructuredConverter.FromUnstructured(m, &spec) != nil {
		return nil
	}
	var out []int32
	for _, c := range spec.Containers {
		for _, p := range c.Ports {
			if p.Protocol == "" || p.Protocol == corev1.ProtocolTCP {
				out = append(out, p.ContainerPort)
			}
		}
	}
	return out
}

func (a *API) templateItems(ns string) []templateItem {
	pools := map[string]*unstructured.Unstructured{}
	for _, p := range a.Cache.Pools(ns) {
		t, _, _ := unstructured.NestedString(p.Object, "spec", "sandboxTemplateRef", "name")
		pools[p.GetNamespace()+"/"+t] = p
	}
	running := map[string]int{}
	for _, row := range a.rows(ns) {
		if row.State == "Running" {
			running[row.Namespace+"/"+row.Template]++
		}
	}
	ready := map[string]int{}
	for _, p := range a.Cache.Pods(ns) {
		if pool := p.Labels["agents.x-k8s.io/warm-pool-sandbox"]; pool != "" && p.Labels["agents.x-k8s.io/claim-uid"] == "" && p.Status.Phase == corev1.PodRunning {
			ready[p.Namespace+"/"+pool]++
		}
	}
	egress, ingress := a.egressPolicies(ns), a.ingressPolicies(ns)
	out := []templateItem{}
	for _, t := range a.Cache.Templates(ns) {
		k := t.GetNamespace() + "/" + t.GetName()
		it := templateItem{Template: t.Object, Running: running[k], EgressPolicies: []PolicyStatus{}, IngressPolicies: []PolicyStatus{}}
		if raw := t.GetAnnotations()[annotationSpec]; raw != "" {
			var s TemplateSpec
			if json.Unmarshal([]byte(raw), &s) == nil {
				it.Spec = &s
			}
		}
		if p := pools[k]; p != nil {
			it.WarmPool = p.Object
			it.Ready = ready[p.GetNamespace()+"/"+p.GetName()]
		}
		labels, _, _ := unstructured.NestedStringMap(t.Object, "spec", "podTemplate", "metadata", "labels")
		sel, _ := policy.Select(egress, t.GetNamespace(), labels)
		for _, p := range sel {
			st := acceptedOf(p.Status.Conditions, p.Generation, p.Status.ObservedGeneration)
			st.Name, st.Mode = p.Namespace+"/"+p.Name, string(p.Spec.EnforcementMode)
			if st.Mode == "" {
				st.Mode = string(v1alpha1.EnforcementModeEnforce)
			}
			it.EgressPolicies = append(it.EgressPolicies, st)
		}
		isel, _ := ingresspolicy.Select(ingress, t.GetNamespace(), labels)
		for _, p := range isel {
			st := acceptedOf(p.Status.Conditions, p.Generation, p.Status.ObservedGeneration)
			st.Name = p.Namespace + "/" + p.Name
			it.IngressPolicies = append(it.IngressPolicies, st)
		}
		out = append(out, it)
	}
	return out
}

func (a *API) listTemplates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, a.templateItems(a.namespaceParam(r)))
}

// writeTemplate creates (POST) or replaces (PUT) a template and its warm
// pool as the user: the template first, so the pool never points at
// nothing.
func (a *API) writeTemplate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Spec TemplateSpec `json:"spec"`
	}
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "ConsoleError", err.Error(), "")
		return
	}
	if r.Method == http.MethodPut && (in.Spec.Namespace != r.PathValue("namespace") || in.Spec.Name != r.PathValue("name")) {
		writeError(w, http.StatusUnprocessableEntity, "Invalid", "a template's team and name cannot change; create a new one instead", "name")
		return
	}
	t, p, invalid, _ := a.render(in.Spec)
	if len(invalid) > 0 {
		writeError(w, http.StatusUnprocessableEntity, "Invalid", invalid[0].Message, invalid[0].Field)
		return
	}
	ctx := r.Context()
	tr := a.Clients.Dynamic.Resource(sandboxcli.TemplateGVR).Namespace(in.Spec.Namespace)
	pr := a.Clients.Dynamic.Resource(sandboxcli.PoolGVR).Namespace(in.Spec.Namespace)
	code := http.StatusCreated
	if r.Method == http.MethodPost {
		if _, err := tr.Create(ctx, t, createOpts); err != nil {
			writeKubeError(w, err, "")
			return
		}
		if _, err := pr.Create(ctx, p, createOpts); err != nil {
			writeKubeError(w, err, "the template was created, but its warm pool was refused: "+err.Error())
			return
		}
	} else {
		code = http.StatusOK
		cur, err := tr.Get(ctx, in.Spec.Name, metav1.GetOptions{})
		if err != nil {
			writeKubeError(w, err, "")
			return
		}
		t.SetResourceVersion(cur.GetResourceVersion())
		if _, err := tr.Update(ctx, t, metav1.UpdateOptions{FieldManager: fieldManager}); err != nil {
			writeKubeError(w, err, "")
			return
		}
		curPool, err := pr.Get(ctx, in.Spec.Name, metav1.GetOptions{})
		switch {
		case apierrors.IsNotFound(err):
			_, err = pr.Create(ctx, p, createOpts)
		case err == nil:
			_ = unstructured.SetNestedField(curPool.Object, in.Spec.WarmPool, "spec", "replicas")
			_, err = pr.Update(ctx, curPool, metav1.UpdateOptions{FieldManager: fieldManager})
		}
		if err != nil {
			writeKubeError(w, err, "the template was saved, but its warm pool was not: "+err.Error())
			return
		}
	}
	writeJSON(w, code, templateItem{Spec: &in.Spec, Template: t.Object, WarmPool: p.Object, EgressPolicies: []PolicyStatus{}, IngressPolicies: []PolicyStatus{}})
}

// deleteTemplate deletes the warm pool, then the template. Running
// Sandboxes keep running.
func (a *API) deleteTemplate(w http.ResponseWriter, r *http.Request) {
	ns, name := r.PathValue("namespace"), r.PathValue("name")
	ctx := r.Context()
	for _, p := range a.Cache.Pools(ns) {
		if t, _, _ := unstructured.NestedString(p.Object, "spec", "sandboxTemplateRef", "name"); t == name {
			if err := a.Clients.Dynamic.Resource(sandboxcli.PoolGVR).Namespace(ns).Delete(ctx, p.GetName(), metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
				writeKubeError(w, err, "")
				return
			}
		}
	}
	if err := a.Clients.Dynamic.Resource(sandboxcli.TemplateGVR).Namespace(ns).Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
		writeKubeError(w, err, "")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
