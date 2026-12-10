package sandboxcli

import (
	"context"
	"fmt"
	"slices"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/installsettings"
	"github.com/boxeai/boxe/internal/lint"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/policyfile"
	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/sandboxrender"
)

// ClusterLintResult holds the cluster context and optionally the cluster's
// live EgressPolicies (when no -f files were passed to "boxectl lint --cluster").
type ClusterLintResult struct {
	Context  *lint.ClusterContext
	Policies *policyfile.Set
}

// LoadClusterLint gathers live cluster facts for "boxectl lint --cluster":
// registered credentialProviders from boxe-system/boxe-install, SandboxClass
// label sets, Sandbox label sets, and namespace fencing labels. When
// loadPolicies is true, it also lists EgressPolicies from namespace (defaulting
// to the kubeconfig context's namespace) and decodes them with policy.DecodeAll.
func LoadClusterLint(ctx context.Context, c *Clients, namespace string, extraNamespaces []string, loadPolicies bool) (*ClusterLintResult, error) {
	ns := namespace
	if ns == "" {
		ns = c.Namespace
	}
	if ns == "" {
		ns = "default"
	}

	res := &ClusterLintResult{
		Context: &lint.ClusterContext{
			SandboxLabels:   map[string][]map[string]string{},
			NamespaceFenced: map[string]bool{},
		},
	}

	// 1. Registered Credential Providers from boxe-system/boxe-install.
	if settings, err := installsettings.Read(ctx, c.Kube); err == nil {
		if regs, err := installsettings.ParseCredentialProviders(settings.CredentialProviders, settings.TrustDomain); err == nil {
			provs := make(map[string]bool, len(regs))
			for _, r := range regs {
				provs[r.Name] = true
			}
			res.Context.RegisteredProviders = provs
		}
	}

	// 2. SandboxClass label sets.
	res.Context.ClassLabels = c.listClassLabels(ctx)

	namespaces := slices.Clone(extraNamespaces)
	if loadPolicies {
		policies, invalid, err := c.listEgress(ctx, ns)
		if err != nil {
			return nil, fmt.Errorf("listing EgressPolicies in %s: %w", ns, err)
		}
		set := &policyfile.Set{}
		for _, p := range policies {
			set.Documents = append(set.Documents, &policyfile.Document{
				File:   fmt.Sprintf("cluster:%s/%s", p.Namespace, p.Name),
				Index:  1,
				Policy: p,
			})
		}
		// Include policies that failed strict decoding so lint reports BX001/BX002.
		for ref, errs := range invalid {
			doc := &policyfile.Document{
				File:   fmt.Sprintf("cluster:%s/%s", ref.Namespace, ref.Name),
				Index:  1,
				Policy: &v1alpha1.EgressPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ref.Namespace, Name: ref.Name}},
			}
			for _, msg := range errs {
				doc.Invalid = append(doc.Invalid, policyfile.FieldError{Message: msg})
			}
			set.Documents = append(set.Documents, doc)
		}
		res.Policies = set
		if !slices.Contains(namespaces, ns) {
			namespaces = append(namespaces, ns)
		}
	}

	// 3. Per-namespace Sandboxes and fencing labels.
	for _, targetNS := range namespaces {
		if targetNS == "" {
			continue
		}
		if lbls := c.listSandboxLabels(ctx, targetNS); len(lbls) > 0 {
			res.Context.SandboxLabels[targetNS] = lbls
		}
		if nsObj, err := c.Kube.CoreV1().Namespaces().Get(ctx, targetNS, metav1.GetOptions{}); err == nil {
			res.Context.NamespaceFenced[targetNS] = nsObj.Labels[labelEnabled] == "true"
		}
	}

	// Ensure policy.PolicyRef is referenced cleanly if unused.
	var _ policy.PolicyRef
	return res, nil
}

func (c *Clients) listClassLabels(ctx context.Context) []map[string]string {
	clsList, err := c.Dynamic.Resource(ClassGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil
	}
	out := make([]map[string]string, 0, len(clsList.Items))
	for i := range clsList.Items {
		var cl v1alpha1.SandboxClass
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(clsList.Items[i].Object, &cl); err != nil {
			continue
		}
		lbls := map[string]string{sandboxrender.LabelClass: cl.Name}
		for k, v := range cl.Spec.Labels {
			lbls[k] = string(v)
		}
		out = append(out, lbls)
	}
	return out
}

func (c *Clients) listSandboxLabels(ctx context.Context, targetNS string) []map[string]string {
	sbs, err := c.Dynamic.Resource(BoxeSandboxGVR).Namespace(targetNS).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil
	}
	var out []map[string]string
	for i := range sbs.Items {
		var sb v1alpha1.Sandbox
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(sbs.Items[i].Object, &sb); err != nil {
			continue
		}
		lbls := sandboxbinding.SelectionLabels(sb.Status.Labels, sb.Name)
		if sb.Spec.ClassName != "" {
			if _, ok := lbls[sandboxrender.LabelClass]; !ok {
				lbls[sandboxrender.LabelClass] = sb.Spec.ClassName
			}
		}
		out = append(out, lbls)
	}
	return out
}
