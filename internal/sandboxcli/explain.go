package sandboxcli

import (
	"context"
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/sandboxrender"
)

// SandboxPolicies holds a live Sandbox's effective selection labels and the
// EgressPolicies in its namespace, decoded with policy.DecodeAll as the
// Egress Gateway decodes them.
type SandboxPolicies struct {
	Namespace string
	Labels    map[string]string
	Policies  []*v1alpha1.EgressPolicy
	Invalid   map[policy.PolicyRef][]string
}

// ResolveSandboxPolicies reads Sandbox ns/name and all EgressPolicies in its
// namespace from the cluster. When ns is empty, c.Namespace (then "default")
// is used.
//
// Effective selection labels come from Sandbox.Status.Labels when populated
// (which boxe-controller computes via sandboxbinding.SelectionLabels); before
// controller status is written, it falls back to the bound Pod's labels or the
// SandboxClass's rendered labels. If none can be determined, it fails closed.
func ResolveSandboxPolicies(ctx context.Context, c *Clients, ns, name string) (*SandboxPolicies, error) {
	if ns == "" {
		ns = c.Namespace
	}
	if ns == "" {
		ns = "default"
	}
	sb, err := c.getBoxe(ctx, ns, name)
	if err != nil {
		return nil, boxeErr(err, ns, name)
	}
	lbls, err := c.resolveSandboxLabels(ctx, sb)
	if err != nil {
		return nil, err
	}
	policies, invalid, err := c.listEgress(ctx, ns)
	if err != nil {
		return nil, fmt.Errorf("listing EgressPolicies in %s: %w", ns, err)
	}
	return &SandboxPolicies{
		Namespace: ns,
		Labels:    lbls,
		Policies:  policies,
		Invalid:   invalid,
	}, nil
}

func (c *Clients) resolveSandboxLabels(ctx context.Context, sb *v1alpha1.Sandbox) (map[string]string, error) {
	if len(sb.Status.Labels) > 0 {
		return sandboxbinding.SelectionLabels(sb.Status.Labels, sb.Name), nil
	}
	var fallbackErr error
	if sb.Status.Pod != "" {
		pod, err := c.Kube.CoreV1().Pods(sb.Namespace).Get(ctx, sb.Status.Pod, metav1.GetOptions{})
		if err == nil {
			return sandboxbinding.SelectionLabels(pod.Labels, sb.Name), nil
		}
		fallbackErr = fmt.Errorf("pod %s: %w", sb.Status.Pod, shortErr(err))
	}
	if sb.Spec.ClassName != "" {
		cl, err := c.ReadClass(ctx, sb.Spec.ClassName)
		if err == nil {
			raw := map[string]string{sandboxrender.LabelClass: cl.Name}
			for k, v := range cl.Spec.Labels {
				raw[k] = string(v)
			}
			return sandboxbinding.SelectionLabels(raw, sb.Name), nil
		}
		return nil, fmt.Errorf("Sandbox %s/%s has no reported labels yet and SandboxClass %q could not be read: %w",
			sb.Namespace, sb.Name, sb.Spec.ClassName, shortErr(err))
	}
	if fallbackErr != nil {
		return nil, fmt.Errorf("Sandbox %s/%s has no reported labels yet (%w)", sb.Namespace, sb.Name, fallbackErr)
	}
	return nil, fmt.Errorf("Sandbox %s/%s has no reported labels and names no SandboxClass", sb.Namespace, sb.Name)
}
