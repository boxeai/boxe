package sandboxreconcile

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/internal/installsettings"
)

// TestInstallSettingsGuard proves, on a real API server with the chart's
// policy, that the trust domain of boxe-system/boxe-install cannot be
// changed or removed by an update, by a cluster admin either, while the
// other settings can; and that the policy touches no other ConfigMap.
func TestInstallSettingsGuard(t *testing.T) {
	_, _, kube := startAdmission(t, "../../deploy/charts/boxe/templates/boxe-install-settings.yaml")
	ctx := context.Background()
	if _, err := kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: installsettings.Namespace}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	cms := kube.CoreV1().ConfigMaps(installsettings.Namespace)
	data := func(trustDomain string) map[string]string {
		d := map[string]string{installsettings.KeySandboxRuntimeClasses: "kata-qemu", installsettings.KeyCredentialProviders: `[{"name":"k8s.boxe.ai"}]`}
		if trustDomain != "" {
			d[installsettings.KeyTrustDomain] = trustDomain
		}
		return d
	}
	install, err := cms.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: installsettings.Name}, Data: data("boxe.local")}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	other, err := cms.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "other"}, Data: data("boxe.local")}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dry := metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}}
	with := func(cm *corev1.ConfigMap, d map[string]string) *corev1.ConfigMap {
		c := cm.DeepCopy()
		c.Data = d
		return c
	}
	const policy = "ValidatingAdmissionPolicy 'boxe-install-settings'"

	// The policy takes a moment to be in effect.
	deadline := time.Now().Add(60 * time.Second)
	for {
		_, err := cms.Update(ctx, with(install, data("other.example")), dry)
		if err != nil && strings.Contains(err.Error(), policy) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("policy not in effect: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}

	for _, tc := range []struct {
		name    string
		cm      *corev1.ConfigMap
		refused bool
	}{
		{"another trust domain", with(install, data("other.example")), true},
		{"no trust domain", with(install, data("")), true},
		{"no data", with(install, nil), true},
		{"other RuntimeClasses", with(install, map[string]string{
			installsettings.KeyTrustDomain:           "boxe.local",
			installsettings.KeySandboxRuntimeClasses: "kata-clh,kata-qemu",
			installsettings.KeyCredentialProviders:   `{"enabled":false}`,
		}), false},
		{"another ConfigMap's trust domain", with(other, data("other.example")), false},
	} {
		_, err := cms.Update(ctx, tc.cm, dry)
		switch {
		case tc.refused && (err == nil || !strings.Contains(err.Error(), policy)):
			t.Errorf("%s: want a refusal by %s, got %v", tc.name, policy, err)
		case !tc.refused && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}
