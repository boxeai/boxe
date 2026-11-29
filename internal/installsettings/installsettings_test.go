package installsettings

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func cm(data map[string]string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: Namespace, Name: Name}, Data: data}
}

func TestFromConfigMap(t *testing.T) {
	good := map[string]string{KeyTrustDomain: "example.org", KeyIngressDomain: "sb.example.org", KeyIngressAudience: "boxe-ingress"}
	s, err := FromConfigMap(cm(good))
	if err != nil || s != (Settings{TrustDomain: "example.org", IngressDomain: "sb.example.org", IngressAudience: "boxe-ingress"}) {
		t.Fatalf("%+v %v", s, err)
	}
	for name, tc := range map[string]struct {
		data map[string]string
		want string
	}{
		"no trust domain":    {map[string]string{KeyIngressDomain: "a.b", KeyIngressAudience: "x"}, "no key trustDomain"},
		"no ingress domain":  {map[string]string{KeyTrustDomain: "a", KeyIngressAudience: "x"}, "no key ingressDomain"},
		"no audience":        {map[string]string{KeyTrustDomain: "a", KeyIngressDomain: "a.b"}, "no key ingressAudience"},
		"bad trust domain":   {map[string]string{KeyTrustDomain: "Boxe/Local", KeyIngressDomain: "a.b", KeyIngressAudience: "x"}, "invalid character"},
		"one-label domain":   {map[string]string{KeyTrustDomain: "a", KeyIngressDomain: "internal", KeyIngressAudience: "x"}, "at least two labels"},
		"upper-case domain":  {map[string]string{KeyTrustDomain: "a", KeyIngressDomain: "Sb.Example", KeyIngressAudience: "x"}, "ingress domain"},
		"empty audience":     {map[string]string{KeyTrustDomain: "a", KeyIngressDomain: "a.b", KeyIngressAudience: ""}, "ingress audience"},
		"empty trust domain": {map[string]string{KeyTrustDomain: "", KeyIngressDomain: "a.b", KeyIngressAudience: "x"}, "empty"},
	} {
		if _, err := FromConfigMap(cm(tc.data)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error containing %q", name, err, tc.want)
		}
	}
	if _, err := FromConfigMap(nil); err == nil {
		t.Error("a nil ConfigMap was accepted")
	}
}

func TestRead(t *testing.T) {
	kube := fake.NewClientset(cm(map[string]string{KeyTrustDomain: "example.org", KeyIngressDomain: "sb.example.org", KeyIngressAudience: "aud"}))
	s, err := Read(context.Background(), kube)
	if err != nil || s.TrustDomain != "example.org" || s.IngressDomain != "sb.example.org" || s.IngressAudience != "aud" {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := Read(context.Background(), fake.NewClientset()); !apierrors.IsNotFound(err) {
		t.Errorf("missing ConfigMap: %v, want NotFound", err)
	}
}
