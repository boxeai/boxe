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
	good := map[string]string{KeyTrustDomain: "example.org", KeySandboxRuntimeClasses: "kata-qemu,kata-clh"}
	s, err := FromConfigMap(cm(good))
	if err != nil || s != (Settings{TrustDomain: "example.org", SandboxRuntimeClasses: "kata-qemu,kata-clh"}) {
		t.Fatalf("%+v %v", s, err)
	}
	if rc := s.RuntimeClasses(); len(rc) != 2 || rc[0] != "kata-qemu" || rc[1] != "kata-clh" {
		t.Errorf("RuntimeClasses %v", rc)
	}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range good {
			m[a] = b
		}
		m[k] = v
		return m
	}
	for name, tc := range map[string]struct {
		data map[string]string
		want string
	}{
		"no trust domain":          {map[string]string{}, "no key trustDomain"},
		"bad trust domain":         {map[string]string{KeyTrustDomain: "Boxe/Local"}, "invalid character"},
		"empty trust domain":       {map[string]string{KeyTrustDomain: ""}, "empty"},
		"no runtime classes":       {map[string]string{KeyTrustDomain: "a"}, "no key sandboxRuntimeClasses"},
		"empty runtime classes":    {with(KeySandboxRuntimeClasses, ""), "at least one RuntimeClass"},
		"spaced runtime classes":   {with(KeySandboxRuntimeClasses, "kata-qemu, kata-clh"), "not a RuntimeClass name"},
		"trailing comma":           {with(KeySandboxRuntimeClasses, "kata-qemu,"), "not a RuntimeClass name"},
		"upper-case runtime class": {with(KeySandboxRuntimeClasses, "Kata"), "not a RuntimeClass name"},
		"repeated runtime class":   {with(KeySandboxRuntimeClasses, "kata-qemu,kata-qemu"), "listed twice"},
	} {
		// Every case but the one about it has a valid set, so each fails
		// for its own reason.
		if _, ok := tc.data[KeySandboxRuntimeClasses]; !ok && name != "no runtime classes" {
			tc.data[KeySandboxRuntimeClasses] = "kata-qemu"
		}
		if _, err := FromConfigMap(cm(tc.data)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error containing %q", name, err, tc.want)
		}
	}
	if _, err := FromConfigMap(nil); err == nil {
		t.Error("a nil ConfigMap was accepted")
	}
}

func TestRead(t *testing.T) {
	kube := fake.NewClientset(cm(map[string]string{KeyTrustDomain: "example.org", KeySandboxRuntimeClasses: "kata-qemu"}))
	s, err := Read(context.Background(), kube)
	if err != nil || s.TrustDomain != "example.org" {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := Read(context.Background(), fake.NewClientset()); !apierrors.IsNotFound(err) {
		t.Errorf("missing ConfigMap: %v, want NotFound", err)
	}
}
