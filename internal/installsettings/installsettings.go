// Package installsettings is the install's published settings (P5.6): the
// trust domain, the ingress domain and the ingress audience, in one
// ConfigMap, boxe-system/boxe-install, that any authenticated user may read
// (deploy/boxe/namespace.yaml).
//
// It is the one source of truth. Every boxe component that takes one of
// these values gets it from this ConfigMap, through an environment variable
// (valueFrom.configMapKeyRef) expanded into its flag, so the components
// cannot disagree with it or with one another; TestInstallSettingsSourced
// (internal/egress) holds every manifest under deploy/boxe to that. A
// missing ConfigMap or key stops the pods from starting. The ConfigMap is
// immutable: changing a value means recreating it and restarting every
// component, as changing the trust domain needs anyway.
//
// boxectl reads it to name a Sandbox's SPIFFE ID and ingress hostnames.
package installsettings

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/spiffeid"
)

// Where the settings are published.
const (
	Namespace = "boxe-system"
	Name      = "boxe-install"
)

// The ConfigMap's keys.
const (
	KeyTrustDomain     = "trustDomain"
	KeyIngressDomain   = "ingressDomain"
	KeyIngressAudience = "ingressAudience"
)

// The environment variables the manifests set from those keys, and expand
// into the components' flags ($(BOXE_TRUST_DOMAIN)).
const (
	EnvTrustDomain     = "BOXE_TRUST_DOMAIN"
	EnvIngressDomain   = "BOXE_INGRESS_DOMAIN"
	EnvIngressAudience = "BOXE_INGRESS_AUDIENCE"
)

// EnvKeys maps each environment variable to its ConfigMap key.
var EnvKeys = map[string]string{
	EnvTrustDomain:     KeyTrustDomain,
	EnvIngressDomain:   KeyIngressDomain,
	EnvIngressAudience: KeyIngressAudience,
}

// Settings are the install's published settings.
type Settings struct {
	TrustDomain     string `json:"trustDomain"`
	IngressDomain   string `json:"ingressDomain"`
	IngressAudience string `json:"ingressAudience"`
}

// Validate checks each value as the components check their flags.
func (s Settings) Validate() error {
	if err := spiffeid.ValidateTrustDomain(s.TrustDomain); err != nil {
		return err
	}
	return policy.Install{IngressDomain: s.IngressDomain, IngressAudience: s.IngressAudience}.Validate()
}

// FromConfigMap reads and validates the settings. Every key is required.
func FromConfigMap(cm *corev1.ConfigMap) (Settings, error) {
	if cm == nil {
		return Settings{}, fmt.Errorf("ConfigMap %s/%s not found", Namespace, Name)
	}
	for _, k := range []string{KeyTrustDomain, KeyIngressDomain, KeyIngressAudience} {
		if _, ok := cm.Data[k]; !ok {
			return Settings{}, fmt.Errorf("ConfigMap %s/%s has no key %s", cm.Namespace, cm.Name, k)
		}
	}
	s := Settings{TrustDomain: cm.Data[KeyTrustDomain], IngressDomain: cm.Data[KeyIngressDomain], IngressAudience: cm.Data[KeyIngressAudience]}
	if err := s.Validate(); err != nil {
		return Settings{}, fmt.Errorf("ConfigMap %s/%s: %w", cm.Namespace, cm.Name, err)
	}
	return s, nil
}

// Read gets the ConfigMap with the caller's own credentials.
func Read(ctx context.Context, kube kubernetes.Interface) (Settings, error) {
	cm, err := kube.CoreV1().ConfigMaps(Namespace).Get(ctx, Name, metav1.GetOptions{})
	if err != nil {
		return Settings{}, err
	}
	return FromConfigMap(cm)
}
