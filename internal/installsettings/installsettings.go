// Package installsettings is the install's published settings (P5.6): the
// trust domain, the ingress domain, the ingress audience, the RuntimeClasses
// a Sandbox pod may use (P5.10), the Credential Provider registry (P5.9,
// D90) and the image of class-made Sandboxes' trust init container (P8.4),
// in one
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
// The Sandbox pod admission policy (deploy/boxe/boxe-sandbox-pod.yaml) reads
// it too, as its parameter object (paramRef), so the set it enforces is the
// one boxe-node and boxe-identity check.
package installsettings

import (
	"context"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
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
	// KeySandboxRuntimeClasses: the RuntimeClasses a Sandbox pod may run
	// under, comma-separated, no spaces (P5.10). kata-qemu on kind.
	KeySandboxRuntimeClasses = "sandboxRuntimeClasses"
	// KeyCredentialProviders is the provider registry (D90): a YAML list
	// of {name, address, spiffeId, rpcs}. See ParseProviders.
	KeyCredentialProviders = "credentialProviders"
	// KeySandboxInitImage is the image of the trust init container
	// boxe-controller renders into every class-made Sandbox pod (P8.4,
	// D114): a boxe-shipped image with sh, cat and cp, run as UID 1000.
	// DECISION(P8.4): a required install key (open point 10), replaced
	// with the ConfigMap on upgrade like sandboxRuntimeClasses.
	KeySandboxInitImage = "sandboxInitImage"
)

// The environment variables the manifests set from those keys, and expand
// into the components' flags ($(BOXE_TRUST_DOMAIN)).
const (
	EnvTrustDomain     = "BOXE_TRUST_DOMAIN"
	EnvIngressDomain   = "BOXE_INGRESS_DOMAIN"
	EnvIngressAudience = "BOXE_INGRESS_AUDIENCE"
	// EnvSandboxRuntimeClasses is expanded into --sandbox-runtime-classes.
	EnvSandboxRuntimeClasses = "BOXE_SANDBOX_RUNTIME_CLASSES"
	// EnvCredentialProviders carries the registry into boxe-extproc's
	// --credential-providers.
	EnvCredentialProviders = "BOXE_CREDENTIAL_PROVIDERS"
	// EnvSandboxInitImage is expanded into boxe-controller's
	// --sandbox-init-image.
	EnvSandboxInitImage = "BOXE_SANDBOX_INIT_IMAGE"
)

// EnvKeys maps each environment variable to its ConfigMap key.
var EnvKeys = map[string]string{
	EnvTrustDomain:           KeyTrustDomain,
	EnvIngressDomain:         KeyIngressDomain,
	EnvIngressAudience:       KeyIngressAudience,
	EnvSandboxRuntimeClasses: KeySandboxRuntimeClasses,
	EnvCredentialProviders:   KeyCredentialProviders,
	EnvSandboxInitImage:      KeySandboxInitImage,
}

// Settings are the install's published settings.
type Settings struct {
	TrustDomain     string `json:"trustDomain"`
	IngressDomain   string `json:"ingressDomain"`
	IngressAudience string `json:"ingressAudience"`
	// SandboxRuntimeClasses is the key's value as published; RuntimeClasses
	// parses it.
	SandboxRuntimeClasses string `json:"sandboxRuntimeClasses"`
	// CredentialProviders is the registry as published (YAML); Providers
	// parses it.
	CredentialProviders string `json:"credentialProviders"`
	// SandboxInitImage is the trust init container's image (P8.4).
	SandboxInitImage string `json:"sandboxInitImage"`
}

// Validate checks each value as the components check their flags.
func (s Settings) Validate() error {
	if err := spiffeid.ValidateTrustDomain(s.TrustDomain); err != nil {
		return err
	}
	if _, err := ParseRuntimeClasses(s.SandboxRuntimeClasses); err != nil {
		return err
	}
	if err := ValidateImage(s.SandboxInitImage); err != nil {
		return fmt.Errorf("sandbox init image: %w", err)
	}
	if err := (policy.Install{IngressDomain: s.IngressDomain, IngressAudience: s.IngressAudience}).Validate(); err != nil {
		return err
	}
	_, err := s.Providers()
	return err
}

// Providers parses the registry under the settings' trust domain.
func (s Settings) Providers() ([]Provider, error) {
	return ParseProviders(s.CredentialProviders, s.TrustDomain)
}

// FromConfigMap reads and validates the settings. Every key is required.
func FromConfigMap(cm *corev1.ConfigMap) (Settings, error) {
	if cm == nil {
		return Settings{}, fmt.Errorf("ConfigMap %s/%s not found", Namespace, Name)
	}
	for _, k := range []string{KeyTrustDomain, KeyIngressDomain, KeyIngressAudience, KeySandboxRuntimeClasses, KeyCredentialProviders, KeySandboxInitImage} {
		if _, ok := cm.Data[k]; !ok {
			return Settings{}, fmt.Errorf("ConfigMap %s/%s has no key %s", cm.Namespace, cm.Name, k)
		}
	}
	s := Settings{TrustDomain: cm.Data[KeyTrustDomain], IngressDomain: cm.Data[KeyIngressDomain], IngressAudience: cm.Data[KeyIngressAudience],
		SandboxRuntimeClasses: cm.Data[KeySandboxRuntimeClasses], CredentialProviders: cm.Data[KeyCredentialProviders],
		SandboxInitImage: cm.Data[KeySandboxInitImage]}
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

// RuntimeClasses returns the parsed set; call it on validated Settings.
func (s Settings) RuntimeClasses() []string {
	rc, _ := ParseRuntimeClasses(s.SandboxRuntimeClasses)
	return rc
}

// ParseRuntimeClasses parses a sandboxRuntimeClasses value: one or more
// RuntimeClass names (DNS-1123 subdomains), comma-separated, no spaces, no
// repeats. The admission policy splits the value on commas and compares
// exactly, so this is the only form that means the same to both.
func ParseRuntimeClasses(v string) ([]string, error) {
	if v == "" {
		return nil, fmt.Errorf("sandbox runtime classes: empty (at least one RuntimeClass is required)")
	}
	names := strings.Split(v, ",")
	for i, n := range names {
		if errs := validation.IsDNS1123Subdomain(n); len(errs) != 0 {
			return nil, fmt.Errorf("sandbox runtime classes: %q is not a RuntimeClass name: %s", n, strings.Join(errs, "; "))
		}
		if slices.Contains(names[:i], n) {
			return nil, fmt.Errorf("sandbox runtime classes: %q listed twice", n)
		}
	}
	return names, nil
}

// ValidateImage checks an image reference as boxe takes one from an
// install setting or a flag: 1-512 bytes, no whitespace or control
// characters. The kubelet and the registry check the rest.
func ValidateImage(v string) error {
	if v == "" || len(v) > 512 {
		return fmt.Errorf("image %q: want 1-512 bytes", v)
	}
	for _, r := range v {
		if r <= ' ' || r == 0x7f {
			return fmt.Errorf("image %q: holds whitespace or a control character", v)
		}
	}
	return nil
}
