package carotation

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// Known is the trust bundle each boxe CA publishes, by CA name. A CA under
// rotation must be one of these.
var Known = map[string]struct {
	TrustBundle, Signer, BundleLabel string
	// Constrained: the root must be name-constrained to the ingress domain.
	Constrained bool
	// ReportStale: pods load this CA's roots at start (the Guest bundle).
	ReportStale bool
	// Guest: the Guest trust bundle carries this CA's roots.
	Guest bool
}{
	"component-identity": {TrustBundle: "boxe.dev:component-identity:primary", Signer: "boxe.dev/component-identity", BundleLabel: "component-identity"},
	"sandbox-identity":   {TrustBundle: "boxe.dev:sandbox-identity:primary", Signer: "boxe.dev/sandbox-identity", BundleLabel: "sandbox-identity"},
	"token-issuer":       {TrustBundle: "boxe.dev:token-issuer:primary", Signer: "boxe.dev/token-issuer", BundleLabel: "token-issuer"},
	"ingress-serving":    {TrustBundle: "boxe.dev:ingress-serving:primary", Signer: "boxe.dev/ingress-serving", BundleLabel: "ingress-serving", Constrained: true},
	"egress-mitm":        {TrustBundle: "boxe.dev:egress-mitm:primary", Signer: "boxe.dev/egress-mitm", BundleLabel: "egress-mitm", ReportStale: true, Guest: true},
}

// Config is the rotation job's configuration file (JSON).
type Config struct {
	// Namespace holds every source and pool Secret.
	Namespace string     `json:"namespace"`
	CAs       []CAConfig `json:"cas"`
}

// CAConfig is one CA in Config.
type CAConfig struct {
	Name         string   `json:"name"`
	SourceSecret string   `json:"sourceSecret"`
	PoolSecret   string   `json:"poolSecret"`
	AgeIn        Duration `json:"ageIn"`
	AgeOut       Duration `json:"ageOut"`
	// IngressDomain is required for ingress-serving: its root must be
	// name-constrained to it.
	IngressDomain string `json:"ingressDomain,omitempty"`
}

// Duration is a time.Duration written as a Go duration string ("168h").
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration: want a string such as \"10m\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// LoadConfig reads and checks a Config file.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := c.Specs(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// Specs turns the configuration into one Spec per CA.
func (c *Config) Specs() ([]Spec, error) {
	if c.Namespace == "" {
		return nil, fmt.Errorf("namespace is required")
	}
	seen := map[string]bool{}
	var specs []Spec
	for _, ca := range c.CAs {
		k, ok := Known[ca.Name]
		if !ok {
			return nil, fmt.Errorf("unknown CA %q", ca.Name)
		}
		if seen[ca.Name] {
			return nil, fmt.Errorf("CA %q listed twice", ca.Name)
		}
		seen[ca.Name] = true
		s := Spec{
			Name: ca.Name, SourceSecret: ca.SourceSecret, PoolSecret: ca.PoolSecret,
			TrustBundle: k.TrustBundle, Signer: k.Signer,
			Labels: map[string]string{"app.kubernetes.io/part-of": "boxe", "boxe.dev/trust-bundle": k.BundleLabel},
			AgeIn:  time.Duration(ca.AgeIn), AgeOut: time.Duration(ca.AgeOut),
		}
		if k.Constrained {
			if ca.IngressDomain == "" {
				return nil, fmt.Errorf("CA %q: ingressDomain is required", ca.Name)
			}
			s.ConstrainTo = ca.IngressDomain
		}
		if k.ReportStale {
			s.ReportStale = k.Signer
		}
		s.Guest = k.Guest
		if err := s.Validate(); err != nil {
			return nil, err
		}
		specs = append(specs, s)
	}
	return specs, nil
}
