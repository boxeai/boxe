package ctl

import (
	"fmt"

	"github.com/samueltorres/boxe/internal/policy"
)

// credentialOf is the credential reference the gateway would inject for d:
// only on an allowed request, never on a would-deny one (D43).
func credentialOf(d policy.Decision) string {
	if d.Credential == nil || d.WouldDeny || d.Verdict != policy.Inspect || d.Reason != policy.ReasonAllowed {
		return ""
	}
	return d.Credential.Secret.String()
}

// credentialText describes the effect for explain, and reminds that the
// Secret must carry the label the provider requires (D11).
func credentialText(c *policy.Credential) (string, string) {
	what := fmt.Sprintf("header %s from Secret %s", c.Header, c.Secret)
	if c.Prefix != "" {
		what += fmt.Sprintf(", prefix %q", c.Prefix)
	}
	return what, fmt.Sprintf("Secret %s/%s must carry the label boxe.dev/credential: \"true\", or the provider refuses it; boxectl cannot check that offline (D11)",
		c.Secret.Namespace, c.Secret.Name)
}
