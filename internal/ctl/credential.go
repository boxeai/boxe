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
	if d.Credential.Type == policy.CredentialSandboxToken {
		return "sandboxToken " + d.Credential.Audience
	}
	if d.Credential.Type == policy.CredentialAWSSigV4 {
		if d.Credential.RoleARN != "" {
			return "awsSigV4 role " + d.Credential.RoleARN
		}
		return "awsSigV4 " + d.Credential.Secret.Namespace + "/" + d.Credential.Secret.Name
	}
	return d.Credential.Secret.String()
}

// credentialText describes the effect for explain, and reminds that the
// Secret must carry the label the provider requires (D11).
func credentialText(c *policy.Credential) (string, string) {
	if c.Type == policy.CredentialSandboxToken {
		return "attaches a Sandbox Token naming this Sandbox, audience " + c.Audience + ", in header " + policy.SandboxTokenHeader,
			"the target Sandbox's IngressPolicy must admit this Sandbox on the port (sandboxes: by label, same namespace only); boxectl does not check ingress rules"
	}
	if c.Type == policy.CredentialAWSSigV4 {
		if c.RoleARN != "" {
			return "re-signs with AWS SigV4 as role " + c.RoleARN,
				"the role's trust policy must admit this Sandbox's SPIFFE ID as sub with audience sts.amazonaws.com; boxectl cannot check that offline"
		}
		what := fmt.Sprintf("re-signs with AWS SigV4 using static keys from Secret %s/%s", c.Secret.Namespace, c.Secret.Name)
		if !c.Endpoint.IsZero() {
			what += fmt.Sprintf(" (endpoint scope %s/%s)", c.Endpoint.Region, c.Endpoint.Service)
		}
		return what, fmt.Sprintf("Secret %s/%s must hold AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY and carry the label boxe.dev/credential: \"true\", or the provider refuses it; boxectl cannot check that offline (D11)",
			c.Secret.Namespace, c.Secret.Name)
	}
	what := fmt.Sprintf("header %s from Secret %s", c.Header, c.Secret)
	if c.Prefix != "" {
		what += fmt.Sprintf(", prefix %q", c.Prefix)
	}
	return what, fmt.Sprintf("Secret %s/%s must carry the label boxe.dev/credential: \"true\", or the provider refuses it; boxectl cannot check that offline (D11)",
		c.Secret.Namespace, c.Secret.Name)
}
