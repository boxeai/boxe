package ctl

import (
	"fmt"
	"strings"

	"github.com/samueltorres/boxe/internal/credentialuri"
	"github.com/samueltorres/boxe/internal/policy"
)

// credentialOf is the effects the gateway would apply to d, as a test file
// writes them: only on an allowed request, never on a would-deny one (D43).
//
//	replaceHeaders  <header>=<credentialUri> or <header>=sandboxJwt:<audience>,
//	                comma-separated in header order
//	resignAwsSigV4  resignAwsSigV4 <credentialUri>
//	sandboxToken    sandboxToken <audience>
func credentialOf(d policy.Decision) string {
	if d.Credential == nil || d.WouldDeny || d.Verdict != policy.Inspect || d.Reason != policy.ReasonAllowed {
		return ""
	}
	c := d.Credential
	switch c.Type {
	case policy.CredentialSandboxToken:
		return "sandboxToken " + c.Audience
	case policy.CredentialAWSSigV4:
		return "resignAwsSigV4 " + c.URI
	}
	parts := make([]string, len(c.Headers))
	for i, h := range c.Headers {
		if h.IsJWT() {
			parts[i] = h.Header + "=sandboxJwt:" + h.JWTAudience
		} else {
			parts[i] = h.Header + "=" + h.URI
		}
	}
	return strings.Join(parts, ",")
}

// credentialText describes the effects for explain, and reminds what the
// provider requires beyond the policy, which boxectl cannot check offline.
func credentialText(c *policy.Credential) (string, string) {
	switch c.Type {
	case policy.CredentialSandboxToken:
		return "attaches a Sandbox Token naming this Sandbox, audience " + c.Audience + ", in header " + policy.SandboxTokenHeader,
			"the target Sandbox's IngressPolicy must admit this Sandbox on the port (sandboxes: by label, same namespace only); boxectl does not check ingress rules"
	case policy.CredentialAWSSigV4:
		what := "re-signs with AWS SigV4 using credentials from " + c.URI
		if !c.Endpoint.IsZero() {
			what += fmt.Sprintf(" (endpoint scope %s/%s)", c.Endpoint.Region, c.Endpoint.Service)
		}
		return what, reminder(c.URI, true)
	}
	var what, notes []string
	for _, h := range c.Headers {
		w := h.String()
		if h.Prefix != "" {
			w += fmt.Sprintf(", prefix %q", h.Prefix)
		}
		what = append(what, "header "+w)
		if h.IsJWT() {
			notes = append(notes, fmt.Sprintf("the upstream must trust the boxe issuer and accept audience %s; boxectl cannot check that offline", h.JWTAudience))
		} else {
			notes = append(notes, reminder(h.URI, false))
		}
	}
	return "replaces " + strings.Join(what, "; ") + " (each only when the request carries it)", strings.Join(notes, "; ")
}

// reminder is what a credential URI's provider requires that boxectl cannot
// check offline.
func reminder(uri string, aws bool) string {
	u, err := credentialuri.Parse(uri)
	if err != nil {
		return "the URI is not a credential URI"
	}
	switch u.Provider {
	case credentialuri.ProviderK8s:
		if len(u.Segments) < 2 {
			break
		}
		ns, name := u.Segments[0], u.Segments[1]
		hold := ""
		if aws {
			hold = " hold AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY and"
		}
		return fmt.Sprintf("Secret %s/%s must%s carry the label boxe.dev/credential: \"true\", and the grant table (boxe-system/boxe-credprovider-k8s-grants) must grant this Sandbox's namespace namespace %s, or the provider refuses it; boxectl cannot check that offline (D11, D91)", ns, name, hold, ns)
	case credentialuri.ProviderAWS:
		return "the role's trust policy must admit this Sandbox's SPIFFE ID as sub with audience sts.amazonaws.com; boxectl cannot check that offline"
	}
	return fmt.Sprintf("provider %s must be registered in boxe-system/boxe-install and decides by its own policy; boxectl cannot check that offline (D90)", u.Provider)
}
