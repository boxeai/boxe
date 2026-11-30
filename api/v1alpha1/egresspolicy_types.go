package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// EgressPolicy is a Team-owned set of allow rules for the outbound traffic of
// the Sandboxes it selects in its own namespace. Anything no rule allows is
// denied; a Sandbox no policy selects has no egress at all, including DNS.
// When several policies select one Sandbox, its effective policy is the
// union of their rules (internal/policy implements the semantics).
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,categories=boxe
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.enforcementMode`
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:metadata:annotations="boxe.samueltorres.github.io/schema-revision=7"
type EgressPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec EgressPolicySpec `json:"spec"`
	// +optional
	Status EgressPolicyStatus `json:"status,omitempty"`
}

// EgressPolicySpec is what an EgressPolicy allows and for whom.
type EgressPolicySpec struct {
	// SandboxSelector selects Sandboxes in the policy's namespace by label.
	// Policies should select on labels the SandboxTemplate sets
	// (boxe.dev/*), which a SandboxClaim cannot choose. An empty selector
	// selects every Sandbox in the namespace.
	// +required
	SandboxSelector metav1.LabelSelector `json:"sandboxSelector"`

	// EnforcementMode is Enforce (deny what no rule allows) or Audit. Audit
	// relaxes requests, not hosts: a request on the policy's hosts that no
	// route allows is forwarded, without any credential, and logged as
	// would-deny. Hosts no rule names stay denied, Enforce policies naming a
	// matching host pattern on the same port decide instead, and a rejected
	// Audit policy denies its hosts like any rejected policy.
	// +optional
	// +kubebuilder:default=Enforce
	EnforcementMode EnforcementMode `json:"enforcementMode,omitempty"`

	// Rules are the allow rules. Each names exactly one kind.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=128
	// +listType=atomic
	Rules []EgressRule `json:"rules"`
}

// EnforcementMode says what happens to traffic a policy does not allow.
// +kubebuilder:validation:Enum=Enforce;Audit
type EnforcementMode string

const (
	// EnforcementModeEnforce denies what no rule allows.
	EnforcementModeEnforce EnforcementMode = "Enforce"
	// EnforcementModeAudit allows, and records what would have been denied.
	EnforcementModeAudit EnforcementMode = "Audit"
)

// EgressRule allows one kind of traffic to a set of hosts. Exactly one field
// is set.
// +kubebuilder:validation:ExactlyOneOf=http;https;tlsPassthrough
type EgressRule struct {
	// HTTP allows cleartext HTTP to the hosts; each request is decided.
	// +optional
	HTTP *HTTPRule `json:"http,omitempty"`
	// HTTPS allows TLS to the hosts. The gateway terminates TLS with a leaf
	// it mints for the server name and decides each request (Inspect).
	// +optional
	HTTPS *HTTPSRule `json:"https,omitempty"`
	// TLSPassthrough allows opaque TLS to the hosts by server name, without
	// inspection or credentials (Passthrough).
	// +optional
	TLSPassthrough *TLSPassthroughRule `json:"tlsPassthrough,omitempty"`
}

// HTTPRule allows cleartext HTTP. A credential on it crosses the network in
// cleartext from the gateway to the upstream, so effects are accepted only
// with AllowCleartextCredential set, and only replaceHeaders.
// +kubebuilder:validation:XValidation:rule="!has(self.effects) || (has(self.allowCleartextCredential) && self.allowCleartextCredential)",message="a credential on an http rule crosses cleartext: set allowCleartextCredential: true to accept that"
// +kubebuilder:validation:XValidation:rule="!has(self.effects) || !has(self.effects.resignAwsSigV4)",message="resignAwsSigV4 is for https rules only"
// +kubebuilder:validation:XValidation:rule="!has(self.effects) || !has(self.effects.sandboxToken)",message="sandboxToken is for https rules only"
type HTTPRule struct {
	// Hosts the rule allows, as named by the request's Host header.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +listType=set
	Hosts []HostPattern `json:"hosts"`
	// Ports the Guest may dial. Defaults to 80.
	// +optional
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +listType=set
	Ports []Port `json:"ports,omitempty"`
	// Routes are the requests the rule allows on its hosts. Omitted (or
	// null), the rule allows any method and path; an empty list allows no
	// request at all. Across every rule and policy that names the same host
	// pattern and port, the routes add up: a request is allowed when any of
	// them matches it.
	//
	// The field has no omitempty on purpose: an empty list must reach the
	// API server as [] and not be dropped into "any request".
	// +optional
	// +kubebuilder:validation:MaxItems=32
	// +listType=atomic
	Routes []Route `json:"routes"`
	// Effects are applied by the gateway to the requests this rule allows.
	// See Effects.
	// +optional
	Effects *Effects `json:"effects,omitempty"`
	// AllowCleartextCredential accepts Effects on this http rule, whose
	// credentials the gateway then sends to the upstream without TLS.
	// Without it a rule with effects is refused.
	// +optional
	AllowCleartextCredential bool `json:"allowCleartextCredential,omitempty"`
}

// HTTPSRule allows TLS that the gateway terminates and inspects, and may
// carry effects.
type HTTPSRule struct {
	// Hosts the rule allows, as named by the TLS server name and by each
	// inner request's :authority or Host.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +listType=set
	Hosts []HostPattern `json:"hosts"`
	// Ports the Guest may dial. Defaults to 443.
	// +optional
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +listType=set
	Ports []Port `json:"ports,omitempty"`
	// Routes are the requests the rule allows on its hosts. Omitted (or
	// null), the rule allows any method and path; an empty list allows no
	// request at all. Across every rule and policy that names the same host
	// pattern and port, the routes add up: a request is allowed when any of
	// them matches it.
	//
	// The field has no omitempty on purpose: an empty list must reach the
	// API server as [] and not be dropped into "any request".
	// +optional
	// +kubebuilder:validation:MaxItems=32
	// +listType=atomic
	Routes []Route `json:"routes"`
	// Effects are applied by the gateway to the requests this rule allows.
	// See Effects.
	// +optional
	Effects *Effects `json:"effects,omitempty"`
}

// TLSPassthroughRule allows opaque TLS by server name. It has no default
// port: a passthrough rule must say where it applies.
type TLSPassthroughRule struct {
	// Hosts the rule allows, as named by the TLS server name.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +listType=set
	Hosts []HostPattern `json:"hosts"`
	// Ports the Guest may dial.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +listType=set
	Ports []Port `json:"ports"`
}

// Route allows the requests whose method is one of Methods and whose path
// matches one of Paths. Paths are checked first: on a host with routes, a
// request path an upstream could read differently from the matcher (an
// encoded "/", "\", "." or ";", a dot segment, an empty segment other than
// one trailing slash, a byte outside RFC 3986 pchar such as non-ASCII) is
// denied, never normalised. The query string is not matched.
type Route struct {
	// Methods the route allows. HTTP methods are case-sensitive.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=7
	// +listType=set
	Methods []Method `json:"methods"`

	// Paths are path templates. Omitted (or null), the route allows any
	// path. Each segment is a literal, "*" (exactly one segment), or "**"
	// (one or more segments, last only). A template may end in "/" to match
	// that one trailing slash: "/v2/" matches "/v2/" only, and "*" and "**"
	// never match the empty segment it leaves. Literals may not contain "%".
	//
	// The pattern below is the whole template grammar (ate-gress v0.1.1), as
	// an OpenAPI pattern rather than CEL so that it costs nothing against the
	// CEL budget: "/"; or segments that are each "*" or a literal, optionally
	// followed by one trailing "/"; or such segments followed by a last "**".
	// A literal is pchar without "*" or "%", and is not "." or "..": it is
	// either three or more dots, or has a non-dot character. Nor is it empty,
	// ".", or ".." before its first ";", since servlet containers strip
	// ;path-parameters before resolving dot segments. No omitempty, as for
	// routes: an empty list is refused, not read as "any path".
	// +optional
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MaxLength=1024
	// +kubebuilder:validation:items:Pattern=`^(/|(/(([.]*[A-Za-z0-9_~!$&'()+,=:@-][A-Za-z0-9_~!$&'()+,=:@.-]*|[.][.][.]+)(;[A-Za-z0-9_~!$&'()+,;=:@.-]*)?|[*]))+/?|(/(([.]*[A-Za-z0-9_~!$&'()+,=:@-][A-Za-z0-9_~!$&'()+,=:@.-]*|[.][.][.]+)(;[A-Za-z0-9_~!$&'()+,;=:@.-]*)?|[*]))*/[*][*])$`
	// +listType=set
	Paths []string `json:"paths"`

	// CaseInsensitive matches the literal segments of Paths ASCII
	// case-insensitively, for upstreams such as GitHub whose account and
	// repository names are.
	// +optional
	CaseInsensitive bool `json:"caseInsensitive,omitempty"`
}

// Effects are what the gateway does to a request a rule allows, with a
// credential the Guest never sees. Exactly one kind is set (D92): a rule
// replaces headers, or re-signs AWS SigV4, or attaches a Sandbox Token for
// another Sandbox; never two of them, since re-signing covers the headers a
// replacement writes, and a sandboxToken request goes to another Sandbox,
// which must never receive a secret. Within replaceHeaders, entries with a
// credentialUri and entries with a sandboxJwt may be mixed: each replaces
// its own header.
//
// Every rule naming the same host pattern and port on a leg, across every
// policy selecting a Sandbox, must give the same effects, or all none:
// otherwise every policy involved is rejected and keeps denying its hosts
// (ADR 0004). The order of replaceHeaders entries does not matter.
// +kubebuilder:validation:ExactlyOneOf=replaceHeaders;resignAwsSigV4;sandboxToken
type Effects struct {
	// ReplaceHeaders replaces each named header, on requests that carry it,
	// with Prefix plus a credential: the secret a credentialUri names, or a
	// Sandbox Token minted for the calling Sandbox (sandboxJwt). The Guest
	// sends a Placeholder in the header, which is discarded unread; a
	// request without the header gets nothing for it, and no credential is
	// fetched. A request carrying one of the headers more than once is
	// refused. Never on TRACE or CONNECT.
	// +optional
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=8
	// +listType=atomic
	// +kubebuilder:validation:XValidation:rule="self.all(x, self.exists_one(y, y.header.lowerAscii() == x.header.lowerAscii()))",message="each header may be replaced by one entry only"
	ReplaceHeaders []ReplaceHeader `json:"replaceHeaders,omitempty"`
	// ResignAWSSigV4 re-signs the AWS Signature Version 4 requests the rule
	// allows, which the Guest signed with Placeholder keys, with real
	// credentials for the Sandbox (https rules only).
	// +optional
	ResignAWSSigV4 *ResignAWSSigV4 `json:"resignAwsSigV4,omitempty"`
	// SandboxToken attaches a Sandbox Token naming the calling Sandbox to
	// the requests the rule allows, for another Sandbox's port behind the
	// Ingress Gateway (https rules on ingress-domain hostnames only).
	// +optional
	SandboxToken *SandboxTokenEffect `json:"sandboxToken,omitempty"`
}

// ReplaceHeader replaces one request header with Prefix followed by a
// credential. Exactly one of CredentialURI and SandboxJWT is set.
// +kubebuilder:validation:ExactlyOneOf=credentialUri;sandboxJwt
type ReplaceHeader struct {
	// Header is the header to replace, an HTTP field name, matched without
	// regard to case. Headers that frame or route the request (Host,
	// Content-Length, Transfer-Encoding, Connection, Upgrade and the like)
	// and the gateway's own (x-request-id, boxe-*, x-envoy-*) are refused,
	// and so are the SigV4 headers X-Amz-Date, X-Amz-Security-Token and
	// X-Amz-Content-Sha256 (Authorization is allowed). boxe-sandbox-token
	// belongs to the sandboxToken effect (D52).
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^[!#$%&'*+.^_|~0-9A-Za-z-]+$`
	// +kubebuilder:validation:XValidation:rule="!(self.lowerAscii() in ['host', 'content-length', 'transfer-encoding', 'connection', 'keep-alive', 'proxy-connection', 'proxy-authorization', 'te', 'trailer', 'upgrade', 'expect', 'http2-settings', 'x-request-id', 'x-amz-date', 'x-amz-security-token', 'x-amz-content-sha256']) && !self.lowerAscii().startsWith('boxe-') && !self.lowerAscii().startsWith('x-envoy-')",message="this header frames or routes the request, or belongs to the gateway, and cannot carry a credential"
	Header string `json:"header"`
	// Prefix is written before the credential, for example "Bearer ".
	// Printable ASCII and spaces only, with no leading space.
	// +optional
	// +kubebuilder:validation:MaxLength=1024
	// +kubebuilder:validation:Pattern=`^([!-~][ -~]*)?$`
	Prefix string `json:"prefix,omitempty"`
	// CredentialURI names the credential: boxe-secret://<provider>/<path>
	// (D90). The host picks the Credential Provider registered under that
	// name in the install, and that provider decides, by its own policy,
	// whether the calling Sandbox may have it. For the bundled Kubernetes
	// provider: boxe-secret://k8s.boxe.dev/<namespace>/<secret>/<key>,
	// served only if an admin granted the Sandbox's namespace that
	// namespace and the Secret carries the label boxe.dev/credential:
	// "true". A URI naming no registered provider is refused (403).
	// +optional
	// +kubebuilder:validation:MaxLength=4096
	// +kubebuilder:validation:Pattern=`^boxe-secret://[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*(/([.]*[A-Za-z0-9_~!$&'()*+,;=:@-][A-Za-z0-9._~!$&'()*+,;=:@-]*|[.][.][.]+)){2,}$`
	CredentialURI string `json:"credentialUri,omitempty"`
	// SandboxJWT puts a Sandbox Token naming the calling Sandbox in the
	// header (D94), for any upstream that trusts the boxe issuer.
	// +optional
	SandboxJWT *SandboxJWT `json:"sandboxJwt,omitempty"`
}

// SandboxJWT is a Sandbox Token for an upstream: minted by boxe-identity for
// the calling Sandbox, its aud the one audience, its lifetime
// ExpirationSeconds. The gateway reuses a token until a third of its
// lifetime is left.
type SandboxJWT struct {
	// Audiences is the token's aud: exactly one value, the one the upstream
	// checks (boxe-identity mints a single-string aud). The install's
	// ingress audience (reserved for sandboxToken) and sts.amazonaws.com
	// (reserved for the aws provider's role exchange) are refused.
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=1
	// +listType=set
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=256
	// +kubebuilder:validation:items:Pattern=`^[!-~]+$`
	Audiences []string `json:"audiences"`
	// ExpirationSeconds is the token's lifetime, 300 to 3600, with no
	// default.
	// +required
	// +kubebuilder:validation:Minimum=300
	// +kubebuilder:validation:Maximum=3600
	ExpirationSeconds int64 `json:"expirationSeconds"`
}

// SandboxTokenEffect attaches, in header boxe-sandbox-token, a Sandbox
// Token naming the calling Sandbox, minted by boxe-identity for the
// audience, to every request the rule allows (never on TRACE or CONNECT).
// Any boxe-sandbox-token the Guest sends is removed first, on every
// request to every destination. The rule's hosts must all be hostnames of
// the install's ingress domain (<port>-<claim>.<namespace>.<domain>, or
// <port>-<name>.direct.<namespace>.<domain> for a Direct Sandbox; a
// wildcard covers one label, so "*.<namespace>.<domain>" never covers the
// direct form, which a rule must name explicitly), and every hostname of
// the ingress domain is reached only through such a rule. The gateway
// delivers these requests to the Ingress Gateway only, and limits how many
// new ingress hostnames a Sandbox opens.
type SandboxTokenEffect struct {
	// Audience is the token's aud. It must equal the install's ingress
	// audience (boxe-ingress unless the install changed it); any other
	// value makes the policy Invalid.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^[!-~]+$`
	Audience string `json:"audience"`
}

// ResignAWSSigV4 re-signs requests with AWS credentials the CredentialURI
// names (D93): boxe-secret://aws.boxe.dev/role/<role ARN> for an IAM role
// the Sandbox assumes with its Sandbox Token, or
// boxe-secret://k8s.boxe.dev/<namespace>/<secret> for fixed keys in a
// Secret (AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, for S3-compatible
// stores without STS; served under the grant table and label as any k8s
// credential).
//
// The region and service come from the credential scope of the Guest's own
// signature and must belong to the hostname: use regional hostnames such as
// bucket.s3.eu-west-1.amazonaws.com and set AWS_REGION in the Guest. The
// global S3 endpoint (s3.amazonaws.com) accepts only us-east-1. A host that
// is not an AWS endpoint (an S3-compatible store, a private DNS name) needs
// Endpoint. Requests the gateway cannot re-sign faithfully (SigV4A,
// chunk-signed uploads, presigned URLs, a raw "+" in the query) are refused
// with 400.
type ResignAWSSigV4 struct {
	// CredentialURI names the AWS credentials. For a role, the role's trust
	// policy decides which Sandboxes may assume it, by the token's sub (the
	// Sandbox's SPIFFE ID); the session name is the Sandbox's identity
	// name. The provider must serve FetchAWSCredentials.
	// +required
	// +kubebuilder:validation:MaxLength=4096
	// +kubebuilder:validation:Pattern=`^boxe-secret://[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*(/([.]*[A-Za-z0-9_~!$&'()*+,;=:@-][A-Za-z0-9._~!$&'()*+,;=:@-]*|[.][.][.]+)){2,}$`
	CredentialURI string `json:"credentialUri"`
	// Endpoint is the credential scope expected at a host that is not an
	// AWS endpoint. When set, the Guest's scope must equal it exactly and
	// the hostname is not checked against AWS's endpoint names.
	// +optional
	Endpoint *AWSEndpoint `json:"endpoint,omitempty"`
}

// AWSEndpoint is a SigV4 credential scope's region and service.
type AWSEndpoint struct {
	// Region, for example us-east-1.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[a-z0-9-]+$`
	Region string `json:"region"`
	// Service is the signing name, for example s3.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[a-z0-9-]+$`
	Service string `json:"service"`
}

// Method is an HTTP request method a route allows.
// +kubebuilder:validation:Enum=GET;HEAD;POST;PUT;PATCH;DELETE;OPTIONS
type Method string

// HostPattern is an exact DNS name, "*.name" (any one leftmost label, so
// "*.example.com" matches "api.example.com" but neither "example.com" nor
// "a.b.example.com"), or "*" (every name and every IP address). Names are
// lowercase DNS-1123 subdomains with no trailing dot whose last label is not
// all digits; IP literals, ports and URLs are rejected.
// +kubebuilder:validation:MinLength=1
// +kubebuilder:validation:MaxLength=253
// +kubebuilder:validation:Pattern=`^(\*|(\*\.)?[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?(\.[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)*)$`
// +kubebuilder:validation:XValidation:rule="self == '*' || !self.matches('(^|[.])[0-9]+$')",message="the last label of a host must not be all digits; IP literals are not hosts"
type HostPattern string

// Port is a TCP port number.
// +kubebuilder:validation:Minimum=1
// +kubebuilder:validation:Maximum=65535
type Port int32

// EgressPolicyStatus is written by the policy controller (P2.5).
type EgressPolicyStatus struct {
	// ObservedGeneration is the generation the conditions describe.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Conditions holds the Accepted condition.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// ConditionAccepted is True when the policy is in force for every Sandbox it
// selects, and False when it was rejected for at least one of them. A
// rejected policy allows nothing and keeps denying its hosts.
const ConditionAccepted = "Accepted"

// Reasons for the Accepted condition.
const (
	// ReasonAccepted: the policy is valid and conflicts with no other.
	ReasonAccepted = "Accepted"
	// ReasonConflict: a rule names the same host and port as a rule of
	// another policy selecting the same Sandbox, with a different verdict
	// (https versus tlsPassthrough) or different effects.
	ReasonConflict = "Conflict"
	// ReasonInvalid: the policy holds something the engine cannot compile,
	// such as a host pattern the schema should have refused.
	ReasonInvalid = "Invalid"
)

// EgressPolicyList is a list of EgressPolicy.
//
// +kubebuilder:object:root=true
type EgressPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []EgressPolicy `json:"items"`
}
