package sigv4

import (
	"net"
	"regexp"
	"slices"
	"strings"
)

// Endpoint names the credential scope expected at a custom endpoint, one
// whose hostname is not a standard AWS endpoint (an S3-compatible store, a
// simulator, a private DNS name for a VPC endpoint). When the caller passes
// one, the Guest's scope must equal it exactly and the hostname is not
// inspected; the route rule that matched the hostname is the authority.
type Endpoint struct {
	Region  string
	Service string
}

// partition is a DNS suffix under which AWS serves regional endpoints.
type partition struct {
	suffix    string
	china     bool // regions cn-*
	dualStack bool // the suffix is itself the dual-stack form (no "dualstack" label)
}

var partitions = []partition{
	{suffix: "amazonaws.com.cn", china: true},
	{suffix: "api.amazonwebservices.com.cn", china: true, dualStack: true},
	{suffix: "amazonaws.com"},
	{suffix: "api.aws", dualStack: true},
}

// regionPattern matches commercial, China and GovCloud region names. The
// isolated partitions (us-iso-*, us-isob-*, eu-isoe-*, us-isof-*) use their
// own DNS suffixes and are only reachable through Options.Endpoint.
var regionPattern = regexp.MustCompile(`^[a-z]{2}(-gov)?-[a-z]+-[0-9]+$`)

// globalEndpoints are hostnames under amazonaws.com that carry no region
// label, with the one scope each accepts. A leading "*." stands for one or
// more labels (an S3 bucket name).
//
// The legacy global S3 endpoint (s3.amazonaws.com and bucket.s3.amazonaws.com)
// accepts only a us-east-1 scope (decision D10), although AWS also accepts the
// bucket's own region there: this keeps "the hostname fixes the region" true
// for every recognised host. A bucket elsewhere is reached at its regional
// endpoint, which the SDKs retry against after AWS's redirect.
var globalEndpoints = map[string]Endpoint{
	"sts":             {Region: "us-east-1", Service: "sts"},
	"iam":             {Region: "us-east-1", Service: "iam"},
	"iam-fips":        {Region: "us-east-1", Service: "iam"},
	"route53":         {Region: "us-east-1", Service: "route53"},
	"cloudfront":      {Region: "us-east-1", Service: "cloudfront"},
	"organizations":   {Region: "us-east-1", Service: "organizations"},
	"s3":              {Region: "us-east-1", Service: "s3"},
	"*.s3":            {Region: "us-east-1", Service: "s3"},
	"s3-external-1":   {Region: "us-east-1", Service: "s3"},
	"*.s3-external-1": {Region: "us-east-1", Service: "s3"},
}

// endpointPrefixes lists, per signing name, the labels allowed between the
// start of the hostname and its region, for services where they are not
// just the signing name itself. "*" stands for one or more labels, "?" for
// exactly one. A service not listed here accepts only its signing name.
// FIPS (a "-fips" suffix on the last label) and dual-stack forms are derived
// from these and need no entry.
var endpointPrefixes = map[string][]string{
	"s3": {
		"s3", "*.s3", // path-style and virtual-hosted
		"*.s3-accesspoint",
		"s3-control", "?.s3-control",
		"*.s3-object-lambda",
	},
	"execute-api": {"?.execute-api"},
	"es":          {"es", "?.es"},
	"aoss":        {"aoss", "?.aoss"},
	"ses":         {"email"},
	"bedrock":     {"bedrock", "bedrock-runtime", "bedrock-agent", "bedrock-agent-runtime"},
	"sagemaker":   {"api.sagemaker", "runtime.sagemaker"},
	"dynamodb":    {"dynamodb", "streams.dynamodb"},
	"lex":         {"runtime.lex", "models.lex", "runtime-v2-lex", "models-v2-lex"},
	"ecr":         {"api.ecr"},
	"iotdata":     {"data-ats.iot", "data.iot"},
	"aps":         {"aps", "aps-workspaces"},
	"appconfig":   {"appconfig", "appconfigdata"},
}

// aliasPrefixes are the endpoint prefixes in endpointPrefixes that belong to
// a different signing name (email for ses, for example). A scope that names
// one of them as its service is refused.
var aliasPrefixes = func() map[string]bool {
	m := map[string]bool{}
	for svc, ps := range endpointPrefixes {
		for _, p := range ps {
			p = strings.TrimPrefix(strings.TrimPrefix(p, "*."), "?.")
			if p != svc {
				m[p] = true
			}
		}
	}
	return m
}()

// CheckHost reports whether a request to host may carry a signature with
// scope's region and service. host is the :authority (a port is ignored).
// It returns an error wrapping ErrHostMismatch when it may not, including
// for hostnames that are not recognised AWS endpoints.
func CheckHost(host string, scope Scope) error {
	h := strings.TrimSuffix(strings.ToLower(stripPort(host)), ".")
	if h == "" {
		return errorf(ErrHostMismatch, "empty host")
	}
	var part *partition
	var rest string
	for i := range partitions {
		p := &partitions[i]
		if r, ok := strings.CutSuffix(h, "."+p.suffix); ok && r != "" {
			part, rest = p, r
			break
		}
	}
	if part == nil {
		return errorf(ErrHostMismatch, "host %s is not an AWS endpoint; name its scope in the rule to use it", truncate(h, 253))
	}
	labels := strings.Split(rest, ".")
	if slices.Contains(labels, "") {
		return errorf(ErrHostMismatch, "host %s has an empty label", truncate(h, 253))
	}

	// Global endpoints: no region label.
	if part.suffix == "amazonaws.com" {
		want, ok := globalEndpoints[rest]
		if !ok && len(labels) > 1 {
			want, ok = globalEndpoints["*."+labels[len(labels)-1]]
		}
		if ok {
			if scope.Region != want.Region || scope.Service != want.Service {
				return errorf(ErrHostMismatch, "global endpoint %s takes scope %s/%s, not %s/%s",
					truncate(h, 253), want.Region, want.Service, scope.Region, scope.Service)
			}
			return nil
		}
	}

	if !regionPattern.MatchString(scope.Region) || strings.Contains(scope.Region, "-iso") {
		return errorf(ErrHostMismatch, "region %s is not served under %s", scope.Region, part.suffix)
	}
	if part.china != strings.HasPrefix(scope.Region, "cn-") {
		return errorf(ErrHostMismatch, "region %s is not served under %s", scope.Region, part.suffix)
	}

	// VPC interface endpoints: <vpce-id>.<prefix>.<region>.vpce.amazonaws.com,
	// with optional leading labels for S3 (bucket, accesspoint, control).
	vpce := false
	if part.suffix == "amazonaws.com" && labels[len(labels)-1] == "vpce" {
		vpce = true
		labels = labels[:len(labels)-1]
	}

	// Region label, or S3's legacy s3-<region> form.
	n := len(labels)
	switch {
	case n >= 2 && labels[n-1] == scope.Region:
		labels = labels[:n-1]
	case !vpce && n >= 1 && labels[n-1] == "s3-"+scope.Region && scope.Service == "s3":
		labels[n-1] = "s3"
	default:
		return errorf(ErrHostMismatch, "host %s is not an endpoint in region %s", truncate(h, 253), scope.Region)
	}

	// Dual-stack label.
	n = len(labels)
	if !part.dualStack && !vpce && n >= 2 && labels[n-1] == "dualstack" {
		labels = labels[:n-1]
	}

	// FIPS suffix on the endpoint prefix.
	n = len(labels)
	if n == 0 {
		return errorf(ErrHostMismatch, "host %s has no service label", truncate(h, 253))
	}
	if p, ok := strings.CutSuffix(labels[n-1], "-fips"); ok && p != "" {
		labels[n-1] = p
	}

	if vpce {
		// Drop the vpce-<id> label that precedes the endpoint prefix.
		i := len(labels) - 2
		if i < 0 || !strings.HasPrefix(labels[i], "vpce-") {
			return errorf(ErrHostMismatch, "VPC endpoint host %s has no vpce- label", truncate(h, 253))
		}
		labels = append(labels[:i], labels[i+1:]...)
	}

	patterns, ok := endpointPrefixes[scope.Service]
	if !ok {
		if aliasPrefixes[scope.Service] {
			return errorf(ErrHostMismatch, "%s is the endpoint prefix of another signing name", scope.Service)
		}
		patterns = []string{scope.Service}
	}
	for _, p := range patterns {
		if matchLabels(strings.Split(p, "."), labels) {
			return nil
		}
	}
	return errorf(ErrHostMismatch, "host %s does not serve service %s", truncate(h, 253), scope.Service)
}

// matchLabels matches host labels against a pattern whose first element may
// be "*" (one or more labels) or "?" (exactly one label).
func matchLabels(pattern, labels []string) bool {
	if len(pattern) > 0 && pattern[0] == "*" {
		tail := pattern[1:]
		return len(labels) > len(tail) && slices.Equal(labels[len(labels)-len(tail):], tail)
	}
	if len(pattern) != len(labels) {
		return false
	}
	for i := range pattern {
		if pattern[i] != "?" && pattern[i] != labels[i] {
			return false
		}
	}
	return true
}

func stripPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}
