package delivery

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
)

// Request headers that name the target Sandbox
// (docs/dev/contracts/ingress-delivery.md). HTTP/2 carries them lower-case.
const (
	HeaderNamespace  = "boxe-sandbox-namespace"
	HeaderName       = "boxe-sandbox-name"
	HeaderSandboxUID = "boxe-sandbox-uid"
	// HeaderDenyReason is set on every refusal.
	HeaderDenyReason = "boxe-deny-reason"
	// HeaderDeliveryID is set on every response: the delivery_id of the
	// decision event.
	HeaderDeliveryID = "boxe-delivery-id"
)

// Target is the Sandbox port a delivery request names. Every field comes from
// the Ingress Gateway and is checked against this node's live objects before
// anything is dialed.
type Target struct {
	Namespace   string
	SandboxName string
	SandboxUID  types.UID
	PodUID      types.UID
	Port        uint16
}

// uidRE is the canonical form of a Kubernetes UID: a lower-case UUID.
var uidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// parseRequest checks the request's shape (contract step 2). It returns what
// it could read even when it fails, for the event's target object.
func parseRequest(r *http.Request) (Target, bool) {
	var t Target
	ok := true
	if r.Method != http.MethodConnect || r.ProtoMajor != 2 || r.Header.Get(":protocol") != "" ||
		r.URL == nil || r.URL.Path != "" || r.URL.Scheme != "" {
		ok = false
	}
	host, portStr, found := strings.Cut(r.Host, ":")
	if !found || !uidRE.MatchString(host) {
		ok = false
	} else {
		t.PodUID = types.UID(host)
	}
	if p, err := strconv.ParseUint(portStr, 10, 16); err == nil && p > 0 && strconv.FormatUint(p, 10) == portStr {
		t.Port = uint16(p)
	} else {
		ok = false
	}
	one := func(name string) (string, bool) {
		v := r.Header.Values(name)
		if len(v) != 1 || v[0] == "" {
			return "", false
		}
		return v[0], true
	}
	if v, good := one(HeaderNamespace); good && len(validation.IsDNS1123Label(v)) == 0 {
		t.Namespace = v
	} else {
		ok = false
	}
	if v, good := one(HeaderName); good && len(validation.IsDNS1123Subdomain(v)) == 0 {
		t.SandboxName = v
	} else {
		ok = false
	}
	if v, good := one(HeaderSandboxUID); good && uidRE.MatchString(v) {
		t.SandboxUID = types.UID(v)
	} else {
		ok = false
	}
	return t, ok
}
