// Package policyschema is the LIST gate of the CRD skew guard
// (docs/dev/architecture.md section 7, decision D80): an EgressPolicy LIST is
// trusted only when it is one unpaged response whose schema sentinel
// (v1alpha1.SchemaSentinel) has every widening field intact. One unpaged
// response comes from one decoder, so an intact sentinel shows that the
// response was not decoded, and pruned, under an older schema.
//
// Watch (watch.go) is the whole guard over one policy kind: the CRD watched
// by name, a policy watch per CRD generation, every LIST through the gate and
// the cached sentinel held intact. boxe-egress (and through it
// boxe-controller) watches EgressPolicies through Egress; boxe-controller
// (P5.6) and boxe-ingress (P5.7) watch IngressPolicies through Ingress, whose
// sentinel sets every IngressPolicy field. It is a package of its own so
// that every component that caches policies, such as boxe-node's DNS relay,
// gates its LISTs the same way, from one copy of the trust logic.
package policyschema

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

// ErrUntrusted marks every error that says a policy cache is readable but
// not shown to be decoded under the CRD's current schema (P5.7): a LIST the
// gate refused, a cached sentinel that is not intact, a watch opened under
// an older CRD generation, a CRD that is gone. Both sentinel errors are
// ErrUntrusted. It is not set for a cache that is merely not synced or whose
// watch fails for another reason.
var ErrUntrusted = errors.New("policy schema untrusted")

// untrusted is an error that is also ErrUntrusted.
type untrusted struct{ msg string }

func (e *untrusted) Error() string        { return e.msg }
func (e *untrusted) Is(target error) bool { return target == ErrUntrusted }

// ErrSentinel marks every refusal of the EgressPolicy sentinel check: the
// sentinel is missing, or a widening field in it is absent or altered. It is
// ErrUntrusted.
var ErrSentinel error = &untrusted{"EgressPolicy schema sentinel missing or pruned"}

// ErrIngressSentinel marks every refusal of the IngressPolicy sentinel
// check (P5.6). It is ErrUntrusted.
var ErrIngressSentinel error = &untrusted{"IngressPolicy schema sentinel missing or pruned"}

// Schema is one kind's schema sentinel: where it lives, the fields its
// check holds intact, and the error that marks a refusal.
type Schema struct {
	// Kind names the policy kind in errors.
	Kind            string
	Namespace, Name string
	// Fields are the fields CheckSentinel holds intact, in the path syntax
	// of v1alpha1.WideningFields.
	Fields func() []string
	// CanaryNodes are the preserved object nodes where the sentinel sets
	// the schema canary (v1alpha1.SchemaCanaryField, D82), in the same
	// syntax. CheckSentinel holds each canary intact: a pruned one shows
	// that the LIST was decoded by an API server that prunes there.
	CanaryNodes func() []string
	// Err marks every refusal.
	Err error

	object func() any
	once   sync.Once
	want   map[string]any
}

// Egress is the EgressPolicy schema sentinel (D80): the widening fields.
var Egress = &Schema{
	Kind: "EgressPolicy", Namespace: v1alpha1.SchemaSentinelNamespace, Name: v1alpha1.SchemaSentinelName,
	Fields: func() []string { return v1alpha1.WideningFields }, Err: ErrSentinel,
	CanaryNodes: func() []string { return v1alpha1.SchemaCanaryNodes },
	object:      func() any { return v1alpha1.SchemaSentinel() },
}

// Ingress is the IngressPolicy schema sentinel (P5.6): every field of the
// spec, so that boxe-controller writes IngressPolicy status only from a LIST
// decoded under a schema that knows them all.
var Ingress = &Schema{
	Kind: "IngressPolicy", Namespace: v1alpha1.IngressSchemaSentinelNamespace, Name: v1alpha1.IngressSchemaSentinelName,
	Fields: func() []string { return v1alpha1.IngressSentinelFields }, Err: ErrIngressSentinel,
	CanaryNodes: func() []string { return v1alpha1.IngressSchemaCanaryNodes },
	object:      func() any { return v1alpha1.IngressSchemaSentinel() },
}

func (s *Schema) wanted() map[string]any {
	s.once.Do(func() {
		obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(s.object())
		if err != nil {
			panic(err)
		}
		want := normalize(obj).(map[string]any)
		for _, n := range s.CanaryNodes() {
			nodes := eachNode(want, parseField(n))
			if len(nodes) == 0 {
				panic(fmt.Sprintf("%s sentinel: no canary node %s", s.Kind, n))
			}
			for _, m := range nodes {
				m[v1alpha1.SchemaCanaryField] = v1alpha1.SchemaCanaryValue
			}
		}
		s.want = want
	})
	return s.want
}

// canaryFields are the canaries as fields, one per canary node.
func (s *Schema) canaryFields() []string {
	var out []string
	for _, n := range s.CanaryNodes() {
		out = append(out, n+"."+v1alpha1.SchemaCanaryField)
	}
	return out
}

// eachNode is every object at node (v1alpha1.WideningFields syntax, a
// trailing "[]" meaning each item of the list) in v.
func eachNode(v any, segs []segment) []map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	if len(segs) == 0 {
		return []map[string]any{m}
	}
	s := segs[0]
	c, ok := m[s.key]
	if !ok {
		return nil
	}
	if !s.list {
		return eachNode(c, segs[1:])
	}
	items, _ := c.([]any)
	var out []map[string]any
	for _, it := range items {
		out = append(out, eachNode(it, segs[1:])...)
	}
	return out
}

// IsSentinel says whether namespace/name is the EgressPolicy schema
// sentinel, which is never a policy.
func IsSentinel(namespace, name string) bool { return Egress.IsSentinel(namespace, name) }

// Sentinel is v1alpha1.SchemaSentinel as an unstructured object, a fresh
// copy.
func Sentinel() *unstructured.Unstructured { return Egress.Sentinel() }

// CheckSentinel is Egress.CheckSentinel.
func CheckSentinel(u *unstructured.Unstructured) error { return Egress.CheckSentinel(u) }

// CheckList is Egress.CheckList.
func CheckList(obj runtime.Object) error { return Egress.CheckList(obj) }

// ListWatch is Egress.ListWatch.
func ListWatch(lw cache.ListerWatcherWithContext, onReject func(*unstructured.UnstructuredList, error), onAccept func()) cache.ListerWatcherWithContext {
	return Egress.ListWatch(lw, onReject, onAccept)
}

// IsSentinel says whether namespace/name is this schema's sentinel.
func (s *Schema) IsSentinel(namespace, name string) bool {
	return namespace == s.Namespace && name == s.Name
}

// Sentinel is the sentinel as an unstructured object, a fresh copy.
func (s *Schema) Sentinel() *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: runtime.DeepCopyJSON(s.wanted())}
}

// CheckSentinel checks the sentinel as served (nil when it is missing):
// every field of s.Fields, and every canary (s.CanaryNodes), must be present
// where the sentinel sets it, holding at least what it sets there. What a newer sentinel adds is not
// checked, so an older component under a newer sentinel still trusts it.
func (s *Schema) CheckSentinel(u *unstructured.Unstructured) error {
	if u == nil {
		return fmt.Errorf("%w: %s/%s not found", s.Err, s.Namespace, s.Name)
	}
	got := normalize(u.Object)
	var bad []string
	for _, f := range append(append([]string(nil), s.Fields()...), s.canaryFields()...) {
		found := false
		for _, at := range instances(s.wanted(), parseField(f), nil) {
			found = true
			v, ok := lookup(got, at.path)
			if !ok {
				bad = append(bad, formatPath(at.path)+" absent")
			} else if !contains(v, at.value) {
				bad = append(bad, formatPath(at.path)+" altered")
			}
		}
		if !found {
			// The sentinel does not set it: a build bug (TestSchemaRevision,
			// TestIngressSentinelFields), which must not pass silently.
			bad = append(bad, f+" not set in this build's sentinel")
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("%w: %s", s.Err, strings.Join(bad, ", "))
	}
	return nil
}

// CheckList checks one LIST response: unpaged, and holding an intact
// sentinel.
func (s *Schema) CheckList(obj runtime.Object) error {
	l, ok := obj.(*unstructured.UnstructuredList)
	if !ok {
		return fmt.Errorf("%w: unexpected %T for an %s LIST", s.Err, obj, s.Kind)
	}
	if l.GetContinue() != "" {
		return fmt.Errorf("%w: the LIST was paged", s.Err)
	}
	var found *unstructured.Unstructured
	for i := range l.Items {
		if s.IsSentinel(l.Items[i].GetNamespace(), l.Items[i].GetName()) {
			found = &l.Items[i]
		}
	}
	return s.CheckSentinel(found)
}

// ListWatch gates lw's LISTs: each is one unpaged request (Limit and
// Continue are cleared), and a response that fails CheckList is an error, so
// nothing of it enters a cache and the reflector lists again with its
// backoff. That holds for the initial LIST, the LIST of a new watch, and a
// relist after the watch expires (410). onReject, if not nil, gets each
// refused response (nil if it was not a list), and onAccept is called for
// each trusted one.
//
// The result does not support WatchList (a LIST streamed as watch events,
// client-go's WatchListClient): such a LIST is not one response, so it is
// never served through this gate.
func (s *Schema) ListWatch(lw cache.ListerWatcherWithContext, onReject func(*unstructured.UnstructuredList, error), onAccept func()) cache.ListerWatcherWithContext {
	return &gated{s: s, lw: lw, onReject: onReject, onAccept: onAccept}
}

type gated struct {
	s        *Schema
	lw       cache.ListerWatcherWithContext
	onReject func(*unstructured.UnstructuredList, error)
	onAccept func()
}

func (g *gated) ListWithContext(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
	o.Limit, o.Continue = 0, ""
	obj, err := g.lw.ListWithContext(ctx, o)
	if err != nil {
		return nil, err
	}
	if err := g.s.CheckList(obj); err != nil {
		if g.onReject != nil {
			l, _ := obj.(*unstructured.UnstructuredList)
			g.onReject(l, err)
		}
		return nil, err
	}
	if g.onAccept != nil {
		g.onAccept()
	}
	return obj, nil
}

func (g *gated) WatchWithContext(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
	if o.SendInitialEvents != nil && *o.SendInitialEvents {
		return nil, fmt.Errorf("%w: a streamed LIST cannot be gated", g.s.Err)
	}
	return g.lw.WatchWithContext(ctx, o)
}

// IsWatchListSemanticsUnSupported tells client-go's reflector not to use
// WatchList (k8s.io/client-go/util/watchlist).
func (g *gated) IsWatchListSemanticsUnSupported() bool { return true }

// PruneField deletes field (v1alpha1.WideningFields syntax) wherever it is
// in obj, as an API server whose schema lacks it does. For tests.
func PruneField(obj map[string]any, field string) {
	var walk func(v any, segs []segment)
	walk = func(v any, segs []segment) {
		m, ok := v.(map[string]any)
		if !ok {
			return
		}
		s := segs[0]
		switch {
		case len(segs) == 1:
			delete(m, s.key)
		case !s.list:
			walk(m[s.key], segs[1:])
		default:
			items, _ := m[s.key].([]any)
			for _, it := range items {
				walk(it, segs[1:])
			}
		}
	}
	walk(obj, parseField(field))
}

type segment struct {
	key  string
	list bool
}

func parseField(f string) []segment {
	var out []segment
	for _, p := range strings.Split(f, ".") {
		out = append(out, segment{key: strings.TrimSuffix(p, "[]"), list: strings.HasSuffix(p, "[]")})
	}
	return out
}

// instance is a field at one concrete path of map keys (string) and list
// indexes (int).
type instance struct {
	path  []any
	value any
}

func instances(v any, segs []segment, at []any) []instance {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	s := segs[0]
	c, ok := m[s.key]
	if !ok {
		return nil
	}
	here := append(append([]any(nil), at...), s.key)
	if len(segs) == 1 {
		return []instance{{path: here, value: c}}
	}
	if !s.list {
		return instances(c, segs[1:], here)
	}
	items, _ := c.([]any)
	var out []instance
	for i, it := range items {
		out = append(out, instances(it, segs[1:], append(append([]any(nil), here...), i))...)
	}
	return out
}

func lookup(v any, path []any) (any, bool) {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				return nil, false
			}
			if v, ok = m[k]; !ok {
				return nil, false
			}
		case int:
			l, ok := v.([]any)
			if !ok || k >= len(l) {
				return nil, false
			}
			v = l[k]
		}
	}
	return v, true
}

func formatPath(path []any) string {
	var b strings.Builder
	for _, p := range path {
		switch k := p.(type) {
		case string:
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(k)
		case int:
			fmt.Fprintf(&b, "[%d]", k)
		}
	}
	return b.String()
}

// contains says whether got holds at least want: every key of a map, every
// item of a list (same length, item by item), every scalar equal.
func contains(got, want any) bool {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return false
		}
		for k, wv := range w {
			gv, ok := g[k]
			if !ok || !contains(gv, wv) {
				return false
			}
		}
		return true
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			return false
		}
		for i := range w {
			if !contains(g[i], w[i]) {
				return false
			}
		}
		return true
	default:
		return reflect.DeepEqual(got, want)
	}
}

// normalize is v through JSON, so numbers compare alike whatever decoded
// them.
func normalize(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out any
	if json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}
