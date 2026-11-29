// Package policyschema is the LIST gate of the CRD skew guard
// (docs/architecture.md section 5, decision D80): an EgressPolicy LIST is
// trusted only when it is one unpaged response whose schema sentinel
// (v1alpha1.SchemaSentinel) has every widening field intact. One unpaged
// response comes from one decoder, so an intact sentinel shows that the
// response was not decoded, and pruned, under an older schema.
//
// boxe-egress (and through it boxe-controller) watches EgressPolicies
// through ListWatch. It is a package of its own so that every component that
// caches EgressPolicies, such as boxe-node's DNS relay, gates its LISTs the
// same way.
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

// ErrSentinel marks every refusal of the sentinel check: the sentinel is
// missing, or a widening field in it is absent or altered.
var ErrSentinel = errors.New("EgressPolicy schema sentinel missing or pruned")

// IsSentinel says whether namespace/name is the schema sentinel, which is
// never a policy.
func IsSentinel(namespace, name string) bool {
	return namespace == v1alpha1.SchemaSentinelNamespace && name == v1alpha1.SchemaSentinelName
}

var want = sync.OnceValue(func() map[string]any {
	obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(v1alpha1.SchemaSentinel())
	if err != nil {
		panic(err)
	}
	return normalize(obj).(map[string]any)
})

// Sentinel is v1alpha1.SchemaSentinel as an unstructured object, a fresh
// copy.
func Sentinel() *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: runtime.DeepCopyJSON(want())}
}

// CheckSentinel checks the sentinel as served (nil when it is missing):
// every widening field this build knows must be present where
// v1alpha1.SchemaSentinel sets it, holding at least what it sets there.
// What a newer sentinel adds is not checked, so an older gateway under a
// newer sentinel still trusts it.
func CheckSentinel(u *unstructured.Unstructured) error {
	if u == nil {
		return fmt.Errorf("%w: %s/%s not found", ErrSentinel, v1alpha1.SchemaSentinelNamespace, v1alpha1.SchemaSentinelName)
	}
	got := normalize(u.Object)
	var bad []string
	for _, f := range v1alpha1.WideningFields {
		found := false
		for _, at := range instances(want(), parseField(f), nil) {
			found = true
			v, ok := lookup(got, at.path)
			if !ok {
				bad = append(bad, formatPath(at.path)+" absent")
			} else if !contains(v, at.value) {
				bad = append(bad, formatPath(at.path)+" altered")
			}
		}
		if !found {
			// v1alpha1.SchemaSentinel does not set it: a build bug
			// (TestSchemaRevision), which must not pass silently.
			bad = append(bad, f+" not set in this build's sentinel")
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("%w: %s", ErrSentinel, strings.Join(bad, ", "))
	}
	return nil
}

// CheckList checks one LIST response: unpaged, and holding an intact
// sentinel.
func CheckList(obj runtime.Object) error {
	l, ok := obj.(*unstructured.UnstructuredList)
	if !ok {
		return fmt.Errorf("%w: unexpected %T for an EgressPolicy LIST", ErrSentinel, obj)
	}
	if l.GetContinue() != "" {
		return fmt.Errorf("%w: the LIST was paged", ErrSentinel)
	}
	var s *unstructured.Unstructured
	for i := range l.Items {
		if IsSentinel(l.Items[i].GetNamespace(), l.Items[i].GetName()) {
			s = &l.Items[i]
		}
	}
	return CheckSentinel(s)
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
func ListWatch(lw cache.ListerWatcherWithContext, onReject func(*unstructured.UnstructuredList, error), onAccept func()) cache.ListerWatcherWithContext {
	return &gated{lw: lw, onReject: onReject, onAccept: onAccept}
}

type gated struct {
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
	if err := CheckList(obj); err != nil {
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
		return nil, fmt.Errorf("%w: a streamed LIST cannot be gated", ErrSentinel)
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
