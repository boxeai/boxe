package lint

import (
	"fmt"
	"slices"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// Overlap works out whether two label selectors can select the same Sandbox,
// without a Sandbox in hand, and returns the labels of one that both select.
//
// Label keys are independent, so two selectors overlap unless some key's
// requirements, taken from both, are mutually exclusive: the key can
// neither be absent (an In or Exists requires it) nor carry a value (a
// DoesNotExist forbids it, or no value is in every In set and outside every
// NotIn set). The witness is then checked with the selectors' compiled
// form, so the answer is the one Kubernetes would give; an error means a
// selector does not parse, and such a policy selects nothing.
func Overlap(a, b *metav1.LabelSelector) (map[string]string, bool, error) {
	sa, err := metav1.LabelSelectorAsSelector(a)
	if err != nil {
		return nil, false, err
	}
	sb, err := metav1.LabelSelectorAsSelector(b)
	if err != nil {
		return nil, false, err
	}
	type reqs struct {
		in        [][]string
		notIn     []string
		exists    bool
		notExists bool
	}
	byKey := map[string]*reqs{}
	var keys []string
	add := func(s *metav1.LabelSelector) {
		get := func(k string) *reqs {
			r, ok := byKey[k]
			if !ok {
				r = &reqs{}
				byKey[k] = r
				keys = append(keys, k)
			}
			return r
		}
		for k, v := range s.MatchLabels {
			get(k).in = append(get(k).in, []string{v})
		}
		for _, e := range s.MatchExpressions {
			r := get(e.Key)
			switch e.Operator {
			case metav1.LabelSelectorOpIn:
				r.in = append(r.in, e.Values)
			case metav1.LabelSelectorOpNotIn:
				r.notIn = append(r.notIn, e.Values...)
			case metav1.LabelSelectorOpExists:
				r.exists = true
			case metav1.LabelSelectorOpDoesNotExist:
				r.notExists = true
			}
		}
	}
	add(a)
	add(b)
	slices.Sort(keys)
	witness := map[string]string{}
	for _, k := range keys {
		r := byKey[k]
		if len(r.in) == 0 && !r.exists {
			continue // absent satisfies NotIn and DoesNotExist
		}
		if r.notExists {
			return nil, false, nil // required and forbidden
		}
		v, ok := commonValue(r.in, r.notIn)
		if !ok {
			return nil, false, nil
		}
		witness[k] = v
	}
	set := labels.Set(witness)
	if !sa.Matches(set) || !sb.Matches(set) {
		// The reasoning above and Kubernetes disagree: fail towards
		// reporting, never towards silence.
		return nil, false, fmt.Errorf("selectors %s and %s: internal error: witness %v not selected by both", sa, sb, witness)
	}
	return witness, true, nil
}

// commonValue is a label value in every set of in and in none of notIn. With
// no In set any value will do; one outside notIn is generated.
func commonValue(in [][]string, notIn []string) (string, bool) {
	if len(in) == 0 {
		for i := 0; ; i++ {
			v := "x"
			if i > 0 {
				v = fmt.Sprintf("x%d", i)
			}
			if !slices.Contains(notIn, v) {
				return v, true
			}
		}
	}
	cands := slices.Clone(in[0])
	slices.Sort(cands)
	for _, v := range cands {
		ok := !slices.Contains(notIn, v)
		for _, set := range in[1:] {
			ok = ok && slices.Contains(set, v)
		}
		if ok {
			return v, true
		}
	}
	return "", false
}

// FormatLabels prints a label set as {k=v, ...}, sorted, or {} for none.
func FormatLabels(l map[string]string) string {
	if len(l) == 0 {
		return "{}"
	}
	return "{" + labels.Set(l).String() + "}"
}
