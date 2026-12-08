//go:build linux

package podnet

import (
	"slices"
	"testing"
)

func TestPresentLinks(t *testing.T) {
	got, err := PresentLinks([]string{"lo", "boxe-no-such-link"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"lo"}) {
		t.Fatalf("got %v, want [lo]", got)
	}
}
