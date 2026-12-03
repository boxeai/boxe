//go:build e2e

package e2e

import (
	"strings"
	"sync"
	"testing"
	"time"
)

// The CRD revision guard (D82, deploy/charts/boxe/templates/boxe-crd-guard.yaml) refuses
// lowering the EgressPolicy CRD's schema revision. The skew suites simulate
// exactly that, as a cluster admin who removes the guard would: they
// suspend it for their downgrade windows and re-apply it after.

const crdGuardName = "boxe-crd-revision"

var crdGuardFile = sync.OnceValue(func() string { return installManifest("boxe-crd-guard.yaml") })

// crdGuardRefuses says whether the guard refuses lowering the revision now:
// a server-side dry run, which runs admission and stores nothing. Revision
// 0 is lower than any the CRD carries, a downgraded one included.
func crdGuardRefuses() (bool, string) {
	out, err := dlTry("annotate", "crd", "egresspolicies.boxe.samueltorres.github.io", "--overwrite", "--dry-run=server",
		"boxe.samueltorres.github.io/schema-revision=0")
	return err != nil && strings.Contains(out, crdGuardName), strings.TrimSpace(out)
}

// requireCRDGuard fails the test unless the guard is installed and in force.
func requireCRDGuard(t *testing.T) {
	t.Helper()
	dlEventually(t, time.Minute, "the CRD revision guard refuses a downgrade", crdGuardRefuses)
}

// suspendCRDGuard removes the guard's binding until the returned resume is
// called (it is also a cleanup of t): the API server then lets the CRD be
// downgraded.
func suspendCRDGuard(t *testing.T) (resume func()) {
	t.Helper()
	dlKubectl(t, "delete", "validatingadmissionpolicybinding", crdGuardName, "--ignore-not-found")
	dlEventually(t, time.Minute, "the CRD revision guard suspended", func() (bool, string) {
		refused, out := crdGuardRefuses()
		return !refused, out
	})
	done := false
	resume = func() {
		if done {
			return
		}
		done = true
		if out, err := dlTry("apply", "-f", crdGuardFile()); err != nil {
			t.Errorf("re-applying the CRD revision guard: %v\n%s", err, out)
			return
		}
		dlEventually(t, time.Minute, "the CRD revision guard back in force", crdGuardRefuses)
	}
	t.Cleanup(resume)
	return resume
}

// unpreserve removes every x-kubernetes-preserve-unknown-fields marker in a
// CRD (or part of one): the CRD as it was before D82, which prunes.
func unpreserve(v any) {
	switch n := v.(type) {
	case map[string]any:
		delete(n, "x-kubernetes-preserve-unknown-fields")
		for _, c := range n {
			unpreserve(c)
		}
	case []any:
		for _, c := range n {
			unpreserve(c)
		}
	}
}
