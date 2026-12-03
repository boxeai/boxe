// Command schema-sentinel writes the install manifests of the schema
// sentinels: the EgressPolicy one (deploy/charts/boxe/templates/schema-sentinel.yaml, D80)
// from v1alpha1.SchemaSentinel, and the IngressPolicy one
// (deploy/charts/boxe/templates/ingress-schema-sentinel.yaml, P5.6) from
// v1alpha1.IngressSchemaSentinel. `make generate` runs it;
// TestSentinelManifest and TestIngressSentinelManifest hold the files to the
// Go definitions.
package main

import (
	"fmt"
	"os"

	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/internal/policyschema"
)

const egressHeader = `# The EgressPolicy schema sentinel (docs/dev/architecture.md section 7, decision
# D80). Generated from api/v1alpha1/schema_sentinel.go by make generate: do
# not edit.
#
# It is not a policy: it selects no Sandbox, and boxe ignores it as one. It
# sets every EgressPolicy field whose absence allows more, so that an API
# server serving EgressPolicies under an older schema prunes them from it in
# the same response as from every policy. boxe-egress trusts an EgressPolicy
# LIST only while the sentinel in it is intact, and denies all egress while
# it is missing or pruned: apply it after the CRD and before the gateway, and
# never delete it.
`

const ingressHeader = `# The IngressPolicy schema sentinel (P5.6, D81 applied to IngressPolicy).
# Generated from api/v1alpha1/ingress_schema_sentinel.go by make generate: do
# not edit.
#
# It is not a policy: it selects no Sandbox. It sets every IngressPolicy
# field, so that an API server serving IngressPolicies under an older or
# stripped schema prunes them from it in the same response as from every
# policy. boxe-controller writes IngressPolicy status only from a LIST whose
# sentinel is intact, and writes none while it is missing or pruned: a status
# write stores the whole policy as the API server decodes it. boxe-ingress
# decides only from such a LIST (P5.7), and refuses every request while it is
# missing or pruned. Never delete it.
`

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: schema-sentinel <egress-sentinel.yaml> <ingress-sentinel.yaml>")
		os.Exit(2)
	}
	for _, f := range []struct {
		s      *policyschema.Schema
		header string
		out    string
	}{{policyschema.Egress, egressHeader, os.Args[1]}, {policyschema.Ingress, ingressHeader, os.Args[2]}} {
		u := f.s.Sentinel()
		delete(u.Object, "status")
		delete(u.Object["metadata"].(map[string]any), "creationTimestamp")
		b, err := yaml.Marshal(u.Object)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := os.WriteFile(f.out, append([]byte(f.header+"---\n"), b...), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}
