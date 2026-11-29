// Command schema-sentinel writes the EgressPolicy schema sentinel's install
// manifest (deploy/boxe/schema-sentinel.yaml) from v1alpha1.SchemaSentinel.
// `make generate` runs it; TestSentinelManifest holds the file to the Go
// definition.
package main

import (
	"fmt"
	"os"

	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/internal/policyschema"
)

const header = `# The EgressPolicy schema sentinel (docs/architecture.md section 5, decision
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

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: schema-sentinel <output.yaml>")
		os.Exit(2)
	}
	u := policyschema.Sentinel()
	delete(u.Object, "status")
	delete(u.Object["metadata"].(map[string]any), "creationTimestamp")
	b, err := yaml.Marshal(u.Object)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(os.Args[1], append([]byte(header+"---\n"), b...), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
