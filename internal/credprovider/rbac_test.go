package credprovider

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

// TestOnlyTheProviderReadsTeamSecrets checks every manifest boxe installs:
// the only rule that lets anyone read Secrets outside the install namespace
// is boxe-credprovider-k8s's ClusterRole, allowing get and nothing else,
// bound to its own service account and nothing else. Since P5.9 (D93) the
// aws provider reads no Kubernetes object.
// Every other Secret read in boxe is a Role in the install namespace limited
// by resourceNames to the component's own CA Secret. The e2e test
// (test/e2e/credprovider_test.go) checks the same against the live cluster
// with `kubectl auth can-i`.
func TestOnlyTheProviderReadsTeamSecrets(t *testing.T) {
	files, err := filepath.Glob("../../deploy/boxe/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no manifests: %v", err)
	}
	type meta struct {
		Kind     string `json:"kind"`
		Metadata struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
	}
	var clusterReaders []string
	var bindings []rbacv1.ClusterRoleBinding
	var roleBindings []rbacv1.RoleBinding
	for _, file := range files {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, doc := range strings.Split(string(b), "\n---\n") {
			var m meta
			if err := yaml.Unmarshal([]byte(doc), &m); err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			switch m.Kind {
			case "ClusterRole":
				var r rbacv1.ClusterRole
				if err := yaml.UnmarshalStrict([]byte(doc), &r); err != nil {
					t.Fatalf("%s: %v", file, err)
				}
				if r.AggregationRule != nil {
					t.Errorf("%s: ClusterRole %s aggregates", file, r.Name)
				}
				for _, rule := range r.Rules {
					if !readsSecrets(rule) {
						continue
					}
					clusterReaders = append(clusterReaders, r.Name)
					if r.Name != ServiceAccount {
						t.Errorf("%s: ClusterRole %s reads Secrets: %+v", file, r.Name, rule)
						continue
					}
					if !slices.Equal(rule.Verbs, []string{"get"}) || len(rule.ResourceNames) != 0 ||
						!slices.Equal(rule.Resources, []string{"secrets"}) || !slices.Equal(rule.APIGroups, []string{""}) {
						t.Errorf("provider rule %+v, want exactly get on secrets", rule)
					}
				}
			case "Role":
				var r rbacv1.Role
				if err := yaml.UnmarshalStrict([]byte(doc), &r); err != nil {
					t.Fatalf("%s: %v", file, err)
				}
				for _, rule := range r.Rules {
					if readsSecrets(rule) && (r.Namespace != "boxe-system" || len(rule.ResourceNames) == 0) {
						t.Errorf("%s: Role %s/%s reads Secrets without a name limit: %+v", file, r.Namespace, r.Name, rule)
					}
				}
			case "ClusterRoleBinding":
				var crb rbacv1.ClusterRoleBinding
				if err := yaml.UnmarshalStrict([]byte(doc), &crb); err != nil {
					t.Fatalf("%s: %v", file, err)
				}
				bindings = append(bindings, crb)
			case "RoleBinding":
				var rb rbacv1.RoleBinding
				if err := yaml.UnmarshalStrict([]byte(doc), &rb); err != nil {
					t.Fatalf("%s: %v", file, err)
				}
				roleBindings = append(roleBindings, rb)
			}
		}
	}
	slices.Sort(clusterReaders)
	if !slices.Equal(clusterReaders, []string{ServiceAccount}) {
		t.Fatalf("ClusterRoles reading Secrets: %v, want only %s", clusterReaders, ServiceAccount)
	}
	for _, provider := range []string{ServiceAccount} {
		bound := 0
		for _, crb := range bindings {
			if crb.RoleRef.Kind != "ClusterRole" || crb.RoleRef.Name != provider {
				continue
			}
			bound++
			if len(crb.Subjects) != 1 || crb.Subjects[0].Kind != "ServiceAccount" ||
				crb.Subjects[0].Name != provider || crb.Subjects[0].Namespace != "boxe-system" {
				t.Errorf("ClusterRoleBinding %s binds %s's role to %+v", crb.Name, provider, crb.Subjects)
			}
		}
		if bound != 1 {
			t.Errorf("%d bindings of %s's ClusterRole, want 1", bound, provider)
		}
		for _, rb := range roleBindings {
			if rb.RoleRef.Kind == "ClusterRole" && rb.RoleRef.Name == provider {
				t.Errorf("RoleBinding %s/%s reuses %s's ClusterRole", rb.Namespace, rb.Name, provider)
			}
		}
	}
}

// readsSecrets reports whether a rule lets its holder read Secret data.
func readsSecrets(r rbacv1.PolicyRule) bool {
	group := slices.Contains(r.APIGroups, "") || slices.Contains(r.APIGroups, "*")
	res := slices.Contains(r.Resources, "secrets") || slices.Contains(r.Resources, "*")
	verb := slices.ContainsFunc(r.Verbs, func(v string) bool { return v == "get" || v == "list" || v == "watch" || v == "*" })
	return group && res && verb
}

// credentialReaders are the boxe service accounts that may read each
// credential kind, and credentialStatusWriters those that may patch its
// status: nothing else in the install may touch them.
var (
	credentialReaders = map[string][]string{
		"credentialgrants":    {"boxe-controller", ServiceAccount},
		"credentialproviders": {"boxe-controller", "boxe-egress"},
	}
	credentialStatusWriters = []string{"boxe-controller"}
)

// TestCredentialObjectsWritableByNoOne: no manifest lets any boxe service
// account, or anyone it binds, write CredentialProviders or
// CredentialGrants, so only cluster admins can; boxe-controller may patch
// their status and nothing else; each is read only by the components that
// use it; and the install ships no CredentialGrant, so applying the
// manifests never overwrites an admin's grants.
func TestCredentialObjectsWritableByNoOne(t *testing.T) {
	files, err := filepath.Glob("../../deploy/boxe/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	readers := map[string][]string{}
	for _, file := range files {
		b, _ := os.ReadFile(file)
		for _, doc := range strings.Split(string(b), "\n---\n") {
			var m struct {
				Kind     string `json:"kind"`
				Metadata struct {
					Name, Namespace string
				} `json:"metadata"`
				Rules []rbacv1.PolicyRule `json:"rules"`
			}
			if err := yaml.Unmarshal([]byte(doc), &m); err != nil {
				t.Fatal(err)
			}
			if m.Kind == "CredentialGrant" {
				t.Errorf("%s ships CredentialGrant %s: kubectl apply would reset an admin's grants", file, m.Metadata.Name)
			}
			if m.Kind != "Role" && m.Kind != "ClusterRole" {
				continue
			}
			for _, r := range m.Rules {
				if !slices.Contains(r.APIGroups, "boxe.samueltorres.github.io") && !slices.Contains(r.APIGroups, "*") {
					continue
				}
				for _, res := range r.Resources {
					kind, sub, _ := strings.Cut(res, "/")
					if res == "*" || (kind != "credentialgrants" && kind != "credentialproviders") {
						if res == "*" {
							t.Errorf("%s: %s %s names every boxe resource: %+v", file, m.Kind, m.Metadata.Name, r)
						}
						continue
					}
					switch {
					case sub == "status":
						if !slices.Contains(credentialStatusWriters, m.Metadata.Name) || !slices.Equal(r.Verbs, []string{"patch"}) {
							t.Errorf("%s: %s %s on %s: %+v, want only boxe-controller's patch", file, m.Kind, m.Metadata.Name, res, r)
						}
					case sub != "":
						t.Errorf("%s: %s %s on %s", file, m.Kind, m.Metadata.Name, res)
					default:
						for _, v := range r.Verbs {
							if v != "get" && v != "list" && v != "watch" {
								t.Errorf("%s: %s %s may %s %s: %+v", file, m.Kind, m.Metadata.Name, v, res, r)
							}
						}
						readers[kind] = append(readers[kind], m.Metadata.Name)
					}
				}
			}
		}
	}
	for kind, want := range credentialReaders {
		got := readers[kind]
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("roles reading %s: %v, want %v", kind, got, want)
		}
	}
}
