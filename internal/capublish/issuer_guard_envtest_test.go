package capublish

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

const (
	certManagerSA     = "system:serviceaccount:cert-manager:cert-manager"
	issuerGuardPolicy = "ValidatingAdmissionPolicy 'boxe-ca-issuer-guard'"
)

var (
	certGVR = schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}
	crGVR   = schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificaterequests"}
)

func decodeYAMLDocs(t *testing.T, b []byte) []*unstructured.Unstructured {
	t.Helper()
	var out []*unstructured.Unstructured
	dec := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(b), 4096)
	for {
		u := &unstructured.Unstructured{}
		if err := dec.Decode(&u.Object); err != nil {
			break
		}
		if len(u.Object) > 0 {
			out = append(out, u)
		}
	}
	return out
}

func certManagerStubCRD(plural, singular, kind string) *apiextensionsv1.CustomResourceDefinition {
	return &apiextensionsv1.CustomResourceDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: plural + ".cert-manager.io"},
		Spec: apiextensionsv1.CustomResourceDefinitionSpec{
			Group: "cert-manager.io",
			Scope: apiextensionsv1.NamespaceScoped,
			Names: apiextensionsv1.CustomResourceDefinitionNames{
				Plural: plural, Singular: singular, Kind: kind,
			},
			Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{
				Name: "v1", Served: true, Storage: true,
				Subresources: &apiextensionsv1.CustomResourceSubresources{
					Status: &apiextensionsv1.CustomResourceSubresourceStatus{},
				},
				Schema: &apiextensionsv1.CustomResourceValidation{
					OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{
						Type:                   "object",
						XPreserveUnknownFields: ptr.To(true),
					},
				},
			}},
		},
	}
}

func makeCert(ns, name string, spec map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cert-manager.io/v1",
		"kind":       "Certificate",
		"metadata":   map[string]any{"name": name, "namespace": ns},
		"spec":       spec,
	}}
}

func makeCR(ns, name string, issuerRef map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cert-manager.io/v1",
		"kind":       "CertificateRequest",
		"metadata":   map[string]any{"name": name, "namespace": ns},
		"spec": map[string]any{
			"request":   "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURSBSRVFVRVNULS0tLS0=",
			"issuerRef": issuerRef,
		},
	}}
}

func caIssuerRef(name string) map[string]any {
	return map[string]any{"name": name, "kind": "Issuer", "group": "cert-manager.io"}
}

// TestCAIssuerGuard runs the rendered boxe-ca-issuer-guard
// ValidatingAdmissionPolicy (from bin/chart/boxe/templates/boxe-ca.yaml) in a
// real kube-apiserver (envtest, 1.37) to prove that:
//   - all rendered chart Certificates are admitted;
//   - cert-manager's controller can submit CertificateRequests to boxe's CA Issuers;
//   - unrelated Issuers and other namespaces are unaffected;
//   - rogue Certificates, wrong issuer pairings, forged SPIFFE URIs, isCA/DNS/IP/
//     secretName tampering, and non-cert-manager CertificateRequests (including
//     omitted issuerRef.kind/group defaults) are denied with Forbidden.
func TestCAIssuerGuard(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a kube-apiserver")
	}
	env := &envtest.Environment{
		CRDs: []*apiextensionsv1.CustomResourceDefinition{
			certManagerStubCRD("certificates", "certificate", "Certificate"),
			certManagerStubCRD("certificaterequests", "certificaterequest", "CertificateRequest"),
		},
	}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		d, err := envtest.SetupEnvtestDefaultBinaryAssetsDirectory()
		if err != nil {
			t.Fatal(err)
		}
		env.BinaryAssetsDirectory, env.DownloadBinaryAssets, env.DownloadBinaryAssetsVersion = d, true, "v1.37.0"
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("starting envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	adminDyn := dynamic.NewForConfigOrDie(cfg)
	adminKube := kubernetes.NewForConfigOrDie(cfg)
	asDyn := func(user string) dynamic.Interface {
		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: []string{"system:masters", "system:authenticated"}}
		return dynamic.NewForConfigOrDie(c)
	}
	ctx := context.Background()

	for _, ns := range []string{"boxe-system", "other-ns"} {
		if _, err := adminKube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create namespace %s: %v", ns, err)
		}
	}

	// Apply the rendered ValidatingAdmissionPolicy and Binding from boxe-ca.yaml.
	caYAML, err := os.ReadFile("../../bin/chart/boxe/templates/boxe-ca.yaml")
	if err != nil {
		t.Fatalf("%v (run make render)", err)
	}
	applied := 0
	for _, u := range decodeYAMLDocs(t, caYAML) {
		var res string
		switch u.GetKind() {
		case "ValidatingAdmissionPolicy":
			res = "validatingadmissionpolicies"
		case "ValidatingAdmissionPolicyBinding":
			res = "validatingadmissionpolicybindings"
		default:
			continue
		}
		gvr := schema.GroupVersionResource{Group: "admissionregistration.k8s.io", Version: "v1", Resource: res}
		if _, err := adminDyn.Resource(gvr).Create(ctx, u, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create %s %s: %v", u.GetKind(), u.GetName(), err)
		}
		applied++
	}
	if applied != 2 {
		t.Fatalf("applied %d admission objects from boxe-ca.yaml, want 2", applied)
	}

	// Wait until kube-apiserver activates the policy.
	dryCreate := metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}}
	dryUpdate := metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}}
	probe := makeCert("boxe-system", "rogue-probe", map[string]any{
		"secretName": "rogue-probe",
		"issuerRef":  caIssuerRef("boxe-component-ca-intermediate"),
	})
	deadline := time.Now().Add(30 * time.Second)
	for {
		_, err := adminDyn.Resource(certGVR).Namespace("boxe-system").Create(ctx, probe, dryCreate)
		if err != nil && strings.Contains(err.Error(), issuerGuardPolicy) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("policy did not activate in time (last err=%v)", err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	assertDenied := func(t *testing.T, err error, wantSubstr string) {
		t.Helper()
		if err == nil {
			t.Fatalf("admitted, want Forbidden by %s containing %q", issuerGuardPolicy, wantSubstr)
		}
		if !apierrors.IsForbidden(err) || !strings.Contains(err.Error(), issuerGuardPolicy) || !strings.Contains(err.Error(), wantSubstr) {
			t.Fatalf("got %v, want Forbidden by %s containing %q", err, issuerGuardPolicy, wantSubstr)
		}
	}

	// 1. Positive: every rendered Certificate in the Helm chart is admitted on
	// CREATE and UPDATE (all 7 guarded Certificates + 2 self-signed roots).
	t.Run("all rendered chart Certificates admitted", func(t *testing.T) {
		files, err := filepath.Glob("../../bin/chart/boxe/templates/*.yaml")
		if err != nil || len(files) == 0 {
			t.Fatalf("glob rendered chart templates: %v", err)
		}
		var total, guarded int
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, u := range decodeYAMLDocs(t, b) {
				if u.GetKind() != "Certificate" {
					continue
				}
				total++
				issuer, _, _ := unstructured.NestedString(u.Object, "spec", "issuerRef", "name")
				if issuer != "boxe-selfsigned" {
					guarded++
				}
				created, err := adminDyn.Resource(certGVR).Namespace(u.GetNamespace()).Create(ctx, u, metav1.CreateOptions{})
				if err != nil {
					t.Fatalf("CREATE chart Certificate %s (from %s): %v", u.GetName(), filepath.Base(f), err)
				}
				// Re-applying / annotating on UPDATE must also succeed.
				upd := created.DeepCopy()
				upd.SetAnnotations(map[string]string{"note": "helm-upgrade"})
				if _, err := adminDyn.Resource(certGVR).Namespace(u.GetNamespace()).Update(ctx, upd, dryUpdate); err != nil {
					t.Fatalf("UPDATE chart Certificate %s: %v", u.GetName(), err)
				}
				// Status subresource updates are not matched by the policy.
				st := created.DeepCopy()
				_ = unstructured.SetNestedMap(st.Object, map[string]any{"revision": int64(1)}, "status")
				if _, err := adminDyn.Resource(certGVR).Namespace(u.GetNamespace()).UpdateStatus(ctx, st, metav1.UpdateOptions{}); err != nil {
					t.Fatalf("UpdateStatus chart Certificate %s: %v", u.GetName(), err)
				}
			}
		}
		if guarded != 8 || total != 10 {
			t.Fatalf("found %d total (%d guarded) chart Certificates, want 10 total (8 guarded)", total, guarded)
		}
	})

	// 2. Positive: unrelated Issuers in boxe-system and any Issuer in other
	// namespaces are unaffected.
	t.Run("unrelated issuers and other namespaces unaffected", func(t *testing.T) {
		alice := asDyn("alice")
		cases := []struct {
			name string
			ns   string
			ref  map[string]any
		}{
			{"self-signed issuer in boxe-system", "boxe-system", caIssuerRef("boxe-selfsigned")},
			{"custom issuer in boxe-system", "boxe-system", caIssuerRef("custom-issuer")},
			{"ClusterIssuer with same name in boxe-system", "boxe-system", map[string]any{"name": "boxe-component-ca-intermediate", "kind": "ClusterIssuer", "group": "cert-manager.io"}},
			{"external issuer group in boxe-system", "boxe-system", map[string]any{"name": "boxe-component-ca-intermediate", "kind": "Issuer", "group": "external.example.io"}},
			{"same issuer name in another namespace", "other-ns", caIssuerRef("boxe-component-ca-intermediate")},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c := makeCert(tc.ns, "any-cert", map[string]any{
					"secretName": "any-secret",
					"dnsNames":   []any{"example.com"},
					"issuerRef":  tc.ref,
				})
				if _, err := alice.Resource(certGVR).Namespace(tc.ns).Create(ctx, c, dryCreate); err != nil {
					t.Fatalf("Certificate refused: %v", err)
				}
				cr := makeCR(tc.ns, "any-cr", tc.ref)
				if _, err := alice.Resource(crGVR).Namespace(tc.ns).Create(ctx, cr, dryCreate); err != nil {
					t.Fatalf("CertificateRequest refused: %v", err)
				}
			})
		}
	})

	// 3. Positive: cert-manager's controller can create and update
	// CertificateRequests referencing all three guarded Issuers (including
	// omitted kind/group defaults).
	t.Run("cert-manager SA CertificateRequests admitted", func(t *testing.T) {
		cm := asDyn(certManagerSA)
		for _, tc := range []struct {
			name string
			ref  map[string]any
		}{
			{"boxe-component-ca", caIssuerRef("boxe-component-ca")},
			{"boxe-component-ca-intermediate", caIssuerRef("boxe-component-ca-intermediate")},
			{"boxe-egress-mitm-ca", caIssuerRef("boxe-egress-mitm-ca")},
			{"defaulted-kind-and-group", map[string]any{"name": "boxe-component-ca-intermediate"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cr := makeCR("boxe-system", "cm-"+tc.name, tc.ref)
				created, err := cm.Resource(crGVR).Namespace("boxe-system").Create(ctx, cr, metav1.CreateOptions{})
				if err != nil {
					t.Fatalf("CREATE CertificateRequest as cert-manager: %v", err)
				}
				upd := created.DeepCopy()
				upd.SetAnnotations(map[string]string{"cert-manager.io/certificate-revision": "1"})
				if _, err := cm.Resource(crGVR).Namespace("boxe-system").Update(ctx, upd, dryUpdate); err != nil {
					t.Fatalf("UPDATE CertificateRequest as cert-manager: %v", err)
				}
			})
		}
	})

	// 4. Negative: Certificate CREATE denials.
	t.Run("Certificate CREATE denials", func(t *testing.T) {
		egressSpec := func(mutate func(map[string]any)) map[string]any {
			s := map[string]any{
				"secretName": "boxe-egress-id",
				"uris":       []any{"spiffe://boxe.local/ns/boxe-system/sa/boxe-egress"},
				"usages":     []any{"digital signature", "server auth", "client auth"},
				"issuerRef":  caIssuerRef("boxe-component-ca-intermediate"),
			}
			if mutate != nil {
				mutate(s)
			}
			return s
		}
		issuerTLSSpec := func(mutate func(map[string]any)) map[string]any {
			s := map[string]any{
				"secretName": "boxe-identity-issuer-tls",
				"dnsNames":   []any{"boxe-identity-issuer.boxe-system.svc", "boxe-identity-issuer.boxe-system.svc.cluster.local"},
				"usages":     []any{"server auth", "digital signature"},
				"issuerRef":  caIssuerRef("boxe-component-ca-intermediate"),
			}
			if mutate != nil {
				mutate(s)
			}
			return s
		}
		interSpec := func(name, issuer string, mutate func(map[string]any)) map[string]any {
			s := map[string]any{
				"isCA":       true,
				"commonName": "boxe intermediate CA",
				"secretName": name,
				"usages":     []any{"cert sign", "digital signature"},
				"issuerRef":  caIssuerRef(issuer),
			}
			if mutate != nil {
				mutate(s)
			}
			return s
		}

		cases := []struct {
			desc string
			cert *unstructured.Unstructured
		}{
			{"rogue name against component intermediate", makeCert("boxe-system", "attacker-id", map[string]any{
				"secretName": "attacker-id",
				"uris":       []any{"spiffe://boxe.local/ns/boxe-system/sa/boxe-egress"},
				"issuerRef":  caIssuerRef("boxe-component-ca-intermediate"),
			})},
			{"rogue name against component root", makeCert("boxe-system", "attacker-ca", map[string]any{
				"secretName": "attacker-ca",
				"isCA":       true,
				"issuerRef":  caIssuerRef("boxe-component-ca"),
			})},
			{"rogue name against MITM root", makeCert("boxe-system", "attacker-mitm", map[string]any{
				"secretName": "attacker-mitm",
				"isCA":       true,
				"issuerRef":  caIssuerRef("boxe-egress-mitm-ca"),
			})},
			{"rogue name omitting issuerRef.kind and group", makeCert("boxe-system", "attacker-defaults", map[string]any{
				"secretName": "attacker-defaults",
				"issuerRef":  map[string]any{"name": "boxe-component-ca-intermediate"},
			})},
			{"component cert referencing component root issuer", makeCert("boxe-system", "boxe-egress-id", egressSpec(func(s map[string]any) {
				s["issuerRef"] = caIssuerRef("boxe-component-ca")
			}))},
			{"component cert referencing MITM issuer", makeCert("boxe-system", "boxe-egress-id", egressSpec(func(s map[string]any) {
				s["issuerRef"] = caIssuerRef("boxe-egress-mitm-ca")
			}))},
			{"component cert with forged SPIFFE URI", makeCert("boxe-system", "boxe-egress-id", egressSpec(func(s map[string]any) {
				s["uris"] = []any{"spiffe://boxe.local/ns/boxe-system/sa/boxe-identity"}
			}))},
			{"component cert with extra SPIFFE URI", makeCert("boxe-system", "boxe-egress-id", egressSpec(func(s map[string]any) {
				s["uris"] = []any{"spiffe://boxe.local/ns/boxe-system/sa/boxe-egress", "spiffe://boxe.local/ns/boxe-system/sa/boxe-identity"}
			}))},
			{"component cert with wrong trustDomain", makeCert("boxe-system", "boxe-egress-id", egressSpec(func(s map[string]any) {
				s["uris"] = []any{"spiffe://evil.local/ns/boxe-system/sa/boxe-egress"}
			}))},
			{"component cert with isCA=true", makeCert("boxe-system", "boxe-egress-id", egressSpec(func(s map[string]any) {
				s["isCA"] = true
			}))},
			{"component cert with cert sign usage", makeCert("boxe-system", "boxe-egress-id", egressSpec(func(s map[string]any) {
				s["usages"] = []any{"digital signature", "cert sign"}
			}))},
			{"component cert with dnsNames", makeCert("boxe-system", "boxe-egress-id", egressSpec(func(s map[string]any) {
				s["dnsNames"] = []any{"boxe-identity-issuer.boxe-system.svc"}
			}))},
			{"component cert with ipAddresses", makeCert("boxe-system", "boxe-egress-id", egressSpec(func(s map[string]any) {
				s["ipAddresses"] = []any{"10.0.0.1"}
			}))},
			{"component cert with emailAddresses", makeCert("boxe-system", "boxe-egress-id", egressSpec(func(s map[string]any) {
				s["emailAddresses"] = []any{"a@b.example"}
			}))},
			{"component cert with otherNames", makeCert("boxe-system", "boxe-egress-id", egressSpec(func(s map[string]any) {
				s["otherNames"] = []any{map[string]any{"oid": "1.2.3.4", "utf8Value": "x"}}
			}))},
			{"component cert with commonName", makeCert("boxe-system", "boxe-egress-id", egressSpec(func(s map[string]any) {
				s["commonName"] = "evil.example"
			}))},
			{"component cert with literalSubject", makeCert("boxe-system", "boxe-egress-id", egressSpec(func(s map[string]any) {
				s["literalSubject"] = "CN=evil.example"
			}))},
			{"component cert with subject", makeCert("boxe-system", "boxe-egress-id", egressSpec(func(s map[string]any) {
				s["subject"] = map[string]any{"organizations": []any{"evil"}}
			}))},
			{"component cert with redirected secretName", makeCert("boxe-system", "boxe-egress-id", egressSpec(func(s map[string]any) {
				s["secretName"] = "attacker-readable-secret"
			}))},
			{"issuer TLS cert with SPIFFE URI", makeCert("boxe-system", "boxe-identity-issuer-tls", issuerTLSSpec(func(s map[string]any) {
				s["uris"] = []any{"spiffe://boxe.local/ns/boxe-system/sa/boxe-egress"}
			}))},
			{"issuer TLS cert with isCA=true", makeCert("boxe-system", "boxe-identity-issuer-tls", issuerTLSSpec(func(s map[string]any) {
				s["isCA"] = true
			}))},
			{"issuer TLS cert with cert sign usage", makeCert("boxe-system", "boxe-identity-issuer-tls", issuerTLSSpec(func(s map[string]any) {
				s["usages"] = []any{"server auth", "cert sign"}
			}))},
			{"issuer TLS cert with unauthorized dnsName", makeCert("boxe-system", "boxe-identity-issuer-tls", issuerTLSSpec(func(s map[string]any) {
				s["dnsNames"] = []any{"boxe-identity-issuer.boxe-system.svc", "evil.example.com"}
			}))},
			{"issuer TLS cert with empty dnsNames", makeCert("boxe-system", "boxe-identity-issuer-tls", issuerTLSSpec(func(s map[string]any) {
				delete(s, "dnsNames")
			}))},
			{"issuer TLS cert with ipAddresses", makeCert("boxe-system", "boxe-identity-issuer-tls", issuerTLSSpec(func(s map[string]any) {
				s["ipAddresses"] = []any{"127.0.0.1"}
			}))},
			{"issuer TLS cert with redirected secretName", makeCert("boxe-system", "boxe-identity-issuer-tls", issuerTLSSpec(func(s map[string]any) {
				s["secretName"] = "stolen-tls"
			}))},
			{"component intermediate referencing MITM root", makeCert("boxe-system", "boxe-component-ca-intermediate", interSpec("boxe-component-ca-intermediate", "boxe-egress-mitm-ca", nil))},
			{"MITM intermediate referencing component root", makeCert("boxe-system", "boxe-egress-mitm-ca-intermediate", interSpec("boxe-egress-mitm-ca-intermediate", "boxe-component-ca", nil))},
			{"intermediate with isCA=false", makeCert("boxe-system", "boxe-component-ca-intermediate", interSpec("boxe-component-ca-intermediate", "boxe-component-ca", func(s map[string]any) {
				s["isCA"] = false
			}))},
			{"intermediate with SPIFFE URI", makeCert("boxe-system", "boxe-component-ca-intermediate", interSpec("boxe-component-ca-intermediate", "boxe-component-ca", func(s map[string]any) {
				s["uris"] = []any{"spiffe://boxe.local/ns/boxe-system/sa/boxe-egress"}
			}))},
			{"intermediate with dnsNames", makeCert("boxe-system", "boxe-egress-mitm-ca-intermediate", interSpec("boxe-egress-mitm-ca-intermediate", "boxe-egress-mitm-ca", func(s map[string]any) {
				s["dnsNames"] = []any{"example.com"}
			}))},
			{"intermediate with redirected secretName", makeCert("boxe-system", "boxe-component-ca-intermediate", interSpec("boxe-component-ca-intermediate", "boxe-component-ca", func(s map[string]any) {
				s["secretName"] = "stolen-intermediate"
			}))},
		}
		for _, tc := range cases {
			t.Run(tc.desc, func(t *testing.T) {
				_, err := adminDyn.Resource(certGVR).Namespace("boxe-system").Create(ctx, tc.cert, dryCreate)
				assertDenied(t, err, "may not reference boxe CA Issuer")
			})
		}
	})

	// 5. Negative: Certificate UPDATE denials (tampering with an existing valid
	// chart Certificate or repointing an unrelated Certificate to a boxe CA Issuer).
	t.Run("Certificate UPDATE denials", func(t *testing.T) {
		existing, err := adminDyn.Resource(certGVR).Namespace("boxe-system").Get(ctx, "boxe-egress-id", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get boxe-egress-id: %v", err)
		}
		tamperURI := existing.DeepCopy()
		_ = unstructured.SetNestedSlice(tamperURI.Object, []any{"spiffe://boxe.local/ns/boxe-system/sa/boxe-identity"}, "spec", "uris")
		_, err = adminDyn.Resource(certGVR).Namespace("boxe-system").Update(ctx, tamperURI, dryUpdate)
		assertDenied(t, err, "may not reference boxe CA Issuer")

		tamperCA := existing.DeepCopy()
		_ = unstructured.SetNestedField(tamperCA.Object, true, "spec", "isCA")
		_, err = adminDyn.Resource(certGVR).Namespace("boxe-system").Update(ctx, tamperCA, dryUpdate)
		assertDenied(t, err, "may not reference boxe CA Issuer")

		unrelated, err := adminDyn.Resource(certGVR).Namespace("boxe-system").Create(ctx, makeCert("boxe-system", "unrelated-cert", map[string]any{
			"secretName": "unrelated-cert",
			"issuerRef":  caIssuerRef("custom-issuer"),
		}), metav1.CreateOptions{})
		if err != nil {
			t.Fatalf("create unrelated-cert: %v", err)
		}
		repoint := unrelated.DeepCopy()
		_ = unstructured.SetNestedMap(repoint.Object, caIssuerRef("boxe-component-ca-intermediate"), "spec", "issuerRef")
		_, err = adminDyn.Resource(certGVR).Namespace("boxe-system").Update(ctx, repoint, dryUpdate)
		assertDenied(t, err, "may not reference boxe CA Issuer")
	})

	// 6. Negative: non-cert-manager users cannot CREATE or UPDATE
	// CertificateRequests targeting any guarded Issuer.
	t.Run("non-cert-manager CertificateRequest denials", func(t *testing.T) {
		callers := []struct {
			name string
			d    dynamic.Interface
		}{
			{"cluster-admin", adminDyn},
			{"alice", asDyn("alice")},
			{"boxe-controller", asDyn("system:serviceaccount:boxe-system:boxe-controller")},
			{"cert-manager SA in wrong namespace", asDyn("system:serviceaccount:other:cert-manager")},
		}
		refs := []struct {
			name string
			ref  map[string]any
		}{
			{"boxe-component-ca", caIssuerRef("boxe-component-ca")},
			{"boxe-component-ca-intermediate", caIssuerRef("boxe-component-ca-intermediate")},
			{"boxe-egress-mitm-ca", caIssuerRef("boxe-egress-mitm-ca")},
			{"defaulted kind and group", map[string]any{"name": "boxe-egress-mitm-ca"}},
		}
		for _, caller := range callers {
			for _, ref := range refs {
				t.Run(caller.name+"/"+ref.name, func(t *testing.T) {
					cr := makeCR("boxe-system", "rogue-cr", ref.ref)
					_, err := caller.d.Resource(crGVR).Namespace("boxe-system").Create(ctx, cr, dryCreate)
					assertDenied(t, err, "only cert-manager (system:serviceaccount:cert-manager:cert-manager) may submit CertificateRequests")
				})
			}
		}

		// Updating an existing cert-manager CertificateRequest as a non-cert-manager user is also denied.
		existingCR, err := adminDyn.Resource(crGVR).Namespace("boxe-system").Get(ctx, "cm-boxe-component-ca-intermediate", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get cm CertificateRequest: %v", err)
		}
		upd := existingCR.DeepCopy()
		upd.SetAnnotations(map[string]string{"tamper": "true"})
		_, err = asDyn("alice").Resource(crGVR).Namespace("boxe-system").Update(ctx, upd, dryUpdate)
		assertDenied(t, err, "only cert-manager (system:serviceaccount:cert-manager:cert-manager) may submit CertificateRequests")

		// Status subresource update is not matched (cert-manager approver/signer updates status).
		st := existingCR.DeepCopy()
		_ = unstructured.SetNestedMap(st.Object, map[string]any{"certificate": "Y2VydA=="}, "status")
		if _, err := asDyn("alice").Resource(crGVR).Namespace("boxe-system").UpdateStatus(ctx, st, metav1.UpdateOptions{}); err != nil {
			t.Fatalf("UpdateStatus CertificateRequest: %v", err)
		}
	})
}
