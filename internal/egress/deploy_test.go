package egress

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/bootstrap/internal_listener/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/clusters/dynamic_forward_proxy/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/header_to_metadata/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/internal_upstream/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/raw_buffer/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/tcp/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/internal/policy"
)

// manifestDocs is every YAML document of one template of the install, as
// make render renders it with the kind values.
func manifestDocs(t *testing.T, name string) []map[string]any {
	t.Helper()
	b, err := os.ReadFile("../../bin/chart/boxe/templates/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, d := range strings.Split(string(b), "\n---\n") {
		var m map[string]any
		if err := yaml.Unmarshal([]byte(d), &m); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if m != nil {
			out = append(out, m)
		}
	}
	return out
}

func at(v any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, _ := v.(map[string]any)
			v = m[k]
		case int:
			l, _ := v.([]any)
			if k >= len(l) {
				return nil
			}
			v = l[k]
		}
	}
	return v
}

// containerArgs is the args of the named container of the manifest's
// Deployment or DaemonSet.
func containerArgs(t *testing.T, manifest, container string) []string {
	t.Helper()
	for _, d := range manifestDocs(t, manifest) {
		if d["kind"] != "Deployment" && d["kind"] != "DaemonSet" {
			continue
		}
		for _, c := range at(d, "spec", "template", "spec", "containers").([]any) {
			if at(c, "name") == container {
				var out []string
				for _, a := range at(c, "args").([]any) {
					out = append(out, a.(string))
				}
				return out
			}
		}
	}
	t.Fatalf("%s: no container %s", manifest, container)
	return nil
}

func flagValue(args []string, names ...string) (string, bool) {
	for _, a := range args {
		for _, n := range names {
			if v, ok := strings.CutPrefix(a, n+"="); ok {
				return v, true
			}
		}
	}
	return "", false
}

func envoyBootstrap(t *testing.T, manifest string) map[string]any {
	t.Helper()
	for _, d := range manifestDocs(t, manifest) {
		if d["kind"] != "ConfigMap" {
			continue
		}
		if s, ok := at(d, "data", "envoy.yaml").(string); ok {
			var cfg map[string]any
			if err := yaml.Unmarshal([]byte(s), &cfg); err != nil {
				t.Fatal(err)
			}
			return cfg
		}
	}
	t.Fatalf("%s: no Envoy bootstrap", manifest)
	return nil
}

// TestInstallIngressSettings (D65): the ingress domain and audience are one
// install setting, so every component that reads them is given the same
// values. Since P5.6 that is the published ConfigMap boxe-install, through
// the same environment variables (internal/installsettings holds every
// manifest to it; TestInstallSettingsSourced).
func TestInstallIngressSettings(t *testing.T) {
	ing := containerArgs(t, "boxe-ingress.yaml", "extproc")
	domain, ok1 := flagValue(ing, "--ingress-domain")
	audience, ok2 := flagValue(ing, "--token-audience")
	if !ok1 || !ok2 || domain != "$(BOXE_INGRESS_DOMAIN)" || audience != "$(BOXE_INGRESS_AUDIENCE)" {
		t.Fatalf("boxe-ingress: domain %q audience %q, want them from boxe-install", domain, audience)
	}
	for _, c := range []struct{ manifest, container, prefix string }{
		{"boxe-egress.yaml", "extproc", "--"},
		{"boxe-controller.yaml", "controller", "--"},
		{"boxe-node.yaml", "boxe-node", "-"},
	} {
		args := containerArgs(t, c.manifest, c.container)
		d, _ := flagValue(args, c.prefix+"ingress-domain")
		a, _ := flagValue(args, c.prefix+"ingress-audience")
		if d != domain || a != audience {
			t.Errorf("%s %s: ingress domain %q audience %q, want boxe-ingress's %q %q", c.manifest, c.container, d, a, domain, audience)
		}
	}
	if v, _ := flagValue(containerArgs(t, "boxe-egress.yaml", "extproc"), "--identity-addr"); v == "" {
		t.Error("boxe-egress has no --identity-addr: every sandboxToken request would be refused")
	}
}

// TestEgressIngressCluster: requests to ingress hostnames go to boxe-ingress
// by its Service name, verified by the ingress serving CA only, and
// boxe-egress presents no client certificate to anything it re-originates
// to (D61).
func TestEgressIngressCluster(t *testing.T) {
	cfg := envoyBootstrap(t, "boxe-egress.yaml")
	found := false
	for _, c := range at(cfg, "static_resources", "clusters").([]any) {
		name := at(c, "name")
		if name != "egress_ingress" && name != "egress_forward_proxy" {
			continue
		}
		ctx := at(c, "transport_socket", "typed_config", "common_tls_context")
		for _, k := range []string{"tls_certificates", "tls_certificate_sds_secret_configs", "tls_certificate_provider_instance", "tls_certificate_certificate_provider_instance"} {
			if at(ctx, k) != nil {
				t.Errorf("%s presents a client certificate (%s)", name, k)
			}
		}
		if name != "egress_ingress" {
			continue
		}
		found = true
		if at(c, "load_assignment", "endpoints", 0, "lb_endpoints", 0, "endpoint", "address", "socket_address", "address") != "boxe-ingress.boxe-system.svc.cluster.local" ||
			at(c, "load_assignment", "endpoints", 0, "lb_endpoints", 0, "endpoint", "address", "socket_address", "port_value") != float64(443) {
			t.Errorf("egress_ingress endpoint %v", at(c, "load_assignment"))
		}
		opts := at(c, "typed_extension_protocol_options", "envoy.extensions.upstreams.http.v3.HttpProtocolOptions", "upstream_http_protocol_options")
		if at(opts, "auto_sni") != true || at(opts, "auto_san_validation") != true {
			t.Errorf("egress_ingress SNI/SAN from the hostname: %v", opts)
		}
		if at(ctx, "validation_context_sds_secret_config", "name") != "ingress_serving_bundle" || at(ctx, "validation_context") != nil || at(ctx, "combined_validation_context") != nil {
			t.Errorf("egress_ingress validation %v", ctx)
		}
	}
	if !found {
		t.Fatal("no egress_ingress cluster")
	}
	var sds string
	for _, d := range manifestDocs(t, "boxe-egress.yaml") {
		if s, ok := at(d, "data", "ingress-serving-bundle.yaml").(string); ok {
			sds = s
		}
	}
	if !strings.Contains(sds, "/var/run/boxe-egress/ingress-ca/ca.pem") {
		t.Errorf("ingress-serving-bundle.yaml: %q", sds)
	}
	// The bundle is the ingress serving signer's.
	b, _ := os.ReadFile("../../bin/chart/boxe/templates/boxe-egress.yaml")
	if !strings.Contains(string(b), "signerName: boxe.dev/ingress-serving") {
		t.Error("no ingress serving bundle projected")
	}
}

// TestUpstreamsDialledByName (architecture section 5, step 7; threat
// matrix row "Send a credential to the wrong place"): the gateway resolves
// and dials the policed hostname itself and never connects to the address
// the Guest dialed. Every cluster that carries Guest traffic out is a
// dynamic forward proxy (or the Ingress Gateway's Service), no cluster
// routes to the original destination, and the inner chains dial the name
// boxe-extproc decided on (inspected) or the server name (passthrough).
func TestUpstreamsDialledByName(t *testing.T) {
	cfg := envoyBootstrap(t, "boxe-egress.yaml")
	dfp := map[string]bool{"egress_forward_proxy": false, "egress_forward_proxy_cleartext": false, "egress_forward_proxy_passthrough": false}
	for _, c := range at(cfg, "static_resources", "clusters").([]any) {
		name, _ := at(c, "name").(string)
		if typ := at(c, "type"); typ == "ORIGINAL_DST" || at(c, "original_dst_lb_config") != nil || at(c, "lb_policy") == "ORIGINAL_DST_LB" {
			t.Errorf("cluster %s routes to the original destination (type %v)", name, typ)
		}
		if _, ok := dfp[name]; ok {
			dfp[name] = true
			if at(c, "type") != nil || at(c, "cluster_type", "name") != "envoy.clusters.dynamic_forward_proxy" {
				t.Errorf("cluster %s: type %v, cluster_type %v; want the dynamic forward proxy only", name, at(c, "type"), at(c, "cluster_type", "name"))
			}
		}
	}
	for name, seen := range dfp {
		if !seen {
			t.Errorf("no cluster %s", name)
		}
	}
	l := string(listenerTemplate)
	for _, want := range []string{
		"object_key: envoy.upstream.dynamic_host",
		`inline_string: "%DYNAMIC_METADATA(dev.boxe.egress:host)%"`,
		"name: envoy.filters.network.sni_dynamic_forward_proxy",
	} {
		if !strings.Contains(l, want) {
			t.Errorf("mitm_listener.yaml lacks %q", want)
		}
	}
	for _, bad := range []string{"original_dst", "ORIGINAL_DST", "use_original_dst"} {
		if strings.Contains(l, bad) {
			t.Errorf("mitm_listener.yaml uses %s", bad)
		}
	}
}

// TestMITMRoutes: the inner listener sends an allowed ingress request to
// egress_ingress keeping the token boxe-extproc set, removes
// boxe-sandbox-token on every other route, and lets WebSocket upgrades
// through.
func TestMITMRoutes(t *testing.T) {
	l, err := BuildListener(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, fc := range l.GetFilterChains() {
		if fc.GetName() != ChainMITM && fc.GetName() != ChainCleartext {
			continue
		}
		hcm := &hcmv3.HttpConnectionManager{}
		if err := fc.GetFilters()[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
			t.Fatal(err)
		}
		if len(hcm.GetUpgradeConfigs()) != 1 || hcm.GetUpgradeConfigs()[0].GetUpgradeType() != "websocket" {
			t.Errorf("%s: upgrades %v", fc.GetName(), hcm.GetUpgradeConfigs())
		}
		routes := hcm.GetRouteConfig().GetVirtualHosts()[0].GetRoutes()
		var ingressRoutes int
		for _, r := range routes {
			cluster := r.GetRoute().GetCluster()
			ups := r.GetRoute().GetUpgradeConfigs()
			if len(ups) != 1 || ups[0].GetUpgradeType() != "websocket" || r.GetRoute().GetTimeout().AsDuration() != 0 {
				t.Errorf("%s %s: upgrades %v timeout %v", fc.GetName(), cluster, ups, r.GetRoute().GetTimeout())
			}
			strips := slices.Contains(r.GetRequestHeadersToRemove(), policy.SandboxTokenHeader)
			if cluster == "egress_ingress" {
				ingressRoutes++
				if strips {
					t.Errorf("%s: the ingress route removes the token boxe-extproc set", fc.GetName())
				}
				if !matchesMetadata(r, "ingress") || !matchesMetadata(r, "host") {
					t.Errorf("%s: the ingress route matches %v", fc.GetName(), r.GetMatch())
				}
			} else if !strips {
				t.Errorf("%s route to %s keeps boxe-sandbox-token", fc.GetName(), cluster)
			}
		}
		want := 0
		if fc.GetName() == ChainMITM {
			want = 1
			if routes[0].GetRoute().GetCluster() != "egress_ingress" {
				t.Errorf("the ingress route must come first: %v", routes)
			}
		}
		if ingressRoutes != want {
			t.Errorf("%s: %d ingress routes, want %d", fc.GetName(), ingressRoutes, want)
		}
	}
}

func matchesMetadata(r *routev3.Route, key string) bool {
	for _, m := range r.GetMatch().GetDynamicMetadata() {
		if m.GetFilter() == MetadataNamespace && len(m.GetPath()) == 1 && m.GetPath()[0].GetKey() == key {
			return true
		}
	}
	return false
}

// TestIngressGatewayUpgrades: boxe-ingress lets WebSocket upgrades through
// to the delivery leg (P4.6).
func TestIngressGatewayUpgrades(t *testing.T) {
	cfg := envoyBootstrap(t, "boxe-ingress.yaml")
	for _, l := range at(cfg, "static_resources", "listeners").([]any) {
		if at(l, "name") != "ingress" {
			continue
		}
		hcm := at(l, "filter_chains", 0, "filters", 0, "typed_config")
		if at(hcm, "upgrade_configs", 0, "upgrade_type") != "websocket" {
			t.Errorf("boxe-ingress HCM upgrades %v", at(hcm, "upgrade_configs"))
		}
		if at(hcm, "route_config", "virtual_hosts", 0, "routes", 0, "route", "upgrade_configs", 0, "upgrade_type") != "websocket" {
			t.Errorf("boxe-ingress route upgrades %v", at(hcm, "route_config"))
		}
		if at(hcm, "stream_idle_timeout") != "3600s" {
			t.Errorf("stream_idle_timeout %v (D27)", at(hcm, "stream_idle_timeout"))
		}
		return
	}
	t.Fatal("no ingress listener")
}

// TestEgressBootstrapParses holds boxe-egress's Envoy bootstrap to Envoy's
// own schema (protojson, unknown fields refused), so a misspelt field in
// the static config fails here rather than at the gateway's start.
func TestEgressBootstrapParses(t *testing.T) {
	for _, d := range manifestDocs(t, "boxe-egress.yaml") {
		if d["kind"] != "ConfigMap" {
			continue
		}
		for name, v := range at(d, "data").(map[string]any) {
			js, err := yaml.YAMLToJSON([]byte(v.(string)))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if name == "envoy.yaml" {
				b := &bootstrapv3.Bootstrap{}
				if err := protojson.Unmarshal(js, b); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if err := b.ValidateAll(); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				continue
			}
			var sds struct {
				Resources []json.RawMessage `json:"resources"`
			}
			if err := json.Unmarshal(js, &sds); err != nil || len(sds.Resources) != 1 {
				t.Fatalf("%s: %v", name, err)
			}
			var any anypb.Any
			if err := protojson.Unmarshal(sds.Resources[0], &any); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
	}
}
