package egress

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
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

// TestEgressIdentityAddr: boxe-egress configures --identity-addr so
// sandboxJwt rules can mint Sandbox Tokens, and presents no client
// certificate to upstreams it re-originates to.
func TestEgressIdentityAddr(t *testing.T) {
	if v, _ := flagValue(containerArgs(t, "boxe-egress.yaml", "extproc"), "--identity-addr"); v == "" {
		t.Error("boxe-egress has no --identity-addr: every sandboxJwt request would be refused")
	}
	cfg := envoyBootstrap(t, "boxe-egress.yaml")
	for _, c := range at(cfg, "static_resources", "clusters").([]any) {
		name := at(c, "name")
		if name != "egress_forward_proxy" {
			continue
		}
		ctx := at(c, "transport_socket", "typed_config", "common_tls_context")
		for _, k := range []string{"tls_certificates", "tls_certificate_sds_secret_configs", "tls_certificate_provider_instance", "tls_certificate_certificate_provider_instance"} {
			if at(ctx, k) != nil {
				t.Errorf("%s presents a client certificate (%s)", name, k)
			}
		}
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

// TestMITMRoutes: the inner listener lets WebSocket upgrades through and has
// no per-request timeout on the dynamic forward proxy routes.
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
		if len(routes) != 1 {
			t.Errorf("%s: %d routes, want 1", fc.GetName(), len(routes))
		}
		for _, r := range routes {
			cluster := r.GetRoute().GetCluster()
			ups := r.GetRoute().GetUpgradeConfigs()
			if len(ups) != 1 || ups[0].GetUpgradeType() != "websocket" || r.GetRoute().GetTimeout().AsDuration() != 0 {
				t.Errorf("%s %s: upgrades %v timeout %v", fc.GetName(), cluster, ups, r.GetRoute().GetTimeout())
			}
		}
	}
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
