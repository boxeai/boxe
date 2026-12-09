package ingress

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/file/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/filters/cel/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/stream/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/bootstrap/internal_listener/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/clusters/dynamic_forward_proxy/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/lua/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/set_filter_state/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/tls_inspector/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/sni_dynamic_forward_proxy/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/formatter/req_without_query/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/http/early_header_mutation/header_mutation/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/internal_upstream/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/raw_buffer/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/cert_mappers/sni/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/cert_selectors/on_demand_secret/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"
	"sigs.k8s.io/yaml"
)

// envoyConfig is boxe-ingress's Envoy bootstrap from the manifest.
func envoyConfig(t *testing.T) map[string]any {
	t.Helper()
	b, err := os.ReadFile("../../bin/chart/boxe/templates/boxe-ingress.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range strings.Split(string(b), "\n---\n") {
		var cm struct {
			Kind string            `json:"kind"`
			Data map[string]string `json:"data"`
		}
		if yaml.Unmarshal([]byte(d), &cm) == nil && cm.Kind == "ConfigMap" {
			var cfg map[string]any
			if err := yaml.Unmarshal([]byte(cm.Data["envoy.yaml"]), &cfg); err != nil {
				t.Fatal(err)
			}
			return cfg
		}
	}
	t.Fatal("no Envoy ConfigMap")
	return nil
}

func dig(t *testing.T, v any, path ...any) any {
	t.Helper()
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				t.Fatalf("at %v: not a map", p)
			}
			v = m[k]
		case int:
			l, ok := v.([]any)
			if !ok || k >= len(l) {
				t.Fatalf("at %v: not a list", p)
			}
			v = l[k]
		}
	}
	return v
}

func listener(t *testing.T, cfg map[string]any, name string) any {
	t.Helper()
	for _, l := range dig(t, cfg, "static_resources", "listeners").([]any) {
		if l.(map[string]any)["name"] == name {
			return l
		}
	}
	t.Fatalf("no listener %s", name)
	return nil
}

// The gateway owns the one idle limit on delivered streams, set
// explicitly to an hour on both legs; and the safety properties of the
// static config the e2e cannot observe directly.
func TestEnvoyConfig(t *testing.T) {
	cfg := envoyConfig(t)
	hcm := dig(t, listener(t, cfg, "ingress"), "filter_chains", 0, "filters", 0, "typed_config")
	if got := dig(t, hcm, "stream_idle_timeout"); got != "3600s" {
		t.Errorf("Caller-facing stream_idle_timeout %v, want 3600s", got)
	}
	tcp := dig(t, listener(t, cfg, "delivery_listener"), "filter_chains", 0, "filters", 1, "typed_config")
	if got := dig(t, tcp, "idle_timeout"); got != "3600s" {
		t.Errorf("delivery tcp_proxy idle_timeout %v, want 3600s", got)
	}
	if got := dig(t, tcp, "max_connect_attempts"); got != float64(1) {
		t.Errorf("max_connect_attempts %v: the gateway never retries a delivery", got)
	}
	// Only a request the ext_proc allowed has a route.
	route := dig(t, hcm, "route_config", "virtual_hosts", 0, "routes")
	if l := route.([]any); len(l) != 1 || dig(t, l[0], "match", "dynamic_metadata", 0, "path", 0, "key") != "node" ||
		dig(t, l[0], "route", "timeout") != "0s" {
		t.Errorf("routes %v", route)
	}
	var extproc any
	for _, f := range dig(t, hcm, "http_filters").([]any) {
		if f.(map[string]any)["name"] == "envoy.filters.http.ext_proc" {
			extproc = f
		}
	}
	if dig(t, extproc, "typed_config", "failure_mode_allow") != false {
		t.Error("ext_proc must fail closed")
	}
	// The node is authenticated by its SPIFFE ID; one request per internal
	// connection.
	for _, c := range dig(t, cfg, "static_resources", "clusters").([]any) {
		switch c.(map[string]any)["name"] {
		case "node_delivery":
			san := dig(t, c, "transport_socket", "typed_config", "common_tls_context", "combined_validation_context",
				"default_validation_context", "match_typed_subject_alt_names", 0, "matcher", "exact")
			if san != "spiffe://boxe.local/ns/boxe-system/sa/boxe-node" {
				t.Errorf("node SAN %v", san)
			}
		case "delivery_internal":
			if got := dig(t, c, "typed_extension_protocol_options", "envoy.extensions.upstreams.http.v3.HttpProtocolOptions",
				"common_http_protocol_options", "max_requests_per_connection"); got != float64(1) {
				t.Errorf("max_requests_per_connection %v", got)
			}
		}
	}
}

// TestIngressBootstrapParses holds boxe-ingress's Envoy bootstrap to Envoy's
// own schema (protojson, unknown fields refused), so a misspelt field in
// the static config fails here rather than at the gateway's start.
func TestIngressBootstrapParses(t *testing.T) {
	b, err := os.ReadFile("../../bin/chart/boxe/templates/boxe-ingress.yaml")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, d := range strings.Split(string(b), "\n---\n") {
		var cm struct {
			Kind string            `json:"kind"`
			Data map[string]string `json:"data"`
		}
		if yaml.Unmarshal([]byte(d), &cm) != nil || cm.Kind != "ConfigMap" {
			continue
		}
		for name, v := range cm.Data {
			seen++
			js, err := yaml.YAMLToJSON([]byte(v))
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
	if seen == 0 {
		t.Fatal("no Envoy ConfigMap")
	}
}
