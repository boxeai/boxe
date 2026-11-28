package egress

import (
	_ "embed"
	"fmt"
	"slices"
	"sync"

	xdscore "github.com/cncf/xds/go/xds/core/v3"
	matcherv3 "github.com/cncf/xds/go/xds/type/matcher/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	netinputs "github.com/envoyproxy/go-control-plane/envoy/extensions/matching/common_inputs/network/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"sigs.k8s.io/yaml"

	// Every type the template names in an Any must be registered.
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/filters/cel/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/grpc/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/stream/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/dynamic_forward_proxy/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/set_filter_state/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/http_inspector/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/tls_inspector/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/set_filter_state/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/sni_dynamic_forward_proxy/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/formatter/req_without_query/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/http/early_header_mutation/header_mutation/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/cert_mappers/sni/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/cert_selectors/on_demand_secret/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
)

//go:embed mitm_listener.yaml
var listenerTemplate []byte

// ListenerName is the internal listener the CONNECT leg's cluster dials.
const ListenerName = "mitm_listener"

var (
	templateOnce sync.Once
	templateMsg  *listenerv3.Listener
	templateErr  error
)

func template() (*listenerv3.Listener, error) {
	templateOnce.Do(func() {
		js, err := yaml.YAMLToJSON(listenerTemplate)
		if err != nil {
			templateErr = fmt.Errorf("mitm_listener template: %w", err)
			return
		}
		l := &listenerv3.Listener{}
		if err := protojson.Unmarshal(js, l); err != nil {
			templateErr = fmt.Errorf("mitm_listener template: %w", err)
			return
		}
		if err := l.ValidateAll(); err != nil {
			templateErr = fmt.Errorf("mitm_listener template: %w", err)
			return
		}
		templateMsg = l
	})
	return templateMsg, templateErr
}

// BuildListener returns mitm_listener with a filter_chain_matcher holding
// the given tables. The filter chains are the template's, unchanged: only
// the matcher depends on policy, so pushing a new table is an in-place
// update that keeps every open connection.
//
//	transport protocol
//	  raw_buffer: application protocol http/1.0, http/1.1, h2c -> egress_cleartext
//	              anything else                                  -> deny_protocol_unsupported
//	  tls:        server name present? no                        -> deny_sni_missing
//	              dev.boxe.policy (unknown key                   -> deny_policy_unknown)
//	                dev.boxe.connect.port (no rule on the port   -> deny_tls)
//	                  server name: exact, then wildcards, then "*" (none -> deny_tls)
//	  anything else (nothing sent in time)                       -> deny_protocol_unsupported
func BuildListener(tables []Table) (*listenerv3.Listener, error) {
	tmpl, err := template()
	if err != nil {
		return nil, err
	}
	l := proto.Clone(tmpl).(*listenerv3.Listener)

	policies := map[string]*matcherv3.Matcher_OnMatch{}
	for _, t := range tables {
		policies[t.Key] = onMatcher(portsMatcher(t))
	}
	var byPolicy *matcherv3.Matcher_OnMatch
	if len(policies) == 0 {
		byPolicy = onAction(ChainPolicyUnknown)
	} else {
		byPolicy = onMatcher(&matcherv3.Matcher{
			MatcherType: tree(input("policy", &netinputs.FilterStateInput{Key: "dev.boxe.policy"}), policies),
			OnNoMatch:   onAction(ChainPolicyUnknown),
		})
	}
	tls := onMatcher(&matcherv3.Matcher{
		MatcherType: list([]*matcherv3.Matcher_MatcherList_FieldMatcher{
			field(input("sni", &netinputs.ServerNameInput{}), SNIPresent, byPolicy),
		}),
		OnNoMatch: onAction(ChainSNIMissing),
	})
	cleartext := onMatcher(&matcherv3.Matcher{
		MatcherType: tree(input("alpn", &netinputs.ApplicationProtocolInput{}), map[string]*matcherv3.Matcher_OnMatch{
			"'http/1.0'": onAction(ChainCleartext),
			"'http/1.1'": onAction(ChainCleartext),
			"'h2c'":      onAction(ChainCleartext),
		}),
		OnNoMatch: onAction(ChainProtocol),
	})
	l.FilterChainMatcher = &matcherv3.Matcher{
		MatcherType: tree(input("transport", &netinputs.TransportProtocolInput{}), map[string]*matcherv3.Matcher_OnMatch{
			"raw_buffer": cleartext,
			"tls":        tls,
		}),
		OnNoMatch: onAction(ChainProtocol),
	}
	if err := l.ValidateAll(); err != nil {
		return nil, fmt.Errorf("mitm_listener: %w", err)
	}
	return l, nil
}

// portsMatcher is one table: dialed port, then server name.
func portsMatcher(t Table) *matcherv3.Matcher {
	if len(t.Ports) == 0 {
		return &matcherv3.Matcher{MatcherType: emptyList(), OnNoMatch: onAction(ChainDenyTLS)}
	}
	ports := map[string]*matcherv3.Matcher_OnMatch{}
	for _, pt := range t.Ports {
		ports[portString(pt.Port)] = onMatcher(namesMatcher(pt))
	}
	return &matcherv3.Matcher{
		MatcherType: tree(input("port", &netinputs.FilterStateInput{Key: "dev.boxe.connect.port"}), ports),
		OnNoMatch:   onAction(ChainDenyTLS),
	}
}

// namesMatcher is one port's server-name lookup: exact names, then the
// wildcard expressions and the "*" guard in order, then deny_tls.
func namesMatcher(pt PortTable) *matcherv3.Matcher {
	sni := func() *xdscore.TypedExtensionConfig { return input("sni", &netinputs.ServerNameInput{}) }
	var fields []*matcherv3.Matcher_MatcherList_FieldMatcher
	for _, w := range pt.Wildcards {
		fields = append(fields, field(sni(), w.Regex, onAction(w.Chain)))
	}
	if pt.Any != "" {
		fields = append(fields, field(sni(), AnyRegex, onAction(pt.Any)))
	}
	rest := &matcherv3.Matcher{MatcherType: list(fields), OnNoMatch: onAction(ChainDenyTLS)}
	if len(fields) == 0 {
		rest = nil
	}
	if len(pt.Exact) == 0 {
		if rest == nil {
			return &matcherv3.Matcher{MatcherType: emptyList(), OnNoMatch: onAction(ChainDenyTLS)}
		}
		return rest
	}
	exact := map[string]*matcherv3.Matcher_OnMatch{}
	for name, chain := range pt.Exact {
		exact[name] = onAction(chain)
	}
	m := &matcherv3.Matcher{MatcherType: tree(sni(), exact), OnNoMatch: onAction(ChainDenyTLS)}
	if rest != nil {
		m.OnNoMatch = onMatcher(rest)
	}
	return m
}

// emptyList is a matcher that never matches (Envoy requires a matcher type;
// a list whose one predicate cannot match stands in for "none").
func emptyList() *matcherv3.Matcher_MatcherList_ {
	return list([]*matcherv3.Matcher_MatcherList_FieldMatcher{
		field(input("sni", &netinputs.ServerNameInput{}), `\x00`, onAction(ChainDenyTLS)),
	})
}

func input(name string, m proto.Message) *xdscore.TypedExtensionConfig {
	a, err := anypb.New(m)
	if err != nil {
		panic(err)
	}
	return &xdscore.TypedExtensionConfig{Name: name, TypedConfig: a}
}

func onAction(chain string) *matcherv3.Matcher_OnMatch {
	a, err := anypb.New(wrapperspb.String(chain))
	if err != nil {
		panic(err)
	}
	return &matcherv3.Matcher_OnMatch{OnMatch: &matcherv3.Matcher_OnMatch_Action{
		Action: &xdscore.TypedExtensionConfig{Name: chain, TypedConfig: a},
	}}
}

func onMatcher(m *matcherv3.Matcher) *matcherv3.Matcher_OnMatch {
	return &matcherv3.Matcher_OnMatch{OnMatch: &matcherv3.Matcher_OnMatch_Matcher{Matcher: m}}
}

func tree(in *xdscore.TypedExtensionConfig, m map[string]*matcherv3.Matcher_OnMatch) *matcherv3.Matcher_MatcherTree_ {
	return &matcherv3.Matcher_MatcherTree_{MatcherTree: &matcherv3.Matcher_MatcherTree{
		Input:    in,
		TreeType: &matcherv3.Matcher_MatcherTree_ExactMatchMap{ExactMatchMap: &matcherv3.Matcher_MatcherTree_MatchMap{Map: m}},
	}}
}

func list(fields []*matcherv3.Matcher_MatcherList_FieldMatcher) *matcherv3.Matcher_MatcherList_ {
	return &matcherv3.Matcher_MatcherList_{MatcherList: &matcherv3.Matcher_MatcherList{Matchers: fields}}
}

func field(in *xdscore.TypedExtensionConfig, regex string, then *matcherv3.Matcher_OnMatch) *matcherv3.Matcher_MatcherList_FieldMatcher {
	return &matcherv3.Matcher_MatcherList_FieldMatcher{
		Predicate: &matcherv3.Matcher_MatcherList_Predicate{
			MatchType: &matcherv3.Matcher_MatcherList_Predicate_SinglePredicate_{
				SinglePredicate: &matcherv3.Matcher_MatcherList_Predicate_SinglePredicate{
					Input: in,
					Matcher: &matcherv3.Matcher_MatcherList_Predicate_SinglePredicate_ValueMatch{
						ValueMatch: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_SafeRegex{
							SafeRegex: &matcherv3.RegexMatcher{
								EngineType: &matcherv3.RegexMatcher_GoogleRe2{GoogleRe2: &matcherv3.RegexMatcher_GoogleRE2{}},
								Regex:      regex,
							},
						}},
					},
				},
			},
		},
		OnMatch: then,
	}
}

// sortedKeys is for deterministic output in tests and logs.
func sortedKeys(tables []Table) []string {
	keys := make([]string, 0, len(tables))
	for _, t := range tables {
		keys = append(keys, t.Key)
	}
	slices.Sort(keys)
	return keys
}
