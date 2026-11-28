package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3filter "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/structpb"
)

// The spike's whole policy model: each Sandbox identity maps to a policy, and a
// policy says per host whether it is inspected (https), relayed (passthrough),
// or cleartext (http). The Envoy listener's filter_chain_matcher encodes the
// same passthrough/inspect split per policy; this server re-checks every request.
type policy struct {
	https, passthrough, http map[string]bool
}

var (
	identities = map[string]string{
		"spiffe://boxe.local/ns/research/sandbox/a": "p1",
		"spiffe://boxe.local/ns/research/sandbox/b": "p2",
	}
	policies = map[string]policy{
		"p1": {https: set("api.test"), passthrough: set("pass.test"), http: set("plain.test")},
		"p2": {https: set(), passthrough: set("api.test"), http: set()},
	}
)

func set(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

type extProc struct {
	extprocv3.UnimplementedExternalProcessorServer
}

func runExtProc(args []string) {
	fs := flag.NewFlagSet("extproc", flag.ExitOnError)
	addr := fs.String("addr", ":50051", "listen address")
	_ = fs.Parse(args)
	ln, err := net.Listen("tcp", *addr)
	must(err)
	s := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(s, &extProc{})
	log.Printf("ext_proc listening on %s", *addr)
	must(s.Serve(ln))
}

func attr(req *extprocv3.ProcessingRequest, name string) string {
	for _, attrs := range req.GetAttributes() {
		if v, ok := attrs.GetFields()[name]; ok {
			return v.GetStringValue()
		}
	}
	return ""
}

func headers(h *extprocv3.HttpHeaders) map[string]string {
	m := map[string]string{}
	for _, kv := range h.GetHeaders().GetHeaders() {
		v := kv.GetValue()
		if v == "" {
			v = string(kv.GetRawValue())
		}
		m[strings.ToLower(kv.GetKey())] = v
	}
	return m
}

func deny(status typev3.StatusCode, reason string) *extprocv3.ProcessingResponse {
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ImmediateResponse{
		ImmediateResponse: &extprocv3.ImmediateResponse{
			Status:  &typev3.HttpStatus{Code: status},
			Headers: &extprocv3.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{hdr("x-spike-reason", reason)}},
			Body:    []byte("denied by boxe spike: " + reason + "\n"),
		},
	}}
}

func hdr(k, v string) *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{
		Header:       &corev3.HeaderValue{Key: k, RawValue: []byte(v)},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
	}
}

func metadata(ns string, fields map[string]any) *structpb.Struct {
	inner, _ := structpb.NewStruct(fields)
	return &structpb.Struct{Fields: map[string]*structpb.Value{ns: structpb.NewStructValue(inner)}}
}

func hostOnly(authority string) string {
	if h, _, err := net.SplitHostPort(authority); err == nil {
		return h
	}
	return authority
}

// Process handles one HTTP request (one gRPC stream per request).
func (e *extProc) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	var wantBody bool
	var identity string
	for {
		req, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		var resp *extprocv3.ProcessingResponse
		switch r := req.Request.(type) {
		case *extprocv3.ProcessingRequest_RequestHeaders:
			resp, identity, wantBody = e.onHeaders(req, r.RequestHeaders)
		case *extprocv3.ProcessingRequest_RequestBody:
			body := r.RequestBody.GetBody()
			sum := sha256.Sum256(body)
			log.Printf("BODY identity=%s bytes=%d sha256=%s end_of_stream=%v", identity, len(body), hex.EncodeToString(sum[:8]), r.RequestBody.GetEndOfStream())
			resp = &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestBody{
				RequestBody: &extprocv3.BodyResponse{Response: &extprocv3.CommonResponse{
					HeaderMutation: &extprocv3.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{
						hdr("x-spike-body-sha256", hex.EncodeToString(sum[:])),
						hdr("x-spike-body-bytes", strconv.Itoa(len(body))),
					}},
				}},
			}}
		default:
			log.Printf("unexpected ext_proc message %T", r)
			continue
		}
		_ = wantBody
		if err := stream.Send(resp); err != nil {
			return err
		}
	}
}

func (e *extProc) onHeaders(req *extprocv3.ProcessingRequest, h *extprocv3.HttpHeaders) (*extprocv3.ProcessingResponse, string, bool) {
	hs := headers(h)
	chain := attr(req, "xds.filter_chain_name")
	method, authority, path := hs[":method"], hs[":authority"], hs[":path"]

	if chain == "egress" { // the outer CONNECT leg
		identity := attr(req, "connection.uri_san_peer_certificate")
		pol, ok := identities[identity]
		log.Printf("CONNECT identity=%q authority=%s known=%v", identity, authority, ok)
		if !ok || method != "CONNECT" {
			return deny(typev3.StatusCode_Forbidden, "unknown sandbox"), identity, false
		}
		_, port, _ := net.SplitHostPort(authority)
		return &extprocv3.ProcessingResponse{
			Response:        &extprocv3.ProcessingResponse_RequestHeaders{RequestHeaders: &extprocv3.HeadersResponse{}},
			DynamicMetadata: metadata("dev.boxe.egress", map[string]any{"policy": pol, "dialed_port": port}),
		}, identity, false
	}

	identity := attr(req, "filter_state['dev.boxe.identity']")
	sni := attr(req, "connection.requested_server_name")
	host := hostOnly(authority)
	pol := policies[identities[identity]]
	allowed, reason := false, ""
	switch chain {
	case "egress_tls_mitm":
		allowed = pol.https[sni] && host == sni
		reason = fmt.Sprintf("https sni=%s host=%s", sni, host)
	case "egress_cleartext":
		allowed = pol.http[host]
		reason = fmt.Sprintf("http host=%s", host)
	default:
		reason = "unknown chain " + chain
	}
	log.Printf("REQUEST chain=%s identity=%q %s %s%s %s allowed=%v upgrade=%q", chain, identity, method, authority, path, reason, allowed, hs["upgrade"])
	if !allowed {
		return deny(typev3.StatusCode_Forbidden, reason), identity, false
	}
	resp := &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_RequestHeaders{RequestHeaders: &extprocv3.HeadersResponse{
			Response: &extprocv3.CommonResponse{HeaderMutation: &extprocv3.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{
				hdr("x-spike-identity", identity),
				hdr("authorization", "Bearer real-secret-for-"+identity[strings.LastIndex(identity, "/")+1:]),
			}}},
		}},
		DynamicMetadata: metadata("dev.boxe.egress", map[string]any{"host": host}),
	}
	wantBody := strings.HasPrefix(path, "/body")
	if wantBody {
		// Ask Envoy for the buffered body of this request only.
		resp.ModeOverride = &extprocv3filter.ProcessingMode{RequestBodyMode: extprocv3filter.ProcessingMode_BUFFERED}
	}
	return resp, identity, wantBody
}
