package sandboxcli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

type fakeLogs struct {
	mu      sync.Mutex
	streams map[string]func(ctx context.Context, opts *corev1.PodLogOptions) (io.ReadCloser, error)
	calls   []logCall
}

type logCall struct {
	ns, pod string
	opts    *corev1.PodLogOptions
}

func (f *fakeLogs) StreamLogs(ctx context.Context, ns, pod string, opts *corev1.PodLogOptions) (io.ReadCloser, error) {
	f.mu.Lock()
	f.calls = append(f.calls, logCall{ns: ns, pod: pod, opts: opts.DeepCopy()})
	fn := f.streams[pod]
	f.mu.Unlock()
	if fn == nil {
		return nil, errors.New("unexpected pod " + pod)
	}
	return fn(ctx, opts)
}

func egressPod(name string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "boxe-system",
			Name:      name,
			Labels:    map[string]string{"app.kubernetes.io/name": "boxe-egress"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

func runEventsWorld(t *testing.T, ctx context.Context, pods []runtime.Object, logs LogStreamer, args ...string) (int, string, string, int) {
	t.Helper()
	kube := kubefake.NewClientset(pods...)
	var out, errOut bytes.Buffer
	built := 0
	env := Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut,
		Context: ctx,
		NewClients: func(Conn) (*Clients, error) {
			built++
			return &Clients{Kube: kube, Logs: logs, Namespace: "ignored-default"}, nil
		},
	}
	code := RunEvents(args, env)
	return code, out.String(), errOut.String(), built
}

func TestEventsFetchSortFilterAndFormat(t *testing.T) {
	evAllow := `{"time":"2026-11-28T10:15:02.118Z","level":"INFO","msg":"boxe.decision","schema":1,"component":"egress-gateway","instance":"boxe-egress-a","stage":"request","decision":"allow","reason":"rule_matched","mode":"Enforce","sandbox":{"spiffe_id":"spiffe://boxe.local/ns/research/sandbox/agent-1","namespace":"research","name":"agent-1","sandbox_name":"agent-1","sandbox_uid":"su1","pod_uid":"pu1"},"verdict":"Inspect","policy":{"namespace":"research","name":"model-api"},"rule":{"index":0,"type":"https","host":"api.anthropic.com"},"destination":{"host":"api.anthropic.com","port":443,"transport":"tls"},"request":{"method":"POST","path":"/v1/messages","query_present":false}}`
	evDeny := `{"time":"2026-11-28T10:15:03.412Z","level":"INFO","msg":"boxe.decision","schema":1,"component":"egress-gateway","instance":"boxe-egress-b","stage":"request","decision":"deny","reason":"route_not_matched","mode":"Enforce","sandbox":{"spiffe_id":"spiffe://boxe.local/ns/research/sandbox/agent-1","namespace":"research","name":"agent-1","sandbox_name":"agent-1","sandbox_uid":"su1","pod_uid":"pu1"},"verdict":"Deny","policy":{"namespace":"research","name":"model-api"},"rule":{"index":0,"type":"https","host":"api.anthropic.com"},"destination":{"host":"api.anthropic.com","port":443,"transport":"tls"},"request":{"method":"GET","path":"/v1/models","query_present":false}}`
	evAudit := `{"time":"2026-11-28T10:15:04.001Z","level":"INFO","msg":"boxe.decision","schema":1,"component":"egress-gateway","instance":"boxe-egress-a","stage":"request","decision":"allow","reason":"route_not_matched","mode":"Audit","would_deny":true,"sandbox":{"spiffe_id":"spiffe://boxe.local/ns/team-b/sandbox/dev-2","namespace":"team-b","name":"dev-2","sandbox_name":"dev-2","sandbox_uid":"su2","pod_uid":"pu2"},"verdict":"Inspect","policy":{"namespace":"team-b","name":"trial"},"rule":{"index":1,"type":"http","host":"registry.npmjs.org"},"destination":{"host":"registry.npmjs.org","port":8080,"transport":"cleartext"},"request":{"method":"GET","path":"/left-pad","query_present":false}}`
	evPassthrough := `{"time":"2026-11-28T10:15:01.000Z","level":"INFO","msg":"boxe.decision","schema":1,"component":"egress-gateway","instance":"boxe-egress-b","stage":"connection","decision":"allow","reason":"rule_matched","mode":"Enforce","sandbox":{"spiffe_id":"spiffe://boxe.local/ns/research/sandbox/agent-1","namespace":"research","name":"agent-1","sandbox_name":"agent-1","sandbox_uid":"su1","pod_uid":"pu1"},"verdict":"Passthrough","policy":{"namespace":"research","name":"web"},"rule":{"index":2,"type":"tlsPassthrough","host":"www.example.org"},"destination":{"host":"www.example.org","port":443,"sni":"www.example.org","transport":"tls"}}`
	evConnectPeer := `{"time":"2026-11-28T10:15:05.000Z","level":"INFO","msg":"boxe.decision","schema":1,"component":"egress-gateway","instance":"boxe-egress-a","stage":"connect","decision":"deny","reason":"certificate_invalid","mode":"Enforce","peer":{"uri_san":"spiffe://other/ns/x/sandbox/y"},"destination":{"authority":"1.2.3.4:443"}}`
	evRejected := `{"time":"2026-11-28T10:15:06.000Z","level":"INFO","msg":"boxe.decision","schema":1,"component":"egress-gateway","instance":"boxe-egress-b","stage":"request","decision":"deny","reason":"policy_rejected","mode":"Enforce","sandbox":{"spiffe_id":"spiffe://boxe.local/ns/research/sandbox/agent-1","namespace":"research","name":"agent-1"},"verdict":"Deny","policy":{"namespace":"research","name":"broken","rejected":true},"rule":{"index":0,"type":"https","host":"bad.example.com"},"destination":{"host":"bad.example.com","port":443,"transport":"tls"},"request":{"method":"GET","path":"/"}}`
	nonDecision := `{"time":"2026-11-28T10:15:00.000Z","level":"INFO","msg":"starting extproc"}`
	suppressed := `{"time":"2026-11-28T10:15:07.000Z","level":"WARN","msg":"boxe.decision.suppressed","schema":1,"suppressed":5}`

	podALogs := strings.Join([]string{nonDecision, "plain text line", evAllow, evAudit, evConnectPeer, suppressed}, "\n") + "\n"
	podBLogs := strings.Join([]string{evPassthrough, evDeny, evRejected}, "\n") + "\n"

	logs := &fakeLogs{streams: map[string]func(context.Context, *corev1.PodLogOptions) (io.ReadCloser, error){
		"boxe-egress-a": func(context.Context, *corev1.PodLogOptions) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(podALogs)), nil
		},
		"boxe-egress-b": func(context.Context, *corev1.PodLogOptions) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(podBLogs)), nil
		},
	}}
	pods := []runtime.Object{egressPod("boxe-egress-a"), egressPod("boxe-egress-b")}

	// Default: all namespaces, chronological order across pods, non-decision lines ignored.
	code, out, errOut, _ := runEventsWorld(t, context.Background(), pods, logs)
	if code != ExitOK || errOut != "" {
		t.Fatalf("events: exit %d stderr=%q", code, errOut)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 6 {
		t.Fatalf("want 6 event lines, got %d:\n%s", len(lines), out)
	}
	wantLines := []string{
		"2026-11-28T10:15:01.000Z  allow(Passthrough)  research/agent-1  TLS www.example.org:443  rule_matched  research/web[2]",
		"2026-11-28T10:15:02.118Z  allow(Inspect)  research/agent-1  POST https://api.anthropic.com/v1/messages  rule_matched  research/model-api[0]",
		"2026-11-28T10:15:03.412Z  deny(Deny)  research/agent-1  GET https://api.anthropic.com/v1/models  route_not_matched  research/model-api[0]",
		"2026-11-28T10:15:04.001Z  audit(Inspect)  team-b/dev-2  GET http://registry.npmjs.org:8080/left-pad  route_not_matched  team-b/trial[1]",
		"2026-11-28T10:15:05.000Z  deny  spiffe://other/ns/x/sandbox/y  CONNECT 1.2.3.4:443  certificate_invalid",
		"2026-11-28T10:15:06.000Z  deny(Deny)  research/agent-1  GET https://bad.example.com/  policy_rejected  research/broken[0](rejected)",
	}
	for i, want := range wantLines {
		if lines[i] != want {
			t.Errorf("line %d:\n got: %q\nwant: %q", i, lines[i], want)
		}
	}

	// Verify PodLogOptions defaults (container=extproc, tail=100, follow=false, since=nil).
	if len(logs.calls) != 2 {
		t.Fatalf("want 2 log calls, got %d", len(logs.calls))
	}
	for _, c := range logs.calls {
		if c.ns != "boxe-system" || c.opts.Container != "extproc" || c.opts.Follow || c.opts.TailLines == nil || *c.opts.TailLines != 100 || c.opts.SinceSeconds != nil {
			t.Errorf("unexpected PodLogOptions: %+v %+v", c, c.opts)
		}
	}

	// Filter: -n research --decision deny -o json
	code, out, errOut, _ = runEventsWorld(t, context.Background(), pods, logs, "-n", "research", "--decision", "deny", "-o", "json")
	if code != ExitOK || errOut != "" {
		t.Fatalf("filtered json: exit %d stderr=%q", code, errOut)
	}
	jsonLines := strings.Split(strings.TrimSpace(out), "\n")
	if len(jsonLines) != 2 {
		t.Fatalf("want 2 denied research events, got %d:\n%s", len(jsonLines), out)
	}
	for _, jl := range jsonLines {
		var m map[string]any
		if err := json.Unmarshal([]byte(jl), &m); err != nil {
			t.Fatalf("invalid NDJSON line %q: %v", jl, err)
		}
		if m["decision"] != "deny" {
			t.Errorf("unexpected decision: %v", m["decision"])
		}
	}

	// Filter: --decision audit matches only would_deny events (not regular allow).
	code, out, _, _ = runEventsWorld(t, context.Background(), pods, logs, "--decision", "audit")
	if code != ExitOK || !strings.Contains(out, "team-b/dev-2") || strings.Contains(out, "agent-1") {
		t.Errorf("--decision audit: exit %d out=%q", code, out)
	}

	// Filter: --decision allow excludes would_deny (audit) events.
	code, out, _, _ = runEventsWorld(t, context.Background(), pods, logs, "--decision", "allow")
	if code != ExitOK || strings.Contains(out, "team-b/dev-2") || !strings.Contains(out, "POST https://api.anthropic.com/v1/messages") {
		t.Errorf("--decision allow: exit %d out=%q", code, out)
	}

	// Filter: --sandbox dev-2
	code, out, _, _ = runEventsWorld(t, context.Background(), pods, logs, "--sandbox", "dev-2")
	if code != ExitOK || !strings.Contains(out, "team-b/dev-2") || strings.Contains(out, "agent-1") {
		t.Errorf("--sandbox dev-2: exit %d out=%q", code, out)
	}
}

func TestEventsTailAndSinceOptions(t *testing.T) {
	logs := &fakeLogs{streams: map[string]func(context.Context, *corev1.PodLogOptions) (io.ReadCloser, error){
		"boxe-egress-a": func(context.Context, *corev1.PodLogOptions) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("")), nil
		},
	}}
	pods := []runtime.Object{egressPod("boxe-egress-a")}

	// --since without --tail leaves TailLines nil.
	code, _, errOut, _ := runEventsWorld(t, context.Background(), pods, logs, "--since", "10m")
	if code != ExitOK || errOut != "" {
		t.Fatalf("--since: exit %d %s", code, errOut)
	}
	got := logs.calls[len(logs.calls)-1].opts
	if got.TailLines != nil || got.SinceSeconds == nil || *got.SinceSeconds != 600 {
		t.Errorf("--since 10m opts: %+v", got)
	}

	// --since with explicit --tail passes both.
	code, _, errOut, _ = runEventsWorld(t, context.Background(), pods, logs, "--since", "500ms", "--tail", "25")
	if code != ExitOK || errOut != "" {
		t.Fatalf("--since --tail: exit %d %s", code, errOut)
	}
	got = logs.calls[len(logs.calls)-1].opts
	if got.TailLines == nil || *got.TailLines != 25 || got.SinceSeconds == nil || *got.SinceSeconds != 1 {
		t.Errorf("--since 500ms --tail 25 opts: %+v", got)
	}
}

func TestEventsFollow(t *testing.T) {
	pr, pw := io.Pipe()
	logs := &fakeLogs{streams: map[string]func(context.Context, *corev1.PodLogOptions) (io.ReadCloser, error){
		"boxe-egress-a": func(_ context.Context, opts *corev1.PodLogOptions) (io.ReadCloser, error) {
			if !opts.Follow {
				t.Errorf("expected Follow=true")
			}
			return pr, nil
		},
	}}
	pods := []runtime.Object{egressPod("boxe-egress-a")}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		_, _ = io.WriteString(pw, `{"time":"2026-11-28T10:15:02.118Z","level":"INFO","msg":"boxe.decision","schema":1,"stage":"request","decision":"allow","reason":"rule_matched","sandbox":{"namespace":"research","name":"agent-1"},"verdict":"Inspect","destination":{"host":"api.example.com","port":443,"transport":"tls"},"request":{"method":"GET","path":"/ok"}}`+"\n")
		time.Sleep(25 * time.Millisecond)
		cancel()
	}()

	code, out, errOut, _ := runEventsWorld(t, ctx, pods, logs, "-f", "--tail", "0")
	if code != ExitOK || errOut != "" {
		t.Fatalf("follow: exit %d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "GET https://api.example.com/ok") {
		t.Fatalf("follow missing streamed event: %q", out)
	}
}

func TestEventsErrorsAndUsage(t *testing.T) {
	logs := &fakeLogs{streams: map[string]func(context.Context, *corev1.PodLogOptions) (io.ReadCloser, error){
		"boxe-egress-a": func(context.Context, *corev1.PodLogOptions) (io.ReadCloser, error) {
			return nil, errors.New("forbidden")
		},
	}}

	// Usage errors exit 2 and never connect to the cluster.
	for _, args := range [][]string{
		{"extra-arg"},
		{"--decision", "bogus"},
		{"--tail", "-1"},
		{"--since", "-5s"},
		{"-o", "yaml"},
		{"-n", "BAD_NS"},
		{"--sandbox", "BAD_SB"},
	} {
		code, _, _, built := runEventsWorld(t, context.Background(), nil, logs, args...)
		if code != ExitUsage || built != 0 {
			t.Errorf("events %v: exit=%d built=%d, want exit=%d built=0", args, code, built, ExitUsage)
		}
	}

	// No boxe-egress pods -> exit 1.
	code, _, errOut, _ := runEventsWorld(t, context.Background(), nil, logs)
	if code != ExitFailed || !strings.Contains(errOut, "no boxe-egress pods") {
		t.Errorf("no pods: exit %d stderr=%q", code, errOut)
	}

	// Log stream failure -> exit 1.
	code, _, errOut, _ = runEventsWorld(t, context.Background(), []runtime.Object{egressPod("boxe-egress-a")}, logs)
	if code != ExitFailed || !strings.Contains(errOut, "forbidden") {
		t.Errorf("stream error: exit %d stderr=%q", code, errOut)
	}
}
