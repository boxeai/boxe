package sandboxcli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/boxeai/boxe/internal/installsettings"
)

const (
	egressPodSelector = "app.kubernetes.io/name=boxe-egress"
	egressContainer   = "extproc"
	defaultEventsTail = int64(100)

	// Decision event stages (docs/reference/decision-events.md).
	stageConnect    = "connect"
	stageConnection = "connection"
)

// decisionEvent is the read-only JSON projection of a boxe.decision log line
// that "boxectl events" filters and formats. Kept local so boxectl never
// depends on the Egress Gateway's enforcement packages.
type decisionEvent struct {
	Time        string            `json:"time"`
	Msg         string            `json:"msg"`
	Stage       string            `json:"stage"`
	Decision    string            `json:"decision"`
	Reason      string            `json:"reason"`
	WouldDeny   bool              `json:"would_deny,omitempty"`
	Sandbox     *eventSandbox     `json:"sandbox,omitempty"`
	Peer        *eventPeer        `json:"peer,omitempty"`
	Verdict     string            `json:"verdict,omitempty"`
	Policy      *eventPolicy      `json:"policy,omitempty"`
	Rule        *eventRule        `json:"rule,omitempty"`
	Destination *eventDestination `json:"destination,omitempty"`
	Request     *eventRequest     `json:"request,omitempty"`
}

type eventSandbox struct {
	SPIFFEID    string `json:"spiffe_id"`
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	SandboxName string `json:"sandbox_name"`
}

type eventPeer struct {
	URISAN string `json:"uri_san,omitempty"`
}

type eventPolicy struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Rejected  bool   `json:"rejected,omitempty"`
}

type eventRule struct {
	Index int `json:"index"`
}

type eventDestination struct {
	Authority string `json:"authority,omitempty"`
	Host      string `json:"host,omitempty"`
	Port      int    `json:"port,omitempty"`
	SNI       string `json:"sni,omitempty"`
	Transport string `json:"transport,omitempty"`
}

type eventRequest struct {
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
}

const eventsHelp = `Streams or inspects structured boxe.decision events from every boxe-egress
replica in boxe-system (container extproc).

By default prints matching events from the last --tail lines of each pod
(or logs newer than --since) in chronological order and exits. Pass -f /
--follow to stream live events until interrupted.

Filters (-n, --sandbox, --decision) are optional and combined with AND.
Without -n, events from all namespaces are shown.`

type eventsOpts struct {
	kubeconfig string
	context    string
	namespace  string
	sandbox    string
	decision   string
	follow     bool
	tail       int64
	tailSet    bool
	since      time.Duration
	output     string
}

// RunEvents runs "boxectl events" with args (the arguments after "events")
// and returns its exit code.
func RunEvents(args []string, env Env) int {
	err := runEvents(args, env)
	var usage errUsage
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return ExitOK
	case errors.As(err, &usage):
		if usage.msg != "" {
			fmt.Fprintf(env.Stderr, "boxectl events: %s\n", usage.msg)
		}
		return ExitUsage
	}
	fmt.Fprintf(env.Stderr, "boxectl events: %v\n", err)
	return ExitFailed
}

func parseEventsFlags(args []string, env Env) (*eventsOpts, error) {
	o := &eventsOpts{output: "text", tail: defaultEventsTail}
	fs := flag.NewFlagSet("boxectl events", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(env.Stderr, "Usage: boxectl events [-n <namespace>] [--sandbox <name>] [--decision allow|deny|audit] [-f] [--tail <n>] [--since <duration>] [-o text|json]\n\n%s\n\nFlags:\n", eventsHelp)
		fs.PrintDefaults()
	}
	fs.StringVar(&o.kubeconfig, "kubeconfig", "", "kubeconfig `file` (default: client-go's rules, $KUBECONFIG or ~/.kube/config).")
	fs.StringVar(&o.context, "context", "", "kubeconfig `context` (default: the current context).")
	fs.StringVar(&o.namespace, "n", "", "filter by Sandbox `namespace` (default: all namespaces).")
	fs.StringVar(&o.namespace, "namespace", "", "filter by Sandbox `namespace`, as -n.")
	fs.StringVar(&o.sandbox, "sandbox", "", "filter by Sandbox `name`.")
	fs.StringVar(&o.decision, "decision", "", "filter by decision `outcome`: allow, deny, or audit.")
	fs.BoolVar(&o.follow, "f", false, "follow live decision events across all boxe-egress pods.")
	fs.BoolVar(&o.follow, "follow", false, "follow live decision events, as -f.")
	fs.Int64Var(&o.tail, "tail", defaultEventsTail, "recent log `lines` to read per boxe-egress pod.")
	fs.DurationVar(&o.since, "since", 0, "only read logs newer than `duration` (e.g. 10m, 1h).")
	fs.StringVar(&o.output, "o", "text", "output `format`: text or json.")
	fs.StringVar(&o.output, "output", "text", "output `format`, as -o.")

	// Allow flags and positional arguments in any order, matching the rest of boxectl.
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, errUsage{}
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(positional) > 0 {
		return nil, errUsage{"events takes no positional arguments"}
	}
	fs.Visit(func(fl *flag.Flag) {
		if fl.Name == "tail" {
			o.tailSet = true
		}
	})
	if o.namespace != "" {
		if errs := validation.IsDNS1123Label(o.namespace); len(errs) > 0 {
			return nil, errUsage{fmt.Sprintf("-n %q: %s", o.namespace, strings.Join(errs, "; "))}
		}
	}
	if o.sandbox != "" {
		if errs := validation.IsDNS1123Label(o.sandbox); len(errs) > 0 {
			return nil, errUsage{fmt.Sprintf("--sandbox %q: %s", o.sandbox, strings.Join(errs, "; "))}
		}
	}
	if o.decision != "" && o.decision != "allow" && o.decision != "deny" && o.decision != "audit" {
		return nil, errUsage{fmt.Sprintf("--decision %q: must be allow, deny, or audit", o.decision)}
	}
	if o.tail < 0 {
		return nil, errUsage{"--tail must not be negative"}
	}
	if o.since < 0 {
		return nil, errUsage{"--since must not be negative"}
	}
	if o.output != "text" && o.output != "json" {
		return nil, errUsage{fmt.Sprintf("-o %q: the output format is text or json", o.output)}
	}
	return o, nil
}

func runEvents(args []string, env Env) error {
	o, err := parseEventsFlags(args, env)
	if err != nil {
		return err
	}
	if env.NewClients == nil {
		return errors.New("no cluster client configured")
	}
	c, err := env.NewClients(Conn{Kubeconfig: o.kubeconfig, Context: o.context})
	if err != nil {
		return err
	}
	ctx, cancel := env.ctx()
	defer cancel()

	pods, err := c.Kube.CoreV1().Pods(installsettings.Namespace).List(ctx, metav1.ListOptions{
		LabelSelector: egressPodSelector,
	})
	if err != nil {
		return fmt.Errorf("listing boxe-egress pods in %s: %v", installsettings.Namespace, shortErr(err))
	}
	if len(pods.Items) == 0 {
		return fmt.Errorf("no boxe-egress pods found in namespace %s", installsettings.Namespace)
	}
	names := make([]string, len(pods.Items))
	for i := range pods.Items {
		names[i] = pods.Items[i].Name
	}
	slices.Sort(names)

	logOpts := buildPodLogOptions(o)
	logs := c.logs()

	if o.follow {
		return followEvents(ctx, logs, names, logOpts, o, env)
	}
	return fetchEvents(ctx, logs, names, logOpts, o, env)
}

func buildPodLogOptions(o *eventsOpts) *corev1.PodLogOptions {
	opts := &corev1.PodLogOptions{
		Container: egressContainer,
		Follow:    o.follow,
	}
	if o.tailSet || o.since == 0 {
		t := o.tail
		opts.TailLines = &t
	}
	if o.since > 0 {
		secs := int64(o.since / time.Second)
		if secs < 1 {
			secs = 1
		}
		opts.SinceSeconds = &secs
	}
	return opts
}

type eventRecord struct {
	ev  *decisionEvent
	raw []byte
}

func fetchEvents(ctx context.Context, logs LogStreamer, pods []string, opts *corev1.PodLogOptions, o *eventsOpts, env Env) error {
	type result struct {
		pod     string
		records []eventRecord
		err     error
	}
	results := make([]result, len(pods))
	var wg sync.WaitGroup
	for i, pod := range pods {
		wg.Add(1)
		go func(idx int, podName string) {
			defer wg.Done()
			rc, err := logs.StreamLogs(ctx, installsettings.Namespace, podName, opts)
			if err != nil {
				results[idx] = result{pod: podName, err: err}
				return
			}
			defer rc.Close()
			var recs []eventRecord
			err = readLines(rc, func(line []byte) {
				ev, raw, ok := parseDecisionEvent(line)
				if ok && matchesEventFilter(ev, o) {
					recs = append(recs, eventRecord{ev: ev, raw: raw})
				}
			})
			results[idx] = result{pod: podName, records: recs, err: err}
		}(i, pod)
	}
	wg.Wait()

	var all []eventRecord
	for _, r := range results {
		if r.err != nil {
			return fmt.Errorf("reading logs from %s/%s: %v", installsettings.Namespace, r.pod, shortErr(r.err))
		}
		all = append(all, r.records...)
	}
	slices.SortStableFunc(all, func(a, b eventRecord) int {
		return strings.Compare(a.ev.Time, b.ev.Time)
	})
	for _, rec := range all {
		if err := writeEventRecord(env.Stdout, rec, o.output == "json"); err != nil {
			return err
		}
	}
	return nil
}

func followEvents(ctx context.Context, logs LogStreamer, pods []string, opts *corev1.PodLogOptions, o *eventsOpts, env Env) error {
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		errList []error
		okCount int
	)
	asJSON := o.output == "json"
	for _, pod := range pods {
		wg.Add(1)
		go func(podName string) {
			defer wg.Done()
			rc, err := logs.StreamLogs(ctx, installsettings.Namespace, podName, opts)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				mu.Lock()
				errList = append(errList, fmt.Errorf("reading logs from %s/%s: %v", installsettings.Namespace, podName, shortErr(err)))
				mu.Unlock()
				return
			}
			defer rc.Close()
			// Close the stream promptly when ctx is cancelled so ReadBytes unblocks.
			done := make(chan struct{})
			go func() {
				select {
				case <-ctx.Done():
					_ = rc.Close()
				case <-done:
				}
			}()
			defer close(done)

			mu.Lock()
			okCount++
			mu.Unlock()

			err = readLines(rc, func(line []byte) {
				ev, raw, ok := parseDecisionEvent(line)
				if !ok || !matchesEventFilter(ev, o) {
					return
				}
				mu.Lock()
				_ = writeEventRecord(env.Stdout, eventRecord{ev: ev, raw: raw}, asJSON)
				mu.Unlock()
			})
			if err != nil && ctx.Err() == nil {
				mu.Lock()
				errList = append(errList, fmt.Errorf("reading logs from %s/%s: %v", installsettings.Namespace, podName, shortErr(err)))
				mu.Unlock()
			}
		}(pod)
	}
	wg.Wait()

	if ctx.Err() != nil {
		return nil
	}
	if len(errList) > 0 {
		if okCount == 0 {
			return errList[0]
		}
		for _, err := range errList {
			fmt.Fprintf(env.Stderr, "boxectl events: warning: %v\n", err)
		}
	}
	return nil
}

func readLines(r io.Reader, fn func([]byte)) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			fn(bytes.TrimRight(line, "\r\n"))
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func parseDecisionEvent(line []byte) (*decisionEvent, []byte, bool) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, nil, false
	}
	var ev decisionEvent
	if err := json.Unmarshal(trimmed, &ev); err != nil {
		return nil, nil, false
	}
	if ev.Msg != "boxe.decision" {
		return nil, nil, false
	}
	raw := make([]byte, len(trimmed))
	copy(raw, trimmed)
	return &ev, raw, true
}

func eventOutcome(ev *decisionEvent) string {
	if ev.WouldDeny {
		return "audit"
	}
	return ev.Decision
}

func matchesEventFilter(ev *decisionEvent, o *eventsOpts) bool {
	if o.namespace != "" {
		if ev.Sandbox == nil || ev.Sandbox.Namespace != o.namespace {
			return false
		}
	}
	if o.sandbox != "" {
		if ev.Sandbox == nil {
			return false
		}
		name := ev.Sandbox.Name
		if name == "" {
			name = ev.Sandbox.SandboxName
		}
		if name != o.sandbox {
			return false
		}
	}
	if o.decision != "" && eventOutcome(ev) != o.decision {
		return false
	}
	return true
}

func writeEventRecord(w io.Writer, rec eventRecord, asJSON bool) error {
	if asJSON {
		_, err := fmt.Fprintf(w, "%s\n", rec.raw)
		return err
	}
	_, err := fmt.Fprintln(w, formatEventLine(rec.ev))
	return err
}

// formatEventLine renders one decision event as a scannable single line:
// <time>  <decision[(verdict)]>  <sandbox>  <target>  <reason>  [<policy[rule]>]
func formatEventLine(ev *decisionEvent) string {
	ts := orDash(ev.Time)
	dec := orDash(eventOutcome(ev))
	if ev.Verdict != "" {
		dec += "(" + ev.Verdict + ")"
	}
	sbx := formatEventSandbox(ev)
	target := formatEventTarget(ev)
	reason := orDash(ev.Reason)

	cols := []string{ts, dec, sbx, target, reason}
	if pol := formatEventPolicy(ev); pol != "" {
		cols = append(cols, pol)
	}
	return strings.Join(cols, "  ")
}

func formatEventSandbox(ev *decisionEvent) string {
	if ev.Sandbox != nil {
		name := ev.Sandbox.Name
		if name == "" {
			name = ev.Sandbox.SandboxName
		}
		switch {
		case ev.Sandbox.Namespace != "" && name != "":
			return ev.Sandbox.Namespace + "/" + name
		case name != "":
			return name
		case ev.Sandbox.SPIFFEID != "":
			return ev.Sandbox.SPIFFEID
		}
	}
	if ev.Peer != nil && ev.Peer.URISAN != "" {
		return ev.Peer.URISAN
	}
	return "-"
}

func formatEventTarget(ev *decisionEvent) string {
	dest := ev.Destination
	if ev.Request != nil && ev.Request.Method != "" {
		path := ev.Request.Path
		if path == "" {
			path = "/"
		}
		if dest == nil {
			return ev.Request.Method + " " + path
		}
		scheme := "https"
		defaultPort := 443
		if dest.Transport == "cleartext" || (dest.Transport == "" && dest.Port == 80) {
			scheme = "http"
			defaultPort = 80
		}
		host := dest.Host
		if host == "" {
			host = dest.SNI
		}
		if host == "" {
			host = dest.Authority
		}
		if host == "" {
			return ev.Request.Method + " " + path
		}
		hp := formatHostPort(host, dest.Port, defaultPort)
		return fmt.Sprintf("%s %s://%s%s", ev.Request.Method, scheme, hp, path)
	}

	switch ev.Stage {
	case stageConnection:
		if dest == nil {
			return "TLS -"
		}
		host := dest.Host
		if host == "" {
			host = dest.SNI
		}
		if host != "" {
			if dest.Port > 0 {
				return "TLS " + joinHostPort(host, dest.Port)
			}
			return "TLS " + host
		}
		if dest.Authority != "" {
			return "TLS " + dest.Authority
		}
		return "TLS -"
	case stageConnect:
		if dest == nil {
			return "CONNECT -"
		}
		if dest.Authority != "" {
			return "CONNECT " + dest.Authority
		}
		if dest.Host != "" {
			if dest.Port > 0 {
				return "CONNECT " + joinHostPort(dest.Host, dest.Port)
			}
			return "CONNECT " + dest.Host
		}
		return "CONNECT -"
	default:
		if dest != nil && dest.Host != "" {
			if dest.Port > 0 {
				return joinHostPort(dest.Host, dest.Port)
			}
			return dest.Host
		}
		return orDash(ev.Stage)
	}
}

func formatHostPort(host string, port, defaultPort int) string {
	// If host already includes a port (e.g. from dest.Authority), keep it as-is.
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	if port > 0 && port != defaultPort {
		return joinHostPort(host, port)
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

func joinHostPort(host string, port int) string {
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func formatEventPolicy(ev *decisionEvent) string {
	if ev.Policy == nil {
		return ""
	}
	name := ev.Policy.Name
	if ev.Policy.Namespace != "" {
		name = ev.Policy.Namespace + "/" + name
	}
	if ev.Rule != nil {
		name = fmt.Sprintf("%s[%d]", name, ev.Rule.Index)
	}
	if ev.Policy.Rejected {
		name += "(rejected)"
	}
	return name
}
