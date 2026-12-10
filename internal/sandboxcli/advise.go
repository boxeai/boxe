package sandboxcli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/yaml"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/advise"
	"github.com/boxeai/boxe/internal/installsettings"
	"github.com/boxeai/boxe/internal/sandboxrender"
)

const adviseHelp = `Synthesises a minimal EgressPolicy from denied and Audit would-deny
boxe.decision events.

Reads live events from boxe-egress pods in boxe-system (using your kubeconfig),
or offline from an NDJSON events file / stdin via --events <file|-> (for
example: boxectl events -o json | boxectl advise --events -).

Prints the proposed EgressPolicy YAML (or JSON with -o json) to stdout and
summary notes to stderr.`

type adviseOpts struct {
	kubeconfig string
	context    string
	namespace  string
	sandbox    string
	eventsFile string
	name       string
	selector   string
	mode       string
	tail       int64
	tailSet    bool
	since      time.Duration
	output     string
}

// RunAdvise runs "boxectl advise" with args (after "advise") and returns its exit code.
func RunAdvise(args []string, env Env) int {
	err := runAdvise(args, env)
	var usage errUsage
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return ExitOK
	case errors.As(err, &usage):
		if usage.msg != "" {
			fmt.Fprintf(env.Stderr, "boxectl advise: %s\n", usage.msg)
		}
		return ExitUsage
	}
	fmt.Fprintf(env.Stderr, "boxectl advise: %v\n", err)
	return ExitFailed
}

func parseAdviseFlags(args []string, env Env) (*adviseOpts, error) {
	o := &adviseOpts{output: "yaml", tail: 500, mode: string(v1alpha1.EnforcementModeEnforce)}
	fs := flag.NewFlagSet("boxectl advise", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(env.Stderr, "Usage: boxectl advise [--sandbox <name>] [-n <namespace>] [--events <file|->] [--name <policy>] [--selector k=v,...] [--mode Enforce|Audit] [--tail <n>] [--since <duration>] [-o yaml|json]\n\n%s\n\nFlags:\n", adviseHelp)
		fs.PrintDefaults()
	}
	fs.StringVar(&o.kubeconfig, "kubeconfig", "", "kubeconfig `file` (for live cluster reads).")
	fs.StringVar(&o.context, "context", "", "kubeconfig `context` (for live cluster reads).")
	fs.StringVar(&o.namespace, "n", "", "Sandbox and policy `namespace`.")
	fs.StringVar(&o.namespace, "namespace", "", "Sandbox and policy `namespace`, as -n.")
	fs.StringVar(&o.sandbox, "sandbox", "", "filter events for Sandbox `name`.")
	fs.StringVar(&o.eventsFile, "events", "", "read NDJSON boxe.decision events offline from `file` or - for stdin.")
	fs.StringVar(&o.name, "name", "", "generated EgressPolicy `name` (default: <sandbox>-advised or advised-policy).")
	fs.StringVar(&o.selector, "selector", "", "sandboxSelector matchLabels as `k=v,...` (default: the Sandbox's boxe.dev/class or boxe.dev/sandbox).")
	fs.StringVar(&o.mode, "mode", string(v1alpha1.EnforcementModeEnforce), "policy `mode`: Enforce or Audit.")
	fs.Int64Var(&o.tail, "tail", 500, "recent log `lines` to read per boxe-egress pod.")
	fs.DurationVar(&o.since, "since", 0, "only read logs newer than `duration` (e.g. 10m, 1h).")
	fs.StringVar(&o.output, "o", "yaml", "output `format`: yaml or json.")
	fs.StringVar(&o.output, "output", "yaml", "output `format`, as -o.")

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
		return nil, errUsage{fmt.Sprintf("unexpected argument %q", positional[0])}
	}
	fs.Visit(func(fl *flag.Flag) {
		if fl.Name == "tail" {
			o.tailSet = true
		}
	})
	if o.output != "yaml" && o.output != "json" {
		return nil, errUsage{fmt.Sprintf("-o %q: output format must be yaml or json", o.output)}
	}
	if o.mode != string(v1alpha1.EnforcementModeEnforce) && o.mode != string(v1alpha1.EnforcementModeAudit) {
		return nil, errUsage{fmt.Sprintf("--mode %q: must be Enforce or Audit", o.mode)}
	}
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
	if o.name != "" {
		if errs := validation.IsDNS1123Subdomain(o.name); len(errs) > 0 {
			return nil, errUsage{fmt.Sprintf("--name %q: %s", o.name, strings.Join(errs, "; "))}
		}
	}
	if o.eventsFile != "" && (o.kubeconfig != "" || o.context != "") {
		return nil, errUsage{"--events cannot be combined with --kubeconfig or --context"}
	}
	if o.tail <= 0 {
		return nil, errUsage{"--tail must be positive"}
	}
	if o.since < 0 {
		return nil, errUsage{"--since must not be negative"}
	}
	return o, nil
}

func runAdvise(args []string, env Env) error {
	o, err := parseAdviseFlags(args, env)
	if err != nil {
		return err
	}

	var selector map[string]string
	if strings.TrimSpace(o.selector) != "" {
		selector, err = labels.ConvertSelectorToLabelsMap(o.selector)
		if err != nil {
			return errUsage{fmt.Sprintf("--selector %q: %v", o.selector, err)}
		}
	}

	var events []advise.Event
	ns := o.namespace

	if o.eventsFile != "" {
		var r io.Reader
		if o.eventsFile == "-" {
			r = env.Stdin
		} else {
			f, err := os.Open(o.eventsFile)
			if err != nil {
				return fmt.Errorf("reading %s: %w", o.eventsFile, err)
			}
			defer func() { _ = f.Close() }()
			r = f
		}
		events, err = collectAdviseEvents(r, o.namespace, o.sandbox)
		if err != nil {
			return err
		}
	} else {
		if env.NewClients == nil {
			return errors.New("no cluster client configured")
		}
		c, err := env.NewClients(Conn{Kubeconfig: o.kubeconfig, Context: o.context})
		if err != nil {
			return err
		}
		if ns == "" && o.sandbox != "" {
			ns = c.Namespace
		}
		ctx, cancel := env.ctx()
		defer cancel()

		// If --sandbox is given and --selector was not explicitly set, try to
		// read the Sandbox's class label so the generated policy selects its class.
		if o.sandbox != "" && len(selector) == 0 {
			lookupNS := ns
			if lookupNS == "" {
				lookupNS = "default"
			}
			if sb, err := c.getBoxe(ctx, lookupNS, o.sandbox); err == nil && sb.Spec.ClassName != "" {
				selector = map[string]string{sandboxrender.LabelClass: sb.Spec.ClassName}
			}
		}

		events, err = collectClusterAdviseEvents(ctx, c, o, ns)
		if err != nil {
			return err
		}
	}

	// Infer namespace and selector from observed events if still unset.
	if ns == "" {
		for _, ev := range events {
			if ev.Sandbox != nil && ev.Sandbox.Namespace != "" {
				ns = ev.Sandbox.Namespace
				break
			}
		}
		if ns == "" {
			ns = "default"
		}
	}
	if len(selector) == 0 {
		if o.sandbox != "" {
			selector = map[string]string{sandboxrender.LabelSandbox: o.sandbox}
		} else {
			for _, ev := range events {
				if ev.Sandbox != nil && ev.Sandbox.Name != "" {
					selector = map[string]string{sandboxrender.LabelSandbox: ev.Sandbox.Name}
					break
				}
			}
		}
	}

	name := o.name
	if name == "" {
		if o.sandbox != "" {
			name = o.sandbox + "-advised"
		} else {
			name = "advised-policy"
		}
	}

	res, err := advise.Advise(events, advise.Options{
		Name:      name,
		Namespace: ns,
		Selector:  selector,
		Mode:      v1alpha1.EnforcementMode(o.mode),
	})
	if err != nil {
		return err
	}
	if len(res.Policy.Spec.Rules) == 0 {
		fmt.Fprintf(env.Stderr, "No denied or audit would-deny events matched (considered %d, skipped %d).\n",
			res.EventsConsidered, res.EventsSkipped)
		for _, n := range res.Notes {
			fmt.Fprintf(env.Stderr, "note: %s\n", n)
		}
		return nil
	}

	if o.output == "json" {
		if err := writeJSON(env.Stdout, res.Policy); err != nil {
			return err
		}
	} else {
		raw, err := json.Marshal(res.Policy)
		if err != nil {
			return err
		}
		yml, err := yaml.JSONToYAML(raw)
		if err != nil {
			return err
		}
		if _, err := env.Stdout.Write(yml); err != nil {
			return err
		}
	}

	fmt.Fprintf(env.Stderr, "Generated EgressPolicy %s/%s with %d rule(s) from %d event(s) (skipped %d).\n",
		res.Policy.Namespace, res.Policy.Name, len(res.Policy.Spec.Rules), res.EventsConsidered, res.EventsSkipped)
	for _, n := range res.Notes {
		fmt.Fprintf(env.Stderr, "note: %s\n", n)
	}
	return nil
}

func collectAdviseEvents(r io.Reader, ns, sandbox string) ([]advise.Event, error) {
	filter := &eventsOpts{namespace: ns, sandbox: sandbox}
	var out []advise.Event
	err := readLines(r, func(line []byte) {
		ev, _, ok := parseDecisionEvent(line)
		if !ok || !matchesEventFilter(ev, filter) {
			return
		}
		out = append(out, toAdviseEvent(ev))
	})
	return out, err
}

func collectClusterAdviseEvents(ctx context.Context, c *Clients, o *adviseOpts, ns string) ([]advise.Event, error) {
	pods, err := c.Kube.CoreV1().Pods(installsettings.Namespace).List(ctx, metav1.ListOptions{
		LabelSelector: egressPodSelector,
	})
	if err != nil {
		return nil, fmt.Errorf("listing boxe-egress pods in %s: %w", installsettings.Namespace, shortErr(err))
	}
	if len(pods.Items) == 0 {
		return nil, fmt.Errorf("no boxe-egress pods found in namespace %s", installsettings.Namespace)
	}
	names := make([]string, len(pods.Items))
	for i := range pods.Items {
		names[i] = pods.Items[i].Name
	}
	slices.Sort(names)

	evOpts := &eventsOpts{
		namespace: ns,
		sandbox:   o.sandbox,
		tail:      o.tail,
		tailSet:   o.tailSet,
		since:     o.since,
	}
	logOpts := buildPodLogOptions(evOpts)
	logs := c.logs()

	type result struct {
		pod    string
		events []advise.Event
		err    error
	}
	results := make([]result, len(names))
	var wg sync.WaitGroup
	for i, pod := range names {
		wg.Add(1)
		go func(idx int, podName string) {
			defer wg.Done()
			rc, err := logs.StreamLogs(ctx, installsettings.Namespace, podName, logOpts)
			if err != nil {
				results[idx] = result{pod: podName, err: err}
				return
			}
			defer func() { _ = rc.Close() }()
			evs, err := collectAdviseEvents(rc, ns, o.sandbox)
			results[idx] = result{pod: podName, events: evs, err: err}
		}(i, pod)
	}
	wg.Wait()

	var all []advise.Event
	for _, r := range results {
		if r.err != nil {
			return nil, fmt.Errorf("reading logs from %s/%s: %w", installsettings.Namespace, r.pod, shortErr(r.err))
		}
		all = append(all, r.events...)
	}
	return all, nil
}

func toAdviseEvent(ev *decisionEvent) advise.Event {
	out := advise.Event{
		Stage:     ev.Stage,
		Decision:  ev.Decision,
		Reason:    ev.Reason,
		WouldDeny: ev.WouldDeny,
	}
	if ev.Sandbox != nil {
		out.Sandbox = &advise.SandboxRef{
			Namespace:   ev.Sandbox.Namespace,
			Name:        ev.Sandbox.Name,
			SandboxName: ev.Sandbox.SandboxName,
		}
	}
	if ev.Destination != nil {
		out.Destination = &advise.Destination{
			Authority: ev.Destination.Authority,
			Host:      ev.Destination.Host,
			Port:      ev.Destination.Port,
			SNI:       ev.Destination.SNI,
			Transport: ev.Destination.Transport,
		}
	}
	if ev.Request != nil {
		out.Request = &advise.Request{
			Method: ev.Request.Method,
			Path:   ev.Request.Path,
		}
	}
	return out
}
