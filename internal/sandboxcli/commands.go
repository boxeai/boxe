package sandboxcli

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/boxeai/boxe/api/v1alpha1"
)

const defaultTimeout = 5 * time.Minute

// envFlag collects repeated --env NAME=VALUE flags.
type envFlag []v1alpha1.EnvVar

func (e *envFlag) String() string { return "" }
func (e *envFlag) Set(v string) error {
	name, value, ok := strings.Cut(v, "=")
	if !ok || name == "" {
		return fmt.Errorf("want NAME=VALUE, got %q", v)
	}
	*e = append(*e, v1alpha1.EnvVar{Name: name, Value: value})
	return nil
}

// createOpts are create's choices.
type createOpts struct {
	class, fromSnapshot, image, entrypoint, cpu, memory string
	env                                                 envFlag
	ttl                                                 time.Duration
	noWait                                              bool
	timeout                                             time.Duration
}

// createFlags defines create's flags. TestCreateFlagSet lists them: none
// may set labels, annotations, security, a policy or anything else the
// class decides.
func createFlags(env Env) (*flags, *createOpts) {
	f := newFlags(env, "create", "<name> --class <class> [--from-snapshot <snap>] [--image <ref>] [--env NAME=VALUE]... [--cpu <q>] [--memory <q>] [--ttl <duration>] [--entrypoint <cmd>] [-n <namespace>] [--no-wait] [--timeout <duration>] [-- args...]").withOutput()
	o := &createOpts{}
	f.fs.StringVar(&o.class, "class", "", "the SandboxClass to make the Sandbox from (required): it decides the Sandbox's labels, and so its policies, and its security level.")
	f.fs.StringVar(&o.fromSnapshot, "from-snapshot", "", "Ready SandboxSnapshot name in the same namespace to restore (template resume or live fork).")
	f.fs.StringVar(&o.image, "image", "", "the image to run instead of the class's default; the class must allow it.")
	f.fs.Var(&o.env, "env", "`NAME=VALUE` to add to the Sandbox's environment (repeatable); a name the class sets is refused.")
	f.fs.StringVar(&o.cpu, "cpu", "", "CPU `quantity` instead of the class's default, at most its max.")
	f.fs.StringVar(&o.memory, "memory", "", "memory `quantity` instead of the class's default, at most its max.")
	f.fs.DurationVar(&o.ttl, "ttl", 0, "how long the Sandbox may live before boxe-controller deletes it (at most the class's maxLifetime).")
	f.fs.StringVar(&o.entrypoint, "entrypoint", "", "the `command` to run instead of the image's ENTRYPOINT; the arguments after -- replace its CMD.")
	f.fs.BoolVar(&o.noWait, "no-wait", false, "return once the Sandbox is created, without waiting for it.")
	f.fs.DurationVar(&o.timeout, "timeout", defaultTimeout, "how long to wait for the Sandbox to be bound and Ready.")
	return f, o
}

func runCreate(args []string, env Env) error {
	f, o := createFlags(env)
	pos, after, err := f.parse(args)
	if err != nil {
		return err
	}
	name, err := oneName(pos, "Sandbox name")
	if err != nil {
		return err
	}
	if o.class == "" {
		return errUsage{"--class is required (boxectl sandbox classes lists the classes you may use)"}
	}
	if o.timeout <= 0 {
		return errUsage{"--timeout must be positive"}
	}
	if o.ttl < 0 {
		return errUsage{"--ttl must be positive"}
	}
	c, ns, err := f.connect(env)
	if err != nil {
		return err
	}
	ctx, cancel := background()
	defer cancel()

	// DECISION: what follows -- replaces the image's CMD (args), and
	// --entrypoint its ENTRYPOINT, as docker run does: an image's own
	// entrypoint (boxe-guest-init in the base image) keeps running unless
	// asked otherwise.
	req := CreateRequest{Namespace: ns, Name: name, Class: o.class, FromSnapshot: o.fromSnapshot, Image: o.image, Env: o.env, CPU: o.cpu, Memory: o.memory, TTL: o.ttl, Args: after}
	if o.entrypoint != "" {
		req.Command = []string{o.entrypoint}
	}
	if err := c.CreateSandbox(ctx, req); err != nil {
		return err
	}
	fmt.Fprintf(env.Stderr, "Sandbox %s/%s created from class %s\n", ns, name, o.class)
	if o.noWait {
		return nil
	}

	fmt.Fprintf(env.Stderr, "waiting up to %s for the Sandbox to be bound and Ready\n", o.timeout)
	last, err := waitSandboxReady(ctx, c, ns, name, o.timeout, env.PollInterval)
	if err != nil {
		if last.Name != "" {
			_ = printSummary(env, f, last)
		}
		return err
	}
	return printSummary(env, f, last)
}

func waitSandboxReady(ctx context.Context, c *Clients, ns, name string, timeout, pollInterval time.Duration) (Summary, error) {
	wctx, wcancel := context.WithTimeout(ctx, timeout)
	defer wcancel()
	// Look again as soon as the Sandbox changes; the poll is the fallback
	// when the watch cannot be opened or drops.
	changed := c.watchBoxe(wctx, ns, name)
	var last Summary
	for {
		got, err := c.getBoxe(wctx, ns, name)
		switch {
		case err == nil:
			last = SummaryOfSandbox(got)
			if ready(last) {
				return last, nil
			}
			if cond := podFailed(last); cond != nil && got.Status.ObservedGeneration >= got.Generation {
				return last, fmt.Errorf("boxe-controller created no Pod for Sandbox %s/%s (%s): %s; the Sandbox stays (boxectl sandbox delete %s -n %s removes it)",
					ns, name, cond.Reason, cond.Message, name, ns)
			}
		case apierrors.IsNotFound(err):
			return last, fmt.Errorf("Sandbox %s/%s disappeared while waiting", ns, name)
		case wctx.Err() == nil && isPermanentAPI(err):
			return last, fmt.Errorf("reading Sandbox %s/%s: %w", ns, name, shortErr(err))
		}
		select {
		case <-wctx.Done():
			if ctx.Err() != nil {
				return Summary{}, errors.New("interrupted; the Sandbox stays")
			}
			return last, fmt.Errorf("timed out after %s waiting for %s; the Sandbox stays (boxectl sandbox delete %s -n %s removes it)",
				timeout, pending(last), name, ns)
		case <-changed:
		case <-time.After(pollInterval):
		}
	}
}

// pending names what create is still waiting for.
func pending(s Summary) string {
	switch {
	case s.Name == "":
		return "the Sandbox to be readable"
	case s.State == "NotReported":
		return "boxe-controller to report on the Sandbox"
	case !s.Bound:
		return "the Sandbox to be bound to a Pod"
	default:
		return "the Sandbox pod to be Running and Ready"
	}
}

func isPermanentAPI(err error) bool {
	return apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err)
}

// refused explains a refused create with the API server's own reason.
func refused(err error, ns, name string) error {
	msg := err.Error()
	if s, ok := err.(apierrors.APIStatus); ok && s.Status().Message != "" {
		msg = s.Status().Message
	}
	switch {
	case apierrors.IsAlreadyExists(err):
		return fmt.Errorf("a Sandbox named %q already exists in %s", name, ns)
	case strings.Contains(msg, "ValidatingAdmissionPolicy") || strings.Contains(msg, "MutatingAdmissionPolicy") ||
		strings.Contains(msg, "admission webhook") || strings.Contains(msg, "denied request") || strings.Contains(msg, "denied the request"):
		return fmt.Errorf("admission refused the Sandbox: %s", msg)
	case apierrors.IsForbidden(err):
		return fmt.Errorf("not allowed to create Sandboxes (%s) in %s: %s", BoxeSandboxGVR.GroupResource(), ns, msg)
	case apierrors.IsInvalid(err):
		return fmt.Errorf("the API server refused the Sandbox as invalid: %s", msg)
	case meta.IsNoMatchError(err) || apierrors.IsNotFound(err):
		return fmt.Errorf("this cluster has no boxe Sandbox kind (%s): install boxe's CRDs", BoxeSandboxGVR.GroupResource())
	}
	return fmt.Errorf("creating Sandbox %s/%s: %s", ns, name, msg)
}

// get, list, delete, shell and exec take a boxe Sandbox's name. Its
// summary is its status, as boxe-controller wrote it.
func runGet(args []string, env Env) error {
	f := newFlags(env, "get", "<name> [-n <namespace>] [-o text|json]").withOutput()
	pos, after, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(after) > 0 {
		return errUsage{"get takes no command"}
	}
	name, err := oneName(pos, "Sandbox name")
	if err != nil {
		return err
	}
	c, ns, err := f.connect(env)
	if err != nil {
		return err
	}
	ctx, cancel := background()
	defer cancel()
	sb, err := c.getBoxe(ctx, ns, name)
	if err != nil {
		return boxeErr(err, ns, name)
	}
	return printSummary(env, f, SummaryOfSandbox(sb))
}

// boxeErr explains a failed read of boxe Sandbox ns/name.
func boxeErr(err error, ns, name string) error {
	if noBoxe(err) {
		return fmt.Errorf("no Sandbox %q in namespace %s", name, ns)
	}
	return fmt.Errorf("reading Sandbox %s/%s: %w", ns, name, shortErr(err))
}

func runList(args []string, env Env) error {
	f := newFlags(env, "list", "[-n <namespace>] [-o text|json]").withOutput()
	pos, after, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || len(after) > 0 {
		return errUsage{"list takes no arguments"}
	}
	c, ns, err := f.connect(env)
	if err != nil {
		return err
	}
	ctx, cancel := background()
	defer cancel()
	var out []Summary
	boxes, err := c.Dynamic.Resource(BoxeSandboxGVR).Namespace(ns).List(ctx, metav1.ListOptions{})
	switch {
	case err == nil:
		for i := range boxes.Items {
			var sb v1alpha1.Sandbox
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(boxes.Items[i].Object, &sb); err != nil {
				return fmt.Errorf("Sandbox %s: %w", boxes.Items[i].GetName(), err)
			}
			out = append(out, SummaryOfSandbox(&sb))
		}
	case !noBoxe(err):
		return fmt.Errorf("listing Sandboxes in %s: %w", ns, shortErr(err))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if f.json() {
		if out == nil {
			out = []Summary{}
		}
		return writeJSON(env.Stdout, out)
	}
	printList(env.Stdout, ns, out)
	return nil
}

func runDelete(args []string, env Env) error {
	f := newFlags(env, "delete", "<name> [-n <namespace>] [--no-wait] [--timeout <duration>]")
	noWait := f.fs.Bool("no-wait", false, "return once the deletion is accepted.")
	timeout := f.fs.Duration("timeout", 2*time.Minute, "how long to wait for the Sandbox and its Pod to be gone.")
	pos, after, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(after) > 0 {
		return errUsage{"delete takes no command"}
	}
	name, err := oneName(pos, "Sandbox name")
	if err != nil {
		return err
	}
	if *timeout <= 0 {
		return errUsage{"--timeout must be positive"}
	}
	c, ns, err := f.connect(env)
	if err != nil {
		return err
	}
	ctx, cancel := background()
	defer cancel()
	if err := c.deleteSandbox(ctx, ns, name); err != nil {
		return err
	}
	if !*noWait {
		wctx, wcancel := context.WithTimeout(ctx, *timeout)
		defer wcancel()
		for {
			_, err := c.Dynamic.Resource(BoxeSandboxGVR).Namespace(ns).Get(wctx, name, metav1.GetOptions{})
			if apierrors.IsNotFound(err) {
				break
			}
			select {
			case <-wctx.Done():
				return fmt.Errorf("timed out after %s waiting for Sandbox %s/%s to be gone", *timeout, ns, name)
			case <-time.After(env.PollInterval):
			}
		}
	}
	fmt.Fprintf(env.Stdout, "Sandbox %s/%s deleted\n", ns, name)
	return nil
}
