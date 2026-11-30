// Package sandboxcli implements boxectl sandbox (P5.5, P8.1): creating, inspecting, entering and deleting Sandboxes on the user's
// own kubeconfig.
//
// create writes a boxe Sandbox (sandboxes.boxe.samueltorres.github.io), as
// the user, naming a SandboxClass and, inside its bounds, an image, env,
// command and size (P8.4, D115), and waits until boxe-controller reports
// it wired: its claim bound to a pod with an identity, and a Sandbox
// Certificate recorded by boxe-node (internal/certrecord). get, list and
// create print the same summary: the SPIFFE ID, the Egress and Ingress
// Policies that select the Sandbox with their Accepted condition, ingress
// hostnames for its declared ports, and warnings. For a boxe Sandbox the
// summary is its status; for a SandboxClaim written directly (still
// supported) boxectl computes it from the cluster's objects. Either way it
// reports; the gateways and the node still enforce on their own.
//
// Nothing here sets labels, ports, security or a policy: a Sandbox names a
// class, and the class (an admin's object) decides the labels policies
// select on. Nothing here impersonates: the creator stamp and the audit log
// name the person running boxectl.
package sandboxcli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
)

// validateDomain is ingress.ValidateDomain.
func validateDomain(d string) error {
	if errs := validation.IsDNS1123Subdomain(d); len(errs) > 0 {
		return fmt.Errorf("ingress domain %q: %s", d, strings.Join(errs, "; "))
	}
	if !strings.Contains(d, ".") {
		return fmt.Errorf("ingress domain %q: want at least two labels", d)
	}
	return nil
}

// Exit codes, as the rest of boxectl.
const (
	ExitOK     = 0
	ExitFailed = 1
	ExitUsage  = 2
)

// Usage is the sandbox commands' help text.
const Usage = `boxectl sandbox creates and inspects Sandboxes on your own kubeconfig.

Usage:
  boxectl sandbox create    <name> --class <class> [--image <ref>] [--env NAME=VALUE]... [--cpu <q>] [--memory <q>] [--port <n>]...
                            [--entrypoint <cmd>] [-n <namespace>] [--no-wait] [--timeout <duration>] [-- args...]
  boxectl sandbox get       <name> [-n <namespace>]
  boxectl sandbox list      [-n <namespace>]
  boxectl sandbox delete    <name> [-n <namespace>] [--no-wait] [--timeout <duration>]
  boxectl sandbox shell     <name> [-n <namespace>] [-c <container>]
  boxectl sandbox exec      <name> [-n <namespace>] [-c <container>] [-i] [-t] -- <command> [args...]
  boxectl sandbox classes   [-n <namespace>]

Every command takes --kubeconfig, --context and -n (client-go's usual rules
otherwise: $KUBECONFIG, ~/.kube/config, the context's namespace). create,
get, list and classes take -o text|json and --ingress-domain.

The trust domain and the ingress domain come from the install's published
settings (ConfigMap boxe-system/boxe-install, readable by any authenticated
user); --ingress-domain overrides the ingress domain.

create writes a boxe Sandbox (sandboxes.boxe.samueltorres.github.io) of a
SandboxClass, which boxe-controller renders and turns into a SandboxClaim.
classes lists the classes you may use in the namespace (RBAC verb use) and
the policies each would get. get, list, delete, shell and exec also take the
name of a SandboxClaim written directly.

A Sandbox's labels, security level and policies come from its class; no
flag sets them. --port declares a TCP port the Sandbox serves (repeatable). --image, --env, --cpu and --memory must stay inside the
class's bounds, and the arguments after -- replace the image's CMD.

Exit codes: 0 done; 1 the command failed (not found, refused, timed out),
or exec's command exited non-zero (its own code); 2 bad usage.
`

// Env is what the sandbox commands read and write.
type Env struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	// NewClients builds the cluster clients. Required.
	NewClients Factory
	// Now is the clock (default time.Now).
	Now func() time.Time
	// PollInterval is how often create and delete look again (default 1s).
	PollInterval time.Duration
	// Terminal reports whether stdin is a terminal and puts it in raw mode,
	// for shell (default: os.Stdin through golang.org/x/term).
	Terminal Terminal
}

// errUsage: bad flags or arguments; the message is printed with the usage
// hint.
type errUsage struct{ msg string }

func (e errUsage) Error() string { return e.msg }

// errExit: exec's command exited with a code of its own.
type errExit struct{ code int }

func (e errExit) Error() string { return fmt.Sprintf("command exited %d", e.code) }

// errQuiet: the failure has already been printed.
var errQuiet = errors.New("failed")

// Run runs boxectl sandbox with args, the command line after "sandbox", and
// returns the exit code.
func Run(args []string, env Env) int {
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.PollInterval <= 0 {
		env.PollInterval = time.Second
	}
	if env.Terminal == nil {
		env.Terminal = stdTerminal{}
	}
	if len(args) == 0 {
		fmt.Fprint(env.Stderr, Usage)
		return ExitUsage
	}
	cmd, rest := args[0], args[1:]
	var err error
	switch cmd {
	case "create":
		err = runCreate(rest, env)
	case "get":
		err = runGet(rest, env)
	case "list":
		err = runList(rest, env)
	case "delete":
		err = runDelete(rest, env)
	case "shell":
		err = runShell(rest, env)
	case "exec":
		err = runExec(rest, env)
	case "classes":
		err = runClasses(rest, env)
	case "help", "-h", "-help", "--help":
		fmt.Fprint(env.Stdout, Usage)
		return ExitOK
	default:
		fmt.Fprintf(env.Stderr, "boxectl sandbox: unknown command %q\n\n%s", cmd, Usage)
		return ExitUsage
	}
	var exit errExit
	var usage errUsage
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return ExitOK
	case errors.As(err, &exit):
		return exit.code
	case errors.Is(err, errQuiet):
		return ExitFailed
	case errors.As(err, &usage):
		if usage.msg != "" {
			fmt.Fprintf(env.Stderr, "boxectl sandbox %s: %s\n", cmd, usage.msg)
		}
		return ExitUsage
	}
	fmt.Fprintf(env.Stderr, "boxectl sandbox %s: %v\n", cmd, err)
	return ExitFailed
}

// flags are the flags every sandbox command takes.
type flags struct {
	fs         *flag.FlagSet
	kubeconfig string
	context    string
	namespace  string
	// Set only by the commands that print a summary.
	output        *string
	ingressDomain *string
}

func newFlags(env Env, name, synopsis string) *flags {
	f := &flags{fs: flag.NewFlagSet("boxectl sandbox "+name, flag.ContinueOnError)}
	f.fs.SetOutput(env.Stderr)
	f.fs.Usage = func() {
		fmt.Fprintf(env.Stderr, "Usage: boxectl sandbox %s %s\n\nFlags:\n", name, synopsis)
		f.fs.PrintDefaults()
	}
	f.fs.StringVar(&f.kubeconfig, "kubeconfig", "", "kubeconfig `file` (default: client-go's rules, $KUBECONFIG or ~/.kube/config).")
	f.fs.StringVar(&f.context, "context", "", "kubeconfig `context` (default: the current context).")
	f.fs.StringVar(&f.namespace, "n", "", "`namespace` (default: the context's).")
	f.fs.StringVar(&f.namespace, "namespace", "", "`namespace`, as -n.")
	return f
}

// withOutput adds -o and --ingress-domain.
func (f *flags) withOutput() *flags {
	o, d := "text", ""
	f.output, f.ingressDomain = &o, &d
	f.fs.StringVar(f.output, "o", "text", "output `format`: text or json.")
	f.fs.StringVar(f.output, "output", "text", "output `format`, as -o.")
	// P5.6: the ingress domain is published (boxe-system/boxe-install);
	// the flag only overrides it.
	f.fs.StringVar(f.ingressDomain, "ingress-domain", "", "ingress `domain` the hostnames are under, overriding the install's published one (boxe-system/boxe-install).")
	return f
}

// parse parses args, letting flags and positional arguments mix, and
// returns the positional arguments. Arguments after "--" are returned
// separately and never parsed.
func (f *flags) parse(args []string) (positional, after []string, err error) {
	for i, a := range args {
		if a == "--" {
			args, after = args[:i], args[i+1:]
			break
		}
	}
	for {
		if err := f.fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, nil, err
			}
			return nil, nil, errUsage{}
		}
		if f.fs.NArg() == 0 {
			break
		}
		positional = append(positional, f.fs.Arg(0))
		args = f.fs.Args()[1:]
	}
	if f.namespace != "" {
		if errs := validation.IsDNS1123Label(f.namespace); len(errs) > 0 {
			return nil, nil, errUsage{fmt.Sprintf("-n %q: %s", f.namespace, strings.Join(errs, "; "))}
		}
	}
	if f.output != nil && *f.output != "text" && *f.output != "json" {
		return nil, nil, errUsage{fmt.Sprintf("-o %q: the output format is text or json", *f.output)}
	}
	if f.ingressDomain != nil && *f.ingressDomain != "" {
		if err := validateDomain(*f.ingressDomain); err != nil {
			return nil, nil, errUsage{"--ingress-domain: " + err.Error()}
		}
	}
	return positional, after, nil
}

// connect builds the clients and resolves the namespace. It is the only
// place the sandbox commands touch the cluster configuration.
func (f *flags) connect(env Env) (*Clients, string, error) {
	if env.NewClients == nil {
		return nil, "", errors.New("no cluster client configured")
	}
	c, err := env.NewClients(Conn{Kubeconfig: f.kubeconfig, Context: f.context})
	if err != nil {
		return nil, "", err
	}
	ns := f.namespace
	if ns == "" {
		ns = c.Namespace
	}
	if ns == "" {
		ns = "default"
	}
	return c, ns, nil
}

func (f *flags) json() bool { return f.output != nil && *f.output == "json" }

// oneName checks for exactly one positional argument, a claim name: a
// DNS-1123 label, since it becomes the last segment of the SPIFFE ID and
// the first label of every ingress hostname.
func oneName(pos []string, what string) (string, error) {
	if len(pos) != 1 {
		return "", errUsage{fmt.Sprintf("want exactly one %s, got %d arguments", what, len(pos))}
	}
	if errs := validation.IsDNS1123Label(pos[0]); len(errs) > 0 {
		return "", errUsage{fmt.Sprintf("%s %q: %s", what, pos[0], strings.Join(errs, "; "))}
	}
	return pos[0], nil
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// background is the commands' context, cancelled by an interrupt.
func background() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}
