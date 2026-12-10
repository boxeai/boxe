// Package sandboxcli implements boxectl sandbox: creating, inspecting, entering and deleting Sandboxes on the user's
// own kubeconfig.
//
// create writes a boxe Sandbox (sandboxes.boxe.ai), as
// the user, naming a SandboxClass and, inside its bounds, an image, env,
// command and size, and waits until boxe-controller reports
// it wired: its claim bound to a Running, Ready pod with an identity. get,
// list and create print the same summary: the SPIFFE ID, the Egress Policies
// that select the Sandbox with their Accepted condition, and warnings. The
// summary is the boxe Sandbox's status, which boxe-controller computes
// from its claim and the cluster's objects (ClaimSummary). It reports; the
// gateway and the fence still enforce on their own.
//
// Nothing here sets labels, security or a policy: a Sandbox names a
// class, and the class (an admin's object) decides the labels policies
// select on. Nothing here impersonates: the audit log names the person
// running boxectl.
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

// Exit codes, as the rest of boxectl.
const (
	ExitOK     = 0
	ExitFailed = 1
	ExitUsage  = 2
)

// Usage is the sandbox commands' help text.
const Usage = `boxectl sandbox creates and inspects Sandboxes on your own kubeconfig.

Usage:
  boxectl sandbox create    <name> --class <class> [--from-snapshot <snap>] [--image <ref>] [--env NAME=VALUE]... [--cpu <q>] [--memory <q>]
                            [--ttl <duration>] [--entrypoint <cmd>] [-n <namespace>] [--no-wait] [--timeout <duration>] [-- args...]
  boxectl sandbox run       [name] --class <class> [--image <ref>] [--env NAME=VALUE]... [--cpu <q>] [--memory <q>]
                            [--ttl <duration>] [--entrypoint <cmd>] [-n <namespace>] [--timeout <duration>] [-c <container>] [-i] [-t] [--keep] -- <command> [args...]
  boxectl sandbox cp        [-n <namespace>] [-c <container>] <src> <dst>
  boxectl sandbox get       <name> [-n <namespace>]
  boxectl sandbox list      [-n <namespace>]
  boxectl sandbox delete    <name> [-n <namespace>] [--no-wait] [--timeout <duration>]
  boxectl sandbox snapshot  <name> --from <sandbox> [-n <namespace>] [--no-wait] [--timeout <duration>]
  boxectl sandbox pause     <name> [-n <namespace>]
  boxectl sandbox resume    <name> [-n <namespace>]
  boxectl sandbox shell     <name> [-n <namespace>] [-c <container>]
  boxectl sandbox exec      <name> [-n <namespace>] [-c <container>] [-i] [-t] -- <command> [args...]
  boxectl sandbox classes   [-n <namespace>]

Every command takes --kubeconfig, --context and -n (client-go's usual rules
otherwise: $KUBECONFIG, ~/.kube/config, the context's namespace). create,
get, list and classes take -o text|json.

create writes a boxe Sandbox (sandboxes.boxe.ai) of a
SandboxClass, which boxe-controller renders into a Firecracker Anchor Pod.
classes lists the classes you may use in the namespace (RBAC verb use) and
the policies each would get. get, list, delete, shell and exec take a boxe
Sandbox's name; get and list print the status boxe-controller writes.

A Sandbox's labels, security level and policies come from its class; no
flag sets them. --image, --env, --cpu and --memory must stay inside the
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
	// PollInterval is how often create and delete look again (default 1s).
	PollInterval time.Duration
	// Terminal reports whether stdin is a terminal and puts it in raw mode,
	// for shell (default: os.Stdin through golang.org/x/term).
	Terminal Terminal
	// Context, if set, replaces the default SIGINT-cancellable context
	// (for tests).
	Context context.Context
}

// errUsage: bad flags or arguments; the message is printed with the usage
// hint.
type errUsage struct{ msg string }

func (e errUsage) Error() string { return e.msg }

// errExit: exec's command exited with a code of its own.
type errExit struct{ code int }

func (e errExit) Error() string { return fmt.Sprintf("command exited %d", e.code) }

// Run runs boxectl sandbox with args, the command line after "sandbox", and
// returns the exit code.
func Run(args []string, env Env) int {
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
	case "run":
		err = runSandboxRun(rest, env)
	case "cp":
		err = runCp(rest, env)
	case "get":
		err = runGet(rest, env)
	case "list":
		err = runList(rest, env)
	case "delete":
		err = runDelete(rest, env)
	case "snapshot":
		err = runSnapshot(rest, env)
	case "pause":
		err = runPause(rest, env, true)
	case "resume":
		err = runPause(rest, env, false)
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
	output *string
}

func newFlags(env Env, name, synopsis string) *flags {
	return newCommandFlags(env, "sandbox "+name, synopsis)
}

// newCommandFlags is newFlags for a command named in full after "boxectl":
// "sandbox get", or the top-level "doctor".
func newCommandFlags(env Env, command, synopsis string) *flags {
	f := &flags{fs: flag.NewFlagSet("boxectl "+command, flag.ContinueOnError)}
	f.fs.SetOutput(env.Stderr)
	f.fs.Usage = func() {
		fmt.Fprintf(env.Stderr, "Usage: boxectl %s %s\n\nFlags:\n", command, synopsis)
		f.fs.PrintDefaults()
	}
	f.fs.StringVar(&f.kubeconfig, "kubeconfig", "", "kubeconfig `file` (default: client-go's rules, $KUBECONFIG or ~/.kube/config).")
	f.fs.StringVar(&f.context, "context", "", "kubeconfig `context` (default: the current context).")
	f.fs.StringVar(&f.namespace, "n", "", "`namespace` (default: the context's).")
	f.fs.StringVar(&f.namespace, "namespace", "", "`namespace`, as -n.")
	return f
}

// withOutput adds -o.
func (f *flags) withOutput() *flags {
	o := "text"
	f.output = &o
	f.fs.StringVar(f.output, "o", "text", "output `format`: text or json.")
	f.fs.StringVar(f.output, "output", "text", "output `format`, as -o.")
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

// oneName checks for exactly one positional argument, a Sandbox name: a
// DNS-1123 label, since it becomes the last segment of the SPIFFE ID.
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

func (e Env) ctx() (context.Context, context.CancelFunc) {
	if e.Context != nil {
		return context.WithCancel(e.Context)
	}
	return background()
}
