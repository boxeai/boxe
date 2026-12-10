package sandboxcli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
)

func runSandboxRun(args []string, env Env) error {
	f := newFlags(env, "run", "[name] --class <class> [--image <ref>] [--env NAME=VALUE]... [--cpu <q>] [--memory <q>] [--ttl <duration>] [--entrypoint <cmd>] [-n <namespace>] [--timeout <duration>] [-c <container>] [-i] [-t] [--keep] -- <command> [args...]")
	var o createOpts
	f.fs.StringVar(&o.class, "class", "", "the SandboxClass to make the Sandbox from (required).")
	f.fs.StringVar(&o.image, "image", "", "the image to run instead of the class's default; the class must allow it.")
	f.fs.Var(&o.env, "env", "`NAME=VALUE` to add to the Sandbox's environment (repeatable); a name the class sets is refused.")
	f.fs.StringVar(&o.cpu, "cpu", "", "CPU `quantity` instead of the class's default, at most its max.")
	f.fs.StringVar(&o.memory, "memory", "", "memory `quantity` instead of the class's default, at most its max.")
	f.fs.DurationVar(&o.ttl, "ttl", 0, "how long the Sandbox may live before boxe-controller deletes it (at most the class's maxLifetime).")
	f.fs.StringVar(&o.entrypoint, "entrypoint", "", "the `command` to run instead of the image's ENTRYPOINT.")
	f.fs.DurationVar(&o.timeout, "timeout", defaultTimeout, "how long to wait for the Sandbox to be bound and Ready.")
	container := f.fs.String("c", "", "`container` (default: the pod's default container, else its first).")
	stdin := f.fs.Bool("i", false, "pass stdin to the command.")
	tty := f.fs.Bool("t", false, "allocate a TTY (with -i and a terminal on stdin).")
	keep := f.fs.Bool("keep", false, "keep the Sandbox after the command exits instead of deleting it.")

	pos, after, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return errUsage{fmt.Sprintf("want at most one Sandbox name, got %d arguments", len(pos))}
	}
	var name string
	if len(pos) == 1 {
		if errs := validation.IsDNS1123Label(pos[0]); len(errs) > 0 {
			return errUsage{fmt.Sprintf("Sandbox name %q: %s", pos[0], strings.Join(errs, "; "))}
		}
		name = pos[0]
	} else {
		name, err = randomRunName()
		if err != nil {
			return fmt.Errorf("generating Sandbox name: %w", err)
		}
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
	if len(after) == 0 {
		return errUsage{"no command: boxectl sandbox run --class <class> -- <command> [args...]"}
	}

	c, ns, err := f.connect(env)
	if err != nil {
		return err
	}
	ctx, cancel := env.ctx()
	defer cancel()

	req := CreateRequest{Namespace: ns, Name: name, Class: o.class, Image: o.image, Env: o.env, CPU: o.cpu, Memory: o.memory, TTL: o.ttl}
	if o.entrypoint != "" {
		req.Command = []string{o.entrypoint}
	}
	if err := c.CreateSandbox(ctx, req); err != nil {
		return err
	}
	fmt.Fprintf(env.Stderr, "Sandbox %s/%s created from class %s\n", ns, name, o.class)

	if !*keep {
		defer func() {
			// Use a fresh context so Ctrl-C still cleans up the ephemeral Sandbox.
			dctx, dcancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer dcancel()
			if derr := c.deleteSandbox(dctx, ns, name); derr != nil {
				fmt.Fprintf(env.Stderr, "warning: could not delete Sandbox %s/%s: %v\n", ns, name, derr)
			}
		}()
	}

	if _, err := waitSandboxReady(ctx, c, ns, name, o.timeout, env.PollInterval); err != nil {
		return err
	}
	return execInConnected(ctx, c, ns, env, name, *container, after, *stdin, *tty && *stdin && env.Terminal.IsTerminal(env.Stdin))
}

func randomRunName() (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "run-" + hex.EncodeToString(b[:]), nil
}
