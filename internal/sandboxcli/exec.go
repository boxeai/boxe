package sandboxcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/remotecommand"
	utilexec "k8s.io/client-go/util/exec"

	"golang.org/x/term"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
)

// Terminal is the local terminal, for shell's TTY.
type Terminal interface {
	// IsTerminal reports whether r is a terminal.
	IsTerminal(r io.Reader) bool
	// MakeRaw puts r in raw mode and returns the function that restores it.
	MakeRaw(r io.Reader) (restore func(), err error)
	// Size is r's size, or nil when unknown.
	Size(r io.Reader) *remotecommand.TerminalSize
}

type stdTerminal struct{}

func fd(r io.Reader) (int, bool) {
	f, ok := r.(*os.File)
	if !ok {
		return 0, false
	}
	return int(f.Fd()), true
}

func (stdTerminal) IsTerminal(r io.Reader) bool {
	d, ok := fd(r)
	return ok && term.IsTerminal(d)
}

func (stdTerminal) MakeRaw(r io.Reader) (func(), error) {
	d, ok := fd(r)
	if !ok {
		return func() {}, nil
	}
	st, err := term.MakeRaw(d)
	if err != nil {
		return nil, err
	}
	return func() { _ = term.Restore(d, st) }, nil
}

func (stdTerminal) Size(r io.Reader) *remotecommand.TerminalSize {
	d, ok := fd(r)
	if !ok {
		return nil
	}
	w, h, err := term.GetSize(d)
	if err != nil {
		return nil
	}
	return &remotecommand.TerminalSize{Width: uint16(w), Height: uint16(h)}
}

// oneSize is a TerminalSizeQueue that reports one size, then none.
type oneSize struct{ size *remotecommand.TerminalSize }

func (q *oneSize) Next() *remotecommand.TerminalSize {
	s := q.size
	q.size = nil
	return s
}

// shellCommand starts the Guest's bash if it has one, else sh.
var shellCommand = []string{"/bin/sh", "-c", "if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi"}

func runShell(args []string, env Env) error {
	f := newFlags(env, "shell", "<name> [-n <namespace>] [-c <container>]")
	container := f.fs.String("c", "", "`container` (default: the pod's default container, else its first).")
	pos, after, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(after) > 0 {
		return errUsage{"shell takes no command; use exec"}
	}
	name, err := oneName(pos, "claim name")
	if err != nil {
		return err
	}
	tty := env.Terminal.IsTerminal(env.Stdin)
	return execIn(f, env, name, *container, shellCommand, true, tty)
}

func runExec(args []string, env Env) error {
	f := newFlags(env, "exec", "<name> [-n <namespace>] [-c <container>] [-i] [-t] -- <command> [args...]")
	container := f.fs.String("c", "", "`container` (default: the pod's default container, else its first).")
	stdin := f.fs.Bool("i", false, "pass stdin to the command.")
	tty := f.fs.Bool("t", false, "allocate a TTY (with -i and a terminal on stdin).")
	pos, after, err := f.parse(args)
	if err != nil {
		return err
	}
	name, err := oneName(pos, "claim name")
	if err != nil {
		return err
	}
	if len(after) == 0 {
		return errUsage{"no command: boxectl sandbox exec <name> -- <command> [args...]"}
	}
	return execIn(f, env, name, *container, after, *stdin, *tty && *stdin && env.Terminal.IsTerminal(env.Stdin))
}

// execIn runs command in the claim's bound pod through pods/exec, as the
// user.
func execIn(f *flags, env Env, name, container string, command []string, stdin, tty bool) error {
	c, ns, err := f.connect(env)
	if err != nil {
		return err
	}
	ctx, cancel := background()
	defer cancel()
	pod, err := boundPod(ctx, c, ns, name)
	if err != nil {
		return err
	}
	if container == "" {
		container = defaultContainer(pod)
	}
	s := Streams{Stdout: env.Stdout, Stderr: env.Stderr, TTY: tty}
	if stdin {
		s.Stdin = env.Stdin
	}
	if tty {
		s.Size = &oneSize{env.Terminal.Size(env.Stdin)}
		restore, err := env.Terminal.MakeRaw(env.Stdin)
		if err != nil {
			return fmt.Errorf("terminal: %w", err)
		}
		defer restore()
	}
	if c.Exec == nil {
		return errors.New("no exec client configured")
	}
	err = c.Exec.Exec(ctx, ns, pod.Name, container, command, s)
	var code utilexec.ExitError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &code) && code.Exited():
		return errExit{code.ExitStatus()}
	}
	return fmt.Errorf("exec in pod %s/%s: %v", ns, pod.Name, shortErr(err))
}

// boundPod is the Sandbox's live pod with an identity: a boxe Sandbox's
// from its status, re-checked against the pod itself; else a direct claim's.
func boundPod(ctx context.Context, c *Clients, ns, name string) (*corev1.Pod, error) {
	sb, err := c.getBoxe(ctx, ns, name)
	switch {
	case err == nil:
		return boxePod(ctx, c, sb)
	case !noBoxe(err):
		return nil, fmt.Errorf("reading Sandbox %s/%s: %v", ns, name, shortErr(err))
	}
	o, err := c.gather(ctx, ns, name)
	if err != nil {
		return nil, claimErr(err, ns, name)
	}
	// Only the binding is read here: no trust domain or hostnames needed.
	s := Summarize(o, site{}, time.Now())
	if !s.Bound {
		return nil, fmt.Errorf("SandboxClaim %s/%s is not bound to a running Sandbox (state %s)", ns, name, s.State)
	}
	for _, p := range o.pods {
		if p.Name == s.Pod && string(p.UID) == s.PodUID {
			return p, nil
		}
	}
	return nil, fmt.Errorf("SandboxClaim %s/%s: pod %s not found", ns, name, s.Pod)
}

// boxePod is the pod a boxe Sandbox's status names, when that pod is still
// the one: same UID, labelled with the claim's UID and annotated with its
// name, as the binding requires of a Claimed pod. The user needs no rights
// on claims for it.
func boxePod(ctx context.Context, c *Clients, sb *v1alpha1.Sandbox) (*corev1.Pod, error) {
	ns, name, st := sb.Namespace, sb.Name, sb.Status
	s := SummaryOfSandbox(sb, time.Now())
	if !s.Bound || st.ClaimUID == "" || st.PodUID == "" {
		return nil, fmt.Errorf("Sandbox %s/%s is not bound to a running Sandbox (state %s)", ns, name, s.State)
	}
	p, err := c.Kube.CoreV1().Pods(ns).Get(ctx, st.Pod, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("Sandbox %s/%s: reading pod %s: %v", ns, name, st.Pod, shortErr(err))
	}
	if string(p.UID) != st.PodUID || p.Labels[sandboxbinding.LabelClaimUID] != st.ClaimUID ||
		p.Annotations[sandboxbinding.AnnotationClaimName] != name || p.DeletionTimestamp != nil {
		return nil, fmt.Errorf("Sandbox %s/%s: pod %s is no longer its pod; try again once boxe-controller has reported", ns, name, st.Pod)
	}
	return p, nil
}

func defaultContainer(p *corev1.Pod) string {
	if n := p.Annotations["kubectl.kubernetes.io/default-container"]; n != "" {
		for _, c := range p.Spec.Containers {
			if c.Name == n {
				return n
			}
		}
	}
	if len(p.Spec.Containers) > 0 {
		return p.Spec.Containers[0].Name
	}
	return ""
}
