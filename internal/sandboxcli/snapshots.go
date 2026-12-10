package sandboxcli

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"

	"github.com/boxeai/boxe/api/v1alpha1"
)

func runSnapshot(args []string, env Env) error {
	f := newFlags(env, "snapshot", "<name> --from <sandbox> [-n <namespace>] [--no-wait] [--timeout <duration>]")
	from := f.fs.String("from", "", "source Sandbox name in the same namespace (required).")
	noWait := f.fs.Bool("no-wait", false, "return once the SandboxSnapshot is created, without waiting for Ready.")
	timeout := f.fs.Duration("timeout", defaultTimeout, "how long to wait for the SandboxSnapshot to reach Ready.")
	pos, after, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(after) > 0 {
		return errUsage{"snapshot takes no command arguments"}
	}
	name, err := oneName(pos, "SandboxSnapshot name")
	if err != nil {
		return err
	}
	if *from == "" {
		return errUsage{"--from is required (source Sandbox name)"}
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

	u := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": v1alpha1.GroupVersion.String(),
			"kind":       "SandboxSnapshot",
			"metadata":   map[string]any{"name": name, "namespace": ns},
			"spec":       map[string]any{"sourceSandbox": *from},
		},
	}
	if _, err := c.Dynamic.Resource(BoxeSnapshotGVR).Namespace(ns).Create(ctx, u, metav1.CreateOptions{}); err != nil {
		return fmt.Errorf("creating SandboxSnapshot %s/%s: %w", ns, name, shortErr(err))
	}
	fmt.Fprintf(env.Stderr, "SandboxSnapshot %s/%s created from Sandbox %s\n", ns, name, *from)
	if *noWait {
		return nil
	}

	wctx, wcancel := context.WithTimeout(ctx, *timeout)
	defer wcancel()
	for {
		got, err := c.Dynamic.Resource(BoxeSnapshotGVR).Namespace(ns).Get(wctx, name, metav1.GetOptions{})
		if err == nil {
			var snap v1alpha1.SandboxSnapshot
			if uerr := runtime.DefaultUnstructuredConverter.FromUnstructured(got.Object, &snap); uerr == nil {
				switch snap.Status.Phase {
				case v1alpha1.SnapshotPending, "":
				case v1alpha1.SnapshotReady:
					fmt.Fprintf(env.Stdout, "SandboxSnapshot %s/%s Ready (node=%s, size=%d bytes)\n", ns, name, snap.Status.Node, snap.Status.SizeBytes)
					return nil
				case v1alpha1.SnapshotFailed, v1alpha1.SnapshotIncompatible, v1alpha1.SnapshotLost:
					return fmt.Errorf("SandboxSnapshot %s/%s is %s", ns, name, snap.Status.Phase)
				}
			}
		} else if apierrors.IsNotFound(err) {
			return fmt.Errorf("SandboxSnapshot %s/%s disappeared while waiting", ns, name)
		}
		select {
		case <-wctx.Done():
			return fmt.Errorf("timed out after %s waiting for SandboxSnapshot %s/%s to become Ready", *timeout, ns, name)
		case <-time.After(env.PollInterval):
		}
	}
}

func runPause(args []string, env Env, paused bool) error {
	verb := "pause"
	if !paused {
		verb = "resume"
	}
	f := newFlags(env, verb, "<name> [-n <namespace>]")
	pos, after, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(after) > 0 {
		return errUsage{verb + " takes no command arguments"}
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

	patch, _ := json.Marshal(map[string]any{"spec": map[string]any{"paused": paused}})
	if _, err := c.Dynamic.Resource(BoxeSandboxGVR).Namespace(ns).Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("%s Sandbox %s/%s: %w", verb, ns, name, shortErr(err))
	}
	if paused {
		fmt.Fprintf(env.Stdout, "Sandbox %s/%s paused\n", ns, name)
	} else {
		fmt.Fprintf(env.Stdout, "Sandbox %s/%s resumed\n", ns, name)
	}
	return nil
}
