// Command bootbench measures how long a Sandbox takes to start, stage by
// stage, on a cluster. Kubernetes timestamps have one-second resolution, so
// it watches the objects and stamps each transition when it arrives,
// relative to the create call.
//
// Each run creates a boxe Sandbox of --class in --namespace (the class, its
// use grant and any policy must exist), waits until boxectl would report it
// ready (phase Ready, bound, certificate issued), deletes it and waits until
// its pod is gone. It prints one line per run and the median, min and max
// of each stage.
//
//	go run ./hack/bootbench --namespace boxe-bench --class bench --runs 5
//
// hack/bootbench.sh sets up the namespace and class and runs it under the
// cluster lock.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

var sandboxes = schema.GroupVersionResource{Group: "boxe.samueltorres.github.io", Version: "v1alpha1", Resource: "sandboxes"}

// agentSandboxes is agent-sandbox's Sandbox, which a claim makes.
var agentSandboxes = schema.GroupVersionResource{Group: "agents.x-k8s.io", Version: "v1beta1", Resource: "sandboxes"}

// The stages, in the order they normally happen.
var stages = []string{
	"pod-created",      // the pod object exists
	"pod-scheduled",    // it has a node
	"vm-ready",         // PodReadyToStartContainers: the Kata VM is up
	"init-done",        // every init container (the trust bundle) finished
	"main-running",     // the main container runs
	"pod-ready",        // the pod is Ready
	"cert-issued",      // boxe-node installed the Sandbox Certificate (Event)
	"agent-ready",      // agent-sandbox's Sandbox reports Ready
	"boxe-bound",       // the boxe Sandbox's status names the bound pod
	"boxe-cert",        // the boxe Sandbox's status records the certificate
	"boxe-ready",       // the boxe Sandbox is Ready, bound, certificate issued: boxectl returns
	"deleted-pod-gone", // after delete, the pod is gone (from the delete call)
}

type run struct {
	mu sync.Mutex
	t0 time.Time
	at map[string]time.Duration
}

func (r *run) mark(stage string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.at[stage]; !ok {
		r.at[stage] = time.Since(r.t0)
	}
}

func (r *run) has(stage string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.at[stage]
	return ok
}

func main() {
	ns := flag.String("namespace", "boxe-bench", "namespace of the Sandboxes")
	class := flag.String("class", "bench", "SandboxClass")
	runs := flag.Int("runs", 5, "number of Sandboxes, one after another")
	kctx := flag.String("context", "kind-boxe", "kubeconfig context")
	timeout := flag.Duration("timeout", 5*time.Minute, "per-run timeout")
	args := flag.String("args", "sleep,infinity", "the Sandbox's args, comma-separated")
	flag.Parse()

	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(clientcmd.NewDefaultClientConfigLoadingRules(),
		&clientcmd.ConfigOverrides{CurrentContext: *kctx}).ClientConfig()
	if err != nil {
		fail(err)
	}
	cfg.QPS, cfg.Burst = 50, 100
	cs := kubernetes.NewForConfigOrDie(cfg)
	dc := dynamic.NewForConfigOrDie(cfg)

	var all []*run
	for i := range *runs {
		name := fmt.Sprintf("bench-%d-%d", time.Now().Unix(), i)
		r, err := once(cs, dc, *ns, *class, name, strings.Split(*args, ","), *timeout)
		if err != nil {
			fail(fmt.Errorf("run %d (%s): %w", i, name, err))
		}
		all = append(all, r)
		var parts []string
		for _, s := range stages {
			if d, ok := r.at[s]; ok {
				parts = append(parts, fmt.Sprintf("%s=%.2f", s, d.Seconds()))
			}
		}
		fmt.Printf("run %d: %s\n", i, strings.Join(parts, " "))
	}
	fmt.Printf("\n%-17s %7s %7s %7s   (seconds from create; n=%d)\n", "stage", "median", "min", "max", len(all))
	for _, s := range stages {
		var ds []float64
		for _, r := range all {
			if d, ok := r.at[s]; ok {
				ds = append(ds, d.Seconds())
			}
		}
		if len(ds) == 0 {
			continue
		}
		sort.Float64s(ds)
		fmt.Printf("%-17s %7.2f %7.2f %7.2f\n", s, median(ds), ds[0], ds[len(ds)-1])
	}
}

func median(ds []float64) float64 {
	n := len(ds)
	if n%2 == 1 {
		return ds[n/2]
	}
	return (ds[n/2-1] + ds[n/2]) / 2
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "bootbench:", err)
	os.Exit(1)
}

func once(cs kubernetes.Interface, dc dynamic.Interface, ns, class, name string, args []string, timeout time.Duration) (*run, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	r := &run{at: map[string]time.Duration{}}

	// Watches first, so no transition is missed.
	pw, err := cs.CoreV1().Pods(ns).Watch(ctx, metav1.ListOptions{FieldSelector: "metadata.name=" + name})
	if err != nil {
		return nil, err
	}
	defer pw.Stop()
	sw, err := dc.Resource(sandboxes).Namespace(ns).Watch(ctx, metav1.ListOptions{FieldSelector: "metadata.name=" + name})
	if err != nil {
		return nil, err
	}
	defer sw.Stop()
	aw, err := dc.Resource(agentSandboxes).Namespace(ns).Watch(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	defer aw.Stop()
	ew, err := cs.EventsV1().Events(ns).Watch(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	defer ew.Stop()

	sb := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "boxe.samueltorres.github.io/v1alpha1", "kind": "Sandbox",
		"metadata": map[string]any{"name": name, "namespace": ns},
		"spec":     map[string]any{"className": class, "args": toAny(args)},
	}}
	r.t0 = time.Now()
	if _, err := dc.Resource(sandboxes).Namespace(ns).Create(ctx, sb, metav1.CreateOptions{}); err != nil {
		return nil, err
	}
	// A run that fails leaves no Sandbox behind: it would hold its share
	// of the Kata memory pool from every later run on the cluster.
	deleted := false
	defer func() {
		if !deleted {
			_ = dc.Resource(sandboxes).Namespace(ns).Delete(context.Background(), name, metav1.DeleteOptions{})
		}
	}()

	for !r.has("boxe-ready") {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("timed out; stages so far %v", r.at)
		case ev, ok := <-pw.ResultChan():
			if !ok {
				return nil, fmt.Errorf("pod watch closed")
			}
			if p, ok := ev.Object.(*corev1.Pod); ok && ev.Type != watch.Deleted {
				podStages(r, p)
			}
		case ev, ok := <-sw.ResultChan():
			if !ok {
				return nil, fmt.Errorf("Sandbox watch closed")
			}
			if u, ok := ev.Object.(*unstructured.Unstructured); ok {
				phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
				binding, _, _ := unstructured.NestedString(u.Object, "status", "binding")
				pod, _, _ := unstructured.NestedString(u.Object, "status", "pod")
				issued, _, _ := unstructured.NestedBool(u.Object, "status", "certificate", "issued")
				if os.Getenv("BOOTBENCH_TRACE") != "" {
					reason := ""
					conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
					for _, c := range conds {
						if m, ok := c.(map[string]any); ok && m["type"] == "Ready" {
							reason = fmt.Sprint(m["reason"])
						}
					}
					fmt.Fprintf(os.Stderr, "  %.2f boxe status: phase=%s binding=%s cert=%v ready=%s rv=%s\n", time.Since(r.t0).Seconds(), phase, binding, issued, reason, u.GetResourceVersion())
				}
				if binding == "Claimed" && pod != "" {
					r.mark("boxe-bound")
				}
				if issued {
					r.mark("boxe-cert")
				}
				if phase == "Ready" && binding == "Claimed" && pod != "" && issued {
					r.mark("boxe-ready")
				}
			}
		case ev, ok := <-aw.ResultChan():
			if !ok {
				return nil, fmt.Errorf("agent Sandbox watch closed")
			}
			if u, ok := ev.Object.(*unstructured.Unstructured); ok && strings.HasPrefix(u.GetName(), name) {
				conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
				for _, c := range conds {
					if m, ok := c.(map[string]any); ok && m["type"] == "Ready" && m["status"] == "True" {
						r.mark("agent-ready")
					}
				}
			}
		case ev, ok := <-ew.ResultChan():
			if !ok {
				return nil, fmt.Errorf("event watch closed")
			}
			if e, ok := ev.Object.(*eventsv1.Event); ok && e.Reason == "SandboxCertificateIssued" && e.Regarding.Name == name {
				r.mark("cert-issued")
			}
		}
	}

	// Delete, and wait for the pod to go.
	td := time.Now()
	if err := dc.Resource(sandboxes).Namespace(ns).Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
		return nil, err
	}
	deleted = true
	for {
		_, err := cs.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			r.mu.Lock()
			r.at["deleted-pod-gone"] = time.Since(td)
			r.mu.Unlock()
			break
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("pod not gone after delete")
		case <-time.After(100 * time.Millisecond):
		}
	}
	return r, nil
}

func podStages(r *run, p *corev1.Pod) {
	r.mark("pod-created")
	if p.Spec.NodeName != "" {
		r.mark("pod-scheduled")
	}
	for _, c := range p.Status.Conditions {
		if c.Status != corev1.ConditionTrue {
			continue
		}
		switch c.Type {
		case corev1.PodReadyToStartContainers:
			r.mark("vm-ready")
		case corev1.PodInitialized:
			r.mark("init-done")
		case corev1.PodReady:
			r.mark("pod-ready")
		}
	}
	if len(p.Spec.InitContainers) > 0 && !slices.ContainsFunc(p.Status.InitContainerStatuses, func(s corev1.ContainerStatus) bool { return s.State.Terminated == nil }) &&
		len(p.Status.InitContainerStatuses) == len(p.Spec.InitContainers) {
		r.mark("init-done")
	}
	for _, s := range p.Status.ContainerStatuses {
		if s.Name == "main" && s.State.Running != nil {
			r.mark("main-running")
		}
	}
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}
