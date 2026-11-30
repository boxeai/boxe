package console

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// The decision-event producers (docs/dev/contracts/decision-event.md) and the
// containers whose stdout carries their events.
var producers = map[string][]string{
	"boxe-egress":  {"extproc", "envoy"},
	"boxe-ingress": {"extproc", "envoy"},
	"boxe-node":    {"boxe-node"},
}

const (
	systemNamespace = "boxe-system"
	keepEvents      = 20000
	backfill        = time.Hour
)

// event is one decision event: its JSON as the producer wrote it, plus the
// fields the console filters and counts on.
type event struct {
	Raw       json.RawMessage
	Time      time.Time
	Namespace string // sandbox.namespace; "" when the event names no Sandbox
	Name      string // sandbox.name
	Stage     string
	Decision  string
	WouldDeny bool
}

func parseEvent(line []byte) (event, bool) {
	if !bytes.Contains(line, []byte(`"boxe.decision"`)) {
		return event{}, false
	}
	var f struct {
		Msg      string `json:"msg"`
		Time     string `json:"time"`
		Stage    string `json:"stage"`
		Decision string `json:"decision"`
		Would    bool   `json:"would_deny"`
		Sandbox  *struct {
			Namespace string `json:"namespace"`
			Name      string `json:"name"`
		} `json:"sandbox"`
	}
	if json.Unmarshal(line, &f) != nil || f.Msg != "boxe.decision" {
		return event{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, f.Time)
	if err != nil {
		return event{}, false
	}
	e := event{Raw: append(json.RawMessage(nil), line...), Time: t, Stage: f.Stage, Decision: f.Decision, WouldDeny: f.Would}
	if f.Sandbox != nil {
		e.Namespace, e.Name = f.Sandbox.Namespace, f.Sandbox.Name
	}
	return e, true
}

// counted reports whether an event counts as a request a Sandbox made, for
// the per-Sandbox and overview numbers: every request and connection
// decision, and refused tunnels. DNS answers and accepted tunnels are not
// counted, so one HTTPS request counts once.
func (e event) counted() bool {
	switch e.Stage {
	case "request", "connection":
		return true
	case "connect":
		return e.Decision == "deny"
	}
	return false
}

// Events keeps the most recent decision events and fans new ones out.
type Events struct {
	mu   sync.Mutex
	ring []event // oldest first, at most keepEvents
	subs map[chan event]struct{}

	// status of the follower, for health and the session.
	attached map[string]bool // pod/container being followed
	err      string
}

func NewEvents() *Events {
	return &Events{subs: map[chan event]struct{}{}, attached: map[string]bool{}}
}

func (s *Events) add(e event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Keep time order: a backfilled stream may deliver older lines after
	// newer ones from another pod.
	i := sort.Search(len(s.ring), func(i int) bool { return s.ring[i].Time.After(e.Time) })
	s.ring = append(s.ring, event{})
	copy(s.ring[i+1:], s.ring[i:])
	s.ring[i] = e
	if len(s.ring) > keepEvents {
		s.ring = s.ring[len(s.ring)-keepEvents:]
	}
	for ch := range s.subs {
		select {
		case ch <- e:
		default: // a slow page misses live events; it can reload recent ones
		}
	}
}

// Snapshot returns the held events, oldest first.
func (s *Events) Snapshot() []event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]event(nil), s.ring...)
}

// Subscribe returns a channel of new events and a function to stop.
func (s *Events) Subscribe() (<-chan event, func()) {
	ch := make(chan event, 256)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	return ch, func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}
}

func (s *Events) setErr(err string) {
	s.mu.Lock()
	s.err = err
	s.mu.Unlock()
}

// Status reports how many producer containers are followed, and the last
// error reaching them.
func (s *Events) Status() (attached int, err string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.attached), s.err
}

// Follow attaches to every producer container in boxe-system, and to new
// ones as they appear, until ctx ends. Each stream starts an hour back, and
// resumes after a break from the last line it read.
func (s *Events) Follow(ctx context.Context, kube kubernetes.Interface) {
	for {
		s.attach(ctx, kube)
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}

func (s *Events) attach(ctx context.Context, kube kubernetes.Interface) {
	var names []string
	for n := range producers {
		names = append(names, n)
	}
	sort.Strings(names)
	sel := fmt.Sprintf("app.kubernetes.io/name in (%s)", strings.Join(names, ","))
	pods, err := kube.CoreV1().Pods(systemNamespace).List(ctx, metav1.ListOptions{LabelSelector: sel})
	if err != nil {
		s.setErr(fmt.Sprintf("listing the boxe pods in %s: %v", systemNamespace, err))
		return
	}
	s.setErr("")
	for i := range pods.Items {
		p := &pods.Items[i]
		if p.Status.Phase != corev1.PodRunning {
			continue
		}
		for _, c := range producers[p.Labels["app.kubernetes.io/name"]] {
			key := string(p.UID) + "/" + c
			s.mu.Lock()
			busy := s.attached[key]
			if !busy {
				s.attached[key] = true
			}
			s.mu.Unlock()
			if !busy {
				go s.follow(ctx, kube, p.Name, c, key)
			}
		}
	}
}

func (s *Events) follow(ctx context.Context, kube kubernetes.Interface, pod, container, key string) {
	defer func() {
		s.mu.Lock()
		delete(s.attached, key)
		s.mu.Unlock()
	}()
	since := metav1.NewTime(time.Now().Add(-backfill))
	for ctx.Err() == nil {
		req := kube.CoreV1().Pods(systemNamespace).GetLogs(pod, &corev1.PodLogOptions{Container: container, Follow: true, SinceTime: &since})
		rc, err := req.Stream(ctx)
		if err != nil {
			s.setErr(fmt.Sprintf("reading logs of %s/%s: %v", pod, container, err))
			return // attach retries while the pod is listed
		}
		sc := bufio.NewScanner(rc)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			if e, ok := parseEvent(sc.Bytes()); ok {
				s.add(e)
				since = metav1.NewTime(e.Time.Add(time.Millisecond))
			}
		}
		_ = rc.Close()
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
}

// tally is a Sandbox's counts over the held events.
type tally struct{ Requests, Blocked, WouldBlock int }

// Tallies counts counted events per Sandbox ("namespace/name").
func (s *Events) Tallies() map[string]tally {
	out := map[string]tally{}
	for _, e := range s.Snapshot() {
		if e.Name == "" || !e.counted() {
			continue
		}
		k := e.Namespace + "/" + e.Name
		t := out[k]
		t.Requests++
		if e.Decision == "deny" {
			t.Blocked++
		}
		if e.WouldDeny {
			t.WouldBlock++
		}
		out[k] = t
	}
	return out
}
