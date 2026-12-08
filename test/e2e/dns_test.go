//go:build e2e

// End-to-end: the DNS relay in boxe-node, from a Kata Guest and from
// containers nested in a Guest's dockerd (default bridge, a user-defined
// network with Docker's embedded DNS, and host networking). Covered names
// resolve, uncovered names get NXDOMAIN, zone transfers and non-IN queries
// are refused, a policy edit changes the answer within dnsPolicyWindow, and
// each decision is logged as a decision event.
//
// Needs the boxe kind cluster with Kata and agent-sandbox, the CRDs
// (kubectl apply --server-side -f deploy/charts/boxe/crds/) and boxe-node deployed.
// Runs in namespace boxe-e2e-dns on boxe-worker2; BOXE_E2E_KEEP=1 keeps it.
package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	dnsNS   = "boxe-e2e-dns"
	dnsNode = "boxe-worker2"
	// dnsCovered is named by the test's EgressPolicy; dnsUncovered exists in
	// the cluster but is not covered until the policy-edit step adds it, so
	// an NXDOMAIN for it is the relay's denial, not a missing name.
	dnsCovered   = "kubernetes.default.svc.cluster.local"
	dnsUncovered = "kube-dns.kube-system.svc.cluster.local"
	dnsAPIIP     = "10.96.0.1"
	// dnsPolicyWindow is the documented bound for a policy edit to change
	// the relay's answers (internal/dnsrelay: the next query after the
	// EgressPolicy watch event reaches boxe-node). Measured from the end of
	// kubectl apply to the first changed answer seen through kubectl exec,
	// so it includes the exec round trips.
	dnsPolicyWindow = 5 * time.Second
	dnsImage        = "python:3.13-alpine"
)

const (
	dnsRcodeNoError  = 0
	dnsRcodeNXDomain = 3
	dnsRcodeRefused  = 5
	dnsTypeA         = 1
	dnsTypeTXT       = 16
	dnsTypeIXFR      = 251
	dnsTypeAXFR      = 252
	dnsClassCH       = 3
)

// dnsWaitReady waits for a Sandbox pod to be Ready and logs how long it
// took. On a timeout it logs what tells a slow Guest boot from a slow
// container start before failing: the pod's conditions and container
// states, its events, its container's log (for dns-docker, dockerd's), the
// node's huge-page pool and the Kata pods holding it, and the node's
// containerd log for the pod.
func dnsWaitReady(t *testing.T, e *env, pod string, timeout time.Duration) {
	t.Helper()
	start := time.Now()
	deadline := start.Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		out, _ := e.kubectl("-n", dnsNS, "get", "pod", pod, "-o",
			`jsonpath={.status.conditions[?(@.type=="Ready")].status}`)
		if strings.TrimSpace(out) == "True" {
			t.Logf("pod %s Ready after %s", pod, time.Since(start).Round(time.Second))
			return
		}
		last = out
		time.Sleep(time.Second)
	}
	t.Logf("pod %s not Ready after %s; diagnostics follow", pod, timeout)
	uid := e.jsonpath("pod", pod, dnsNS, "{.metadata.uid}")
	diag := []struct {
		what string
		run  func() (string, error)
	}{
		{"conditions and container states", func() (string, error) {
			return e.kubectl("-n", dnsNS, "get", "pod", pod, "-o",
				`jsonpath={range .status.conditions[*]}{.type}={.status} {.lastTransitionTime} {.reason} {.message}{"\n"}{end}{range .status.containerStatuses[*]}{.name}: {.state} restarts={.restartCount}{"\n"}{end}`)
		}},
		{"events", func() (string, error) {
			return e.kubectl("-n", dnsNS, "get", "events", "--field-selector", "involvedObject.name="+pod,
				"--sort-by=.lastTimestamp", "-o", "wide")
		}},
		{"container log", func() (string, error) {
			return e.kubectl("-n", dnsNS, "logs", pod, "--all-containers", "--timestamps", "--tail=200")
		}},
		{"previous container log", func() (string, error) {
			return e.kubectl("-n", dnsNS, "logs", pod, "--all-containers", "--timestamps", "--tail=100", "--previous")
		}},
		{"huge pages on " + dnsNode, func() (string, error) {
			return e.onNode(dnsNode, "grep -i huge /proc/meminfo; uptime")
		}},
		{"Kata pods on " + dnsNode, func() (string, error) {
			return e.kubectl("get", "pods", "-A", "--field-selector", "spec.nodeName="+dnsNode, "-o",
				`jsonpath={range .items[?(@.spec.runtimeClassName)]}{.metadata.namespace}/{.metadata.name} {.status.phase} mem={.spec.containers[*].resources.limits.memory}{"\n"}{end}`)
		}},
		{"containerd log for the pod", func() (string, error) {
			return e.onNode(dnsNode, fmt.Sprintf("journalctl -u containerd --since '-%ds' --no-pager | grep -e %q -e %q | tail -n 80",
				int(timeout.Seconds())+120, uid, pod))
		}},
	}
	for _, d := range diag {
		out, err := d.run()
		t.Logf("--- %s %s (err %v):\n%s", pod, d.what, err, out)
	}
	t.Fatalf("timed out waiting for pod %s Ready; last: %s", pod, last)
}

// dnsResult is one line of testdata/dns_probe.py.
type dnsResult struct {
	Probe     string   `json:"probe"`
	Server    string   `json:"server"`
	Name      string   `json:"name"`
	Transport string   `json:"transport"`
	Error     string   `json:"error"`
	IDOK      bool     `json:"id_ok"`
	QR        bool     `json:"qr"`
	TC        bool     `json:"tc"`
	Rcode     int      `json:"rcode"`
	An        int      `json:"an"`
	Ns        int      `json:"ns"`
	IPs       []string `json:"ips"`
	Conf      string   `json:"conf"`
}

func dnsEventually(t *testing.T, what string, timeout, every time.Duration, f func() (bool, string)) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		ok, s := f()
		if ok {
			return s
		}
		last = s
		time.Sleep(every)
	}
	t.Fatalf("timed out waiting for %s; last: %s", what, last)
	return ""
}

// dnsProber runs dns_probe.py in one place: a Guest container, or a
// container nested in its dockerd (prefix is the docker run command).
type dnsProber struct {
	e         *env
	pod, cont string
	prefix    []string
}

func (p dnsProber) run(t *testing.T, args ...string) []dnsResult {
	t.Helper()
	cmd := []string{"-n", dnsNS, "exec", p.pod, "-c", p.cont, "--"}
	cmd = append(cmd, p.prefix...)
	cmd = append(cmd, append([]string{"python3", "/t/dns_probe.py"}, args...)...)
	out, err := p.e.kubectl(cmd...)
	if err != nil {
		t.Fatalf("probe %v: %v\n%s", args, err, out)
	}
	var rs []dnsResult
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "{") {
			continue
		}
		var r dnsResult
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("probe output %q: %v", l, err)
		}
		rs = append(rs, r)
	}
	if len(rs) == 0 {
		t.Fatalf("probe %v printed nothing:\n%s", args, out)
	}
	return rs
}

// expect runs a raw query over UDP and TCP and checks both answers.
func (p dnsProber) expect(t *testing.T, server, name string, qtype, qclass, rcode int) {
	t.Helper()
	for _, r := range p.run(t, "query", server, name, fmt.Sprint(qtype), fmt.Sprint(qclass)) {
		ok := r.Error == "" && r.IDOK && r.QR && r.Rcode == rcode
		switch rcode {
		case dnsRcodeNoError:
			ok = ok && r.An > 0
		case dnsRcodeNXDomain:
			ok = ok && r.An == 0 && r.Ns == 1 // the relay's root SOA
		}
		if !ok {
			t.Errorf("%s %s type %d class %d via %s/%s: %+v, want rcode %d", p.pod, name, qtype, qclass, server, r.Transport, r, rcode)
		} else {
			t.Logf("%s %s type %d via %s/%s: rcode %d, %d answers", p.pod, name, qtype, r.Server, r.Transport, r.Rcode, r.An)
		}
	}
}

func (p dnsProber) resolvConf(t *testing.T) string {
	t.Helper()
	return p.run(t, "resolv")[0].Conf
}

func (p dnsProber) gai(t *testing.T, name string) dnsResult {
	t.Helper()
	return p.run(t, "gai", name)[0]
}

// common checks every place runs: covered and uncovered names through the
// configured resolver, and the libc resolver walking its search list past
// the relay's NXDOMAINs.
func (p dnsProber) common(t *testing.T) {
	t.Helper()
	conf := p.resolvConf(t)
	t.Logf("%s %v resolv.conf:\n%s", p.pod, p.prefix, conf)
	p.expect(t, "resolv", dnsCovered, dnsTypeA, 1, dnsRcodeNoError)
	p.expect(t, "resolv", dnsUncovered, dnsTypeA, 1, dnsRcodeNXDomain)
	if r := p.gai(t, "kubernetes.default"); !slices.Contains(r.IPs, dnsAPIIP) {
		t.Errorf("getaddrinfo(kubernetes.default) = %+v, want %s via the search list", r, dnsAPIIP)
	}
	if r := p.gai(t, dnsUncovered); r.Error == "" {
		t.Errorf("getaddrinfo(%s) resolved: %+v", dnsUncovered, r)
	}
}

// dnsEvent is the part of a decision event the test checks.
type dnsEvent struct {
	Time      string `json:"time"`
	Level     string `json:"level"`
	Msg       string `json:"msg"`
	Schema    int    `json:"schema"`
	Component string `json:"component"`
	Instance  string `json:"instance"`
	Stage     string `json:"stage"`
	Decision  string `json:"decision"`
	Reason    string `json:"reason"`
	Mode      string `json:"mode"`
	Node      string `json:"node"`
	Sandbox   struct {
		SPIFFEID    string `json:"spiffe_id"`
		Namespace   string `json:"namespace"`
		Name        string `json:"name"`
		SandboxName string `json:"sandbox_name"`
		SandboxUID  string `json:"sandbox_uid"`
		PodUID      string `json:"pod_uid"`
	} `json:"sandbox"`
	Policy *struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	} `json:"policy"`
	Rule *struct {
		Index *int   `json:"index"`
		Type  string `json:"type"`
		Host  string `json:"host"`
	} `json:"rule"`
	Destination struct {
		Host string `json:"host"`
	} `json:"destination"`
	DNS struct {
		QName     string `json:"qname"`
		QType     string `json:"qtype"`
		QClass    string `json:"qclass"`
		Transport string `json:"transport"`
		RCode     string `json:"rcode"`
	} `json:"dns"`
}

// Isolated: its own namespace and EgressPolicy; decision events filtered by its own Sandboxes.
func TestDNSRelay(t *testing.T) {
	parallelSuite(t, guestMiB(1, 512)+guestMiB(1, 2048), dnsNS)
	e := &env{t: t, env: dockerEnv(t)}
	e.mustKubectl("-n", agentNS, "rollout", "status", "ds/"+agentDS, "--timeout=60s")
	e.mustKubectl("get", "crd", "egresspolicies.boxe.boxeai.github.io")

	_, _ = e.kubectl("delete", "ns", dnsNS, "--wait=true", "--timeout=120s")
	e.mustKubectl("create", "ns", dnsNS)
	if os.Getenv("BOXE_E2E_KEEP") == "" {
		t.Cleanup(func() { _, _ = e.kubectl("delete", "ns", dnsNS, "--wait=false") })
	}
	td := filepath.Join(root, "test", "e2e", "testdata")
	e.mustKubectl("-n", dnsNS, "create", "configmap", "dns-probe", "--from-file="+filepath.Join(td, "dns_probe.py"))
	e.mustKubectl("apply", "-f", filepath.Join(td, "dns.yaml"))
	for _, p := range []string{"dns-guest", "dns-docker"} {
		dnsEventually(t, "pod "+p, 2*time.Minute, time.Second, func() (bool, string) {
			_, err := e.kubectl("-n", dnsNS, "get", "pod", p)
			return err == nil, ""
		})
		dnsWaitReady(t, e, p, 4*time.Minute)
	}
	guestUID := e.jsonpath("pod", "dns-guest", dnsNS, "{.metadata.uid}")
	dockerUID := e.jsonpath("pod", "dns-docker", dnsNS, "{.metadata.uid}")
	agentPod := strings.TrimSpace(e.mustKubectl("-n", agentNS, "get", "pod", "-l", "app.kubernetes.io/name=boxe-node",
		"--field-selector", "spec.nodeName="+dnsNode, "-o", "jsonpath={.items[0].metadata.name}"))

	guest := dnsProber{e: e, pod: "dns-guest", cont: "c"}
	// The registration and relay come up shortly after the pod is ready.
	dnsEventually(t, "the relay answering dns-guest", time.Minute, time.Second, func() (bool, string) {
		r := guest.run(t, "query", "resolv", dnsCovered)
		return r[0].Error == "" && r[0].Rcode == dnsRcodeNoError, fmt.Sprintf("%+v", r)
	})

	t.Run("guest", func(t *testing.T) {
		conf := guest.resolvConf(t)
		if !strings.Contains(conf, "nameserver "+dnsSvc) {
			t.Errorf("Guest resolv.conf does not name the cluster DNS Service:\n%s", conf)
		}
		guest.common(t)
		// Every port-53 packet is redirected to the relay, whatever the
		// address: a covered name sent to a public resolver, or to an
		// address with no resolver at all, is answered by the relay.
		guest.expect(t, "8.8.8.8", dnsCovered, dnsTypeA, 1, dnsRcodeNoError)
		guest.expect(t, "192.0.2.53", dnsCovered, dnsTypeA, 1, dnsRcodeNoError)
		guest.expect(t, "192.0.2.53", dnsUncovered, dnsTypeA, 1, dnsRcodeNXDomain)
		// Zone transfers and other classes are refused, covered or not.
		guest.expect(t, "resolv", dnsCovered, dnsTypeAXFR, 1, dnsRcodeRefused)
		guest.expect(t, "resolv", "cluster.local", dnsTypeIXFR, 1, dnsRcodeRefused)
		guest.expect(t, "resolv", "version.bind", dnsTypeTXT, dnsClassCH, dnsRcodeRefused)
	})

	t.Run("nested-docker", func(t *testing.T) {
		dnsEventually(t, "dockerd in the Guest", 2*time.Minute, time.Second, func() (bool, string) {
			out, err := e.kubectl("-n", dnsNS, "exec", "dns-docker", "--", "docker", "info", "--format", "{{.ServerVersion}}")
			return err == nil, out
		})
		img, err := e.run(nil, "sh", "-c", fmt.Sprintf(
			"docker pull -q --platform linux/%s %s >/dev/null && docker save %s | "+
				"kubectl --context %s -n %s exec -i dns-docker -- docker load", runtime.GOARCH, dnsImage, dnsImage, ctx, dnsNS))
		if err != nil {
			t.Fatalf("loading the image into the Guest: %v %s", err, img)
		}
		if out, err := e.kubectl("-n", dnsNS, "exec", "dns-docker", "--", "docker", "network", "create", "dnse2e"); err != nil &&
			!strings.Contains(out, "already exists") {
			t.Fatalf("docker network create: %v %s", err, out)
		}
		run := []string{"docker", "run", "--rm", "-v", "/t:/t"}
		for _, tc := range []struct {
			name     string
			args     []string
			resolver string // what resolv.conf must name
		}{
			{"default-bridge", nil, dnsSvc},
			{"user-network-embedded-dns", []string{"--network", "dnse2e"}, "127.0.0.11"},
			{"host-network", []string{"--network", "host"}, dnsSvc},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p := dnsProber{e: e, pod: "dns-docker", cont: "docker", prefix: append(append(slices.Clone(run), tc.args...), dnsImage)}
				if conf := p.resolvConf(t); !strings.Contains(conf, "nameserver "+tc.resolver) {
					t.Errorf("resolv.conf does not name %s:\n%s", tc.resolver, conf)
				}
				p.common(t)
				p.expect(t, "8.8.8.8", dnsUncovered, dnsTypeA, 1, dnsRcodeNXDomain)
			})
		}
	})

	t.Run("policy-edit", func(t *testing.T) {
		setHosts := func(hosts ...string) time.Time {
			b, _ := json.Marshal(hosts)
			e.mustKubectl("-n", dnsNS, "patch", "egresspolicy", "dns-e2e", "--type=json", "-p",
				fmt.Sprintf(`[{"op":"replace","path":"/spec/rules/0/https/hosts","value":%s}]`, b))
			return time.Now()
		}
		rcodeOf := func() int {
			r := guest.run(t, "query", "resolv", dnsUncovered)
			if r[0].Error != "" {
				return -1
			}
			return r[0].Rcode
		}
		for _, step := range []struct {
			name  string
			hosts []string
			want  int
		}{
			{"add", []string{dnsCovered, dnsUncovered}, dnsRcodeNoError},
			{"remove", []string{dnsCovered}, dnsRcodeNXDomain},
		} {
			start := setHosts(step.hosts...)
			polls := 0
			for {
				polls++
				if got := rcodeOf(); got == step.want {
					break
				}
				if time.Since(start) > dnsPolicyWindow {
					t.Fatalf("%s: answer for %s not rcode %d within %s", step.name, dnsUncovered, step.want, dnsPolicyWindow)
				}
				time.Sleep(100 * time.Millisecond)
			}
			t.Logf("%s %s: answer changed to rcode %d within %s (%d polls)", step.name, dnsUncovered, step.want,
				time.Since(start).Round(time.Millisecond), polls)
		}
	})

	t.Run("decision-events", func(t *testing.T) {
		logs := e.mustKubectl("-n", agentNS, "logs", agentPod)
		var evs []dnsEvent
		sc := bufio.NewScanner(strings.NewReader(logs))
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			l := sc.Text()
			if !strings.Contains(l, `"msg":"boxe.decision"`) {
				continue
			}
			var ev dnsEvent
			if err := json.Unmarshal([]byte(l), &ev); err != nil {
				t.Fatalf("decision event %q: %v", l, err)
			}
			if ev.Sandbox.PodUID == guestUID || ev.Sandbox.PodUID == dockerUID {
				evs = append(evs, ev)
			}
		}
		t.Logf("%d decision events for the test's Sandboxes", len(evs))
		find := func(what string, f func(dnsEvent) bool) *dnsEvent {
			t.Helper()
			for i := range evs {
				if f(evs[i]) {
					return &evs[i]
				}
			}
			t.Errorf("no decision event: %s", what)
			return nil
		}
		for _, ev := range evs {
			if ev.Level != "INFO" || ev.Schema != 1 || ev.Component != "dns-relay" || ev.Stage != "dns" || ev.Mode != "Enforce" ||
				ev.Instance != agentPod || ev.Node != dnsNode || ev.Sandbox.Namespace != dnsNS || ev.DNS.Transport == "" ||
				// Claimed Sandboxes are .../sandbox/<claim>, direct ones .../direct/<Sandbox name>.
				(ev.Sandbox.SPIFFEID != "spiffe://boxe.local/ns/"+dnsNS+"/sandbox/"+ev.Sandbox.Name &&
					ev.Sandbox.SPIFFEID != "spiffe://boxe.local/ns/"+dnsNS+"/direct/"+ev.Sandbox.SandboxName) ||
				(ev.DNS.QName != "" && ev.Destination.Host != ev.DNS.QName) {
				t.Errorf("event does not follow the contract: %+v", ev)
			}
			if _, err := time.Parse("2006-01-02T15:04:05.000Z", ev.Time); err != nil {
				t.Errorf("event time %q: %v", ev.Time, err)
			}
		}
		for _, transport := range []string{"udp", "tcp"} {
			if ev := find("deny "+dnsUncovered+" over "+transport, func(ev dnsEvent) bool {
				return ev.Sandbox.PodUID == guestUID && ev.DNS.QName == dnsUncovered && ev.DNS.Transport == transport &&
					ev.Decision == "deny" && ev.Reason == "name_not_covered" && ev.DNS.RCode == "NXDOMAIN"
			}); ev != nil {
				t.Logf("deny event: %+v", *ev)
				if ev.Sandbox.Name != "dns-guest" || ev.Sandbox.SandboxName != "dns-guest" || ev.Policy != nil {
					t.Errorf("deny event fields: %+v", *ev)
				}
			}
		}
		if ev := find("allow "+dnsCovered, func(ev dnsEvent) bool {
			return ev.Sandbox.PodUID == guestUID && ev.DNS.QName == dnsCovered && ev.Decision == "allow" &&
				ev.Reason == "name_covered" && ev.DNS.RCode == "NOERROR" && ev.DNS.QType == "A" && ev.DNS.QClass == "IN"
		}); ev != nil && (ev.Policy == nil || ev.Policy.Name != "dns-e2e" || ev.Rule == nil || ev.Rule.Index == nil ||
			*ev.Rule.Index != 0 || ev.Rule.Type != "https" || ev.Rule.Host != dnsCovered) {
			t.Errorf("allow event policy and rule: %+v", *ev)
		}
		find("refused AXFR", func(ev dnsEvent) bool {
			return ev.DNS.QType == "AXFR" && ev.Decision == "deny" && ev.Reason == "query_refused" && ev.DNS.RCode == "REFUSED"
		})
		find("refused CHAOS", func(ev dnsEvent) bool {
			return ev.DNS.QClass == "CLASS3" && ev.Reason == "query_refused"
		})
		find("allow after the policy edit", func(ev dnsEvent) bool {
			return ev.DNS.QName == dnsUncovered && ev.Decision == "allow" && ev.Policy != nil && ev.Rule != nil && ev.Rule.Host == dnsUncovered
		})
		find("deny from a nested container", func(ev dnsEvent) bool {
			return ev.Sandbox.PodUID == dockerUID && ev.DNS.QName == dnsUncovered && ev.Decision == "deny"
		})
		find("search-list expansion denied", func(ev dnsEvent) bool {
			return ev.DNS.QName == "kubernetes.default."+dnsNS+".svc.cluster.local" && ev.Reason == "name_not_covered"
		})
	})
}
