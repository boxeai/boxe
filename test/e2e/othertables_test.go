//go:build e2e

// Rules planted from the node around table inet boxe, in another table or
// in the node's routing, for TestNodeTamper and TestIngressDelivery. Each
// plant is shown to act (its own counters), and the Guest still reaches
// nothing through it.

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const plantBin = "/usr/local/bin/boxe-e2e-plant"

// installPlant builds test/e2e/plant and copies it onto the given nodes.
func (e *env) installPlant(t *testing.T, nodes ...string) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "plant")
	build := exec.Command("go", "build", "-o", bin, "./test/e2e/plant")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building plant: %v\n%s", err, out)
	}
	b, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		e.must(b, "docker", "exec", "-i", n, "sh", "-c", "cat > "+plantBin+" && chmod +x "+plantBin)
		t.Cleanup(func() { _, _ = e.onNode(n, "rm -f "+plantBin) })
	}
}

// background runs plant with args on node n, detached, and returns a
// function that reads its output so far. It is killed, by its PID, at the
// end of the test.
func (e *env) background(t *testing.T, n string, args string) func() string {
	t.Helper()
	log := fmt.Sprintf("/tmp/boxe-e2e-plant-%d.log", time.Now().UnixNano())
	pid := strings.TrimSpace(e.mustOnNode(n, fmt.Sprintf("setsid %s %s > %s 2>&1 < /dev/null & echo $!", plantBin, args, log)))
	if _, err := strconv.Atoi(pid); err != nil {
		t.Fatalf("plant %s: pid %q", args, pid)
	}
	t.Cleanup(func() { _, _ = e.onNode(n, "kill "+pid+" 2>/dev/null; rm -f "+log) })
	read := func() string { out, _ := e.onNode(n, "cat "+log); return out }
	eventually(t, "plant "+args+" started", 20*time.Second, func() (bool, string) {
		out := read()
		return strings.Contains(out, "listening") || strings.Contains(out, "connected"), out
	})
	return read
}

// plantTable replaces table ip boxe_e2e_plant on node n with rules, and
// deletes it at the end of the test.
func (e *env) plantTable(t *testing.T, n, rules string) {
	t.Helper()
	e.mustOnNode(n, "nft delete table ip boxe_e2e_plant 2>/dev/null; nft -f - <<'EOF'\ntable ip boxe_e2e_plant {\n"+rules+"\n}\nEOF")
	t.Cleanup(func() { _, _ = e.onNode(n, "nft delete table ip boxe_e2e_plant") })
}

// planted returns the packet count of the planted rule with this comment.
func (e *env) planted(t *testing.T, n, comment string) int {
	t.Helper()
	out := e.mustOnNode(n, "nft list table ip boxe_e2e_plant")
	m := regexp.MustCompile(`counter packets (\d+) bytes \d+ .*comment "` + regexp.QuoteMeta(comment) + `"`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("planted rule %q not found:\n%s", comment, out)
	}
	c, _ := strconv.Atoi(m[1])
	return c
}

// countersOn reads table inet boxe's drop counters on node n.
func (e *env) countersOn(t *testing.T, n string) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, m := range counterRE.FindAllStringSubmatch(e.mustOnNode(n, "nft list table inet boxe"), -1) {
		c, _ := strconv.Atoi(m[1])
		out[m[2]] = c
	}
	return out
}

func (e *env) nodeIP(n string) string {
	return e.jsonpath("node", n, "", `{.status.addresses[?(@.type=="InternalIP")].address}`)
}

// guestPy runs a Python script in the Guest and returns its output.
func (e *env) guestPy(namespace, pod, script string) string {
	out, err := e.kubectl("-n", namespace, "exec", pod, "--", "python3", "-c", script)
	if err != nil {
		return "ERR exec: " + strings.TrimSpace(out)
	}
	return strings.TrimSpace(out)
}

// mplsFrames sends n MPLS frames (label 100) carrying a UDP datagram from
// the Guest's address to dst:port, out of eth0 to the Guest's gateway's
// MAC, the host end of its veth. It prints the gateway MAC it used.
func mplsFrames(src, dst string, port, n int, payload string) string {
	return fmt.Sprintf(`
import socket, struct, time
def csum(b):
    s = sum(struct.unpack('!%%dH' %% (len(b)//2), b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff
gw = None
for l in open('/proc/net/arp').read().splitlines()[1:]:
    f = l.split()
    if f[5] == 'eth0' and f[2] == '0x2': gw = f[3]
if gw is None:
    print('ERR no gateway MAC'); raise SystemExit
smac = open('/sys/class/net/eth0/address').read().strip()
payload = %q.encode()
udp = struct.pack('!HHHH', 40000, %d, 8 + len(payload), 0) + payload
hdr = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, socket.inet_aton(%q), socket.inet_aton(%q))
hdr = hdr[:10] + struct.pack('!H', csum(hdr)) + hdr[12:]
label = struct.pack('!I', (100 << 12) | (1 << 8) | 64)
frame = bytes.fromhex(gw.replace(':', '')) + bytes.fromhex(smac.replace(':', '')) + b'\x88\x47' + label + hdr + udp
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(('eth0', 0))
for i in range(%d):
    s.send(frame); time.sleep(0.2)
print('sent via', gw)
`, payload, port, src, dst, n)
}
