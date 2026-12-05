//go:build linux

package enforce

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

func nft(t *testing.T, args string) (string, error) {
	t.Helper()
	out, err := exec.Command("sh", "-c", "nft "+args).CombinedOutput()
	return string(out), err
}

func mustNft(t *testing.T, args string) {
	t.Helper()
	if out, err := nft(t, args); err != nil {
		t.Fatalf("nft %s: %v: %s", args, err, out)
	}
}

// handleOf returns the handle of the one rule of chain whose listing
// contains pattern.
func handleOf(t *testing.T, chain, pattern string) string {
	t.Helper()
	out, err := nft(t, "-a list chain inet "+TableName+" "+chain)
	if err != nil {
		t.Fatalf("nft list chain: %v: %s", err, out)
	}
	re := regexp.MustCompile(`# handle (\d+)$`)
	var hs []string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, pattern) {
			if m := re.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
				hs = append(hs, m[1])
			}
		}
	}
	if len(hs) != 1 {
		t.Fatalf("chain %s: rules matching %q: %v\n%s", chain, pattern, hs, out)
	}
	return hs[0]
}

var tamperState = State{
	NodeInterfaces: []string{"eth0"},
	Exempt:         []string{"veth1111"},
	Sandboxes:      []Sandbox{sb("vethaaaa", "uid-a", "10.244.1.12", 20000, 20001)},
}

// TestExactCheck: every change to the table but its elements makes it not
// current, including those that keep each chain's rule count, and Apply
// rebuilds it. The table is unowned here so that nft may change it.
func TestExactCheck(t *testing.T) {
	requireScratchNetns(t)
	tbl := &Table{Owner: OwnerNever}
	_ = tbl.Delete()
	t.Cleanup(func() { _ = tbl.Delete() })
	cur, _ := tbl.Read()
	if err := tbl.Apply(cur, ElementsOf(tamperState)); err != nil {
		t.Fatal(err)
	}
	assertState(t, tbl, tamperState)

	for _, tc := range []struct {
		name   string
		tamper func(t *testing.T)
	}{
		{"standing drop replaced by accept, same count and comment", func(t *testing.T) {
			h := handleOf(t, chainPod, CommentUnregistered)
			mustNft(t, "replace rule inet boxe "+chainPod+" handle "+h+
				` iifname != @sandbox_src counter accept comment '"`+CommentUnregistered+`"'`)
		}},
		// google/nftables drops expressions it cannot decode: the rule
		// decodes as before, but holds more.
		{"undecodable expression in the standing drop", func(t *testing.T) {
			h := handleOf(t, chainPod, CommentUnregistered)
			mustNft(t, "replace rule inet boxe "+chainPod+" handle "+h+
				` iifname != @sandbox_src socket transparent 1 counter drop comment '"`+CommentUnregistered+`"'`)
		}},
		{"redirect replaced by a bare counter", func(t *testing.T) {
			h := handleOf(t, chainRedirect, "@tunnel_port")
			mustNft(t, "replace rule inet boxe "+chainRedirect+" handle "+h+" counter")
		}},
		{"forward drop matches another set", func(t *testing.T) {
			h := handleOf(t, chainForward, CommentForwardFrom)
			mustNft(t, "replace rule inet boxe "+chainForward+" handle "+h+
				` iifname @exempt counter drop comment '"`+CommentForwardFrom+`"'`)
		}},
		{"version comment kept, rule changed", func(t *testing.T) {
			h := handleOf(t, chainIngress, RulesetVersion)
			mustNft(t, "replace rule inet boxe "+chainIngress+" handle "+h+
				` accept comment '"`+tbl.versionComment()+`"'`)
		}},
		{"table dormant", func(t *testing.T) { mustNft(t, "add table inet boxe '{ flags dormant; }'") }},
		{"chain policy", func(t *testing.T) { mustNft(t, "add chain inet boxe "+chainOutput+" '{ policy drop; }'") }},
		{"extra chain", func(t *testing.T) { mustNft(t, "add chain inet boxe extra") }},
		{"extra set", func(t *testing.T) { mustNft(t, "add set inet boxe extra '{ type ipv4_addr; }'") }},
		{"extra named counter", func(t *testing.T) { mustNft(t, "add counter inet boxe extra") }},
		{"extra flowtable", func(t *testing.T) {
			mustNft(t, "add flowtable inet boxe extra '{ hook ingress priority 0; devices = { lo }; }'")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.tamper(t)
			cur, err := tbl.Read()
			if err != nil {
				t.Fatal(err)
			}
			if !cur.Exists || cur.Current || cur.Mismatch == "" {
				t.Fatalf("tampered table: exists=%v current=%v mismatch=%q\n%s", cur.Exists, cur.Current, cur.Mismatch, nftList(t))
			}
			t.Logf("mismatch: %s", cur.Mismatch)
			if err := tbl.Apply(cur, ElementsOf(tamperState)); err != nil {
				t.Fatalf("rebuild: %v", err)
			}
			assertState(t, tbl, tamperState)
		})
	}

	// An element added behind boxe-node's back keeps the table current but
	// differs from what was applied, and the next Apply removes it.
	mustNft(t, `add element inet boxe exempt '{ "vethevil" }'`)
	cur, _ = tbl.Read()
	if !cur.Current {
		t.Fatalf("an extra element made the table not current: %s", cur.Mismatch)
	}
	if Diff(cur.Elements, tbl.Applied()).Empty() {
		t.Fatal("an extra element is not a difference from the applied elements")
	}
	if err := tbl.Apply(cur, tbl.Applied()); err != nil {
		t.Fatal(err)
	}
	assertState(t, tbl, tamperState)
}

// TestOwnedTable: an owned table refuses every change from any other
// netlink socket, root's nft included, and survives nft flush ruleset.
// Closed, it stays in place unowned, is not current, and the next owner
// rebuilds it.
func TestOwnedTable(t *testing.T) {
	requireScratchNetns(t)
	tbl := &Table{Owner: OwnerRequire}
	_ = tbl.Delete()
	t.Cleanup(func() { _ = tbl.Delete(); _ = tbl.Close() })
	cur, _ := tbl.Read()
	if err := tbl.Apply(cur, ElementsOf(tamperState)); err != nil {
		t.Fatalf("owned table refused: %v", err)
	}
	assertState(t, tbl, tamperState)
	before := nftList(t)
	if !strings.Contains(before, "flags owner,persist") {
		t.Fatalf("table not owned and persistent:\n%s", before)
	}

	h := handleOf(t, chainPod, CommentUnregistered)
	for _, args := range []string{
		"add rule inet boxe " + chainPod + " accept",
		"replace rule inet boxe " + chainPod + " handle " + h + " accept",
		"add table inet boxe '{ flags dormant; }'",
		"flush chain inet boxe " + chainForward,
		"delete table inet boxe",
		`add element inet boxe exempt '{ "vethevil" }'`,
		"add chain inet boxe extra",
	} {
		out, err := nft(t, args)
		if err == nil || !strings.Contains(out, "Operation not permitted") {
			t.Errorf("nft %s: err=%v, want Operation not permitted: %s", args, err, out)
		}
	}
	if _, err := nft(t, "flush ruleset"); err != nil {
		t.Fatal(err)
	}
	assertState(t, tbl, tamperState)
	if after := nftList(t); after != before {
		t.Errorf("owned table changed:\n%s\n---\n%s", before, after)
	}

	// Another Table (another socket) sees a foreign owner and cannot rebuild.
	other := &Table{Owner: OwnerRequire}
	t.Cleanup(func() { _ = other.Close() })
	cur, err := other.Read()
	if err != nil || cur.Current || !cur.ForeignOwner {
		t.Fatalf("other socket: current=%v foreign=%v err=%v", cur.Current, cur.ForeignOwner, err)
	}
	if err := other.Apply(cur, ElementsOf(tamperState)); err == nil {
		t.Fatal("another socket rebuilt an owned table")
	}

	// The owner goes away (boxe-node restarts): the table stays, unowned,
	// still enforcing. It is not current, and is editable until the next
	// owner rebuilds it.
	if err := tbl.Close(); err != nil {
		t.Fatal(err)
	}
	out := nftList(t)
	if !strings.Contains(out, "flags persist") || strings.Contains(out, "owner") {
		t.Fatalf("closed owner: table not left persistent and unowned:\n%s", out)
	}
	mustNft(t, "replace rule inet boxe "+chainPod+" handle "+h+
		` iifname != @sandbox_src counter accept comment '"`+CommentUnregistered+`"'`)
	cur, _ = other.Read()
	if cur.Current || cur.ForeignOwner {
		t.Fatalf("orphaned table: current=%v foreign=%v", cur.Current, cur.ForeignOwner)
	}
	if err := other.Apply(cur, ElementsOf(tamperState)); err != nil {
		t.Fatalf("new owner rebuild: %v", err)
	}
	assertState(t, other, tamperState)
	if out, err := nft(t, "delete table inet boxe"); err == nil {
		t.Fatalf("rebuilt table not owned: delete succeeded: %s", out)
	}
	if err := other.Delete(); err != nil {
		t.Fatal(err)
	}
}

// TestOwnedRetried: under OwnerAuto a table built unowned after a refusal
// is built owned again on the next rebuild when the kernel allows it, and
// a table holding the probe's old fixed name does not get in the way.
func TestOwnedRetried(t *testing.T) {
	requireScratchNetns(t)
	mustNft(t, "add table inet "+TableName+"-owner-probe")
	t.Cleanup(func() { _, _ = nft(t, "delete table inet "+TableName+"-owner-probe") })
	tbl := &Table{Owner: OwnerAuto}
	_ = tbl.Delete()
	t.Cleanup(func() { _ = tbl.Delete(); _ = tbl.Close() })
	tbl.unowned.Store(true)
	cur, _ := tbl.Read()
	if err := tbl.Apply(cur, ElementsOf(tamperState)); err != nil {
		t.Fatal(err)
	}
	if !tbl.Owned() {
		t.Fatal("still unowned after a rebuild on a kernel with owned tables")
	}
	assertState(t, tbl, tamperState)
	if out := nftList(t); !strings.Contains(out, "flags owner,persist") {
		t.Fatalf("table not owned:\n%s", out)
	}
	if out, _ := nft(t, "list tables"); strings.Count(out, "owner-probe") != 1 {
		t.Fatalf("probe tables left behind:\n%s", out)
	}
}
