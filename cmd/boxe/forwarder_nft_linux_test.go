//go:build linux

package main

import (
	"bytes"
	"testing"

	"github.com/google/nftables/expr"
)

func TestBuildNFTRules(t *testing.T) {
	rules := buildNFTRules(15001, 15053, 0x0b0e)

	if len(rules.output) != 7 {
		t.Fatalf("output has %d rules, want 7", len(rules.output))
	}
	if m, ok := rules.output[0][0].(*expr.Meta); !ok || m.Key != expr.MetaKeyMARK {
		t.Fatalf("output[0] is not mark return: %#v", rules.output[0])
	}
	if m, ok := rules.output[1][0].(*expr.Meta); !ok || m.Key != expr.MetaKeyOIFNAME {
		t.Fatalf("output[1] is not oifname guard: %#v", rules.output[1])
	}
	if cmp, ok := rules.output[1][1].(*expr.Cmp); !ok || cmp.Op != expr.CmpOpNeq || !bytes.Equal(cmp.Data, ifname("eth0")) {
		t.Fatalf("output[1] cmp = %#v, want != eth0", rules.output[1][1])
	}
	if _, ok := rules.output[2][0].(*expr.Fib); !ok {
		t.Fatalf("output[2] is not fibLocalReturn before DNS redirect")
	}

	if len(rules.prerouting) != 7 {
		t.Fatalf("prerouting has %d rules, want 7", len(rules.prerouting))
	}
	if m, ok := rules.prerouting[0][0].(*expr.Meta); !ok || m.Key != expr.MetaKeyIIFNAME {
		t.Fatalf("prerouting[0] is not iifname guard: %#v", rules.prerouting[0])
	}
	if _, ok := rules.prerouting[1][0].(*expr.Fib); !ok {
		t.Fatalf("prerouting[1] is not fibLocalReturn before DNS redirect")
	}
	fib, ok := rules.prerouting[3][2].(*expr.Fib)
	if !ok || !fib.FlagDADDR || fib.FlagIIF || !fib.ResultOIFNAME {
		t.Fatalf("prerouting[3] fib = %#v, want FlagDADDR+ResultOIFNAME (without FlagIIF)", rules.prerouting[3][2])
	}
	if cmp, ok := rules.prerouting[3][3].(*expr.Cmp); !ok || cmp.Op != expr.CmpOpNeq || !bytes.Equal(cmp.Data, ifname("eth0")) {
		t.Fatalf("prerouting[3] cmp = %#v, want != eth0", rules.prerouting[3][3])
	}
}
