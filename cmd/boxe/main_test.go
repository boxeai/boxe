package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/boxeai/boxe/internal/version"
)

func TestDispatchUsageAndVersion(t *testing.T) {
	t.Run("missing subcommand exits 2 with usage on stderr", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := runMain(context.Background(), nil, &out, &errBuf); code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
		if out.Len() != 0 || !strings.Contains(errBuf.String(), "usage: boxe <command>") {
			t.Fatalf("stdout=%q stderr=%q", out.String(), errBuf.String())
		}
	})

	t.Run("unknown subcommand exits 2 with usage on stderr", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := runMain(context.Background(), []string{"does-not-exist"}, &out, &errBuf); code != 2 {
			t.Fatalf("code = %d, want 2", code)
		}
		if out.Len() != 0 || !strings.Contains(errBuf.String(), "usage: boxe <command>") {
			t.Fatalf("stdout=%q stderr=%q", out.String(), errBuf.String())
		}
	})

	t.Run("version prints version and exits 0", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := runMain(context.Background(), []string{"version"}, &out, &errBuf); code != 0 {
			t.Fatalf("code = %d, want 0 (stderr=%q)", code, errBuf.String())
		}
		if got := strings.TrimSpace(out.String()); got != version.Version {
			t.Fatalf("stdout = %q, want %q", got, version.Version)
		}
	})

	t.Run("invalid sub-subcommands exit 2", func(t *testing.T) {
		for _, args := range [][]string{
			{"ca"},
			{"ca", "bogus"},
			{"forwarder", "bogus"},
			{"identity", "bogus"},
			{"identity", "keys"},
		} {
			var out, errBuf bytes.Buffer
			if code := runMain(context.Background(), args, &out, &errBuf); code != 2 {
				t.Errorf("%v: code = %d, want 2 (stderr=%q)", args, code, errBuf.String())
			}
			if !strings.Contains(errBuf.String(), "usage:") {
				t.Errorf("%v: stderr %q does not contain usage", args, errBuf.String())
			}
		}
	})
}
