package sandboxcli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/boxeai/boxe/internal/lint"
	"github.com/boxeai/boxe/internal/policyfile"
)

func TestRunAdviseOfflineProducesLintCleanPolicy(t *testing.T) {
	ndjson := strings.Join([]string{
		`{"time":"2026-12-10T10:00:01Z","msg":"boxe.decision","stage":"http","decision":"deny","reason":"NoMatchingRoute","sandbox":{"namespace":"research","name":"alice-coding"},"destination":{"host":"api.anthropic.com","port":443,"sni":"api.anthropic.com"},"request":{"method":"POST","path":"/v1/messages"}}`,
		`{"time":"2026-12-10T10:00:02Z","msg":"boxe.decision","stage":"http","decision":"allow","would_deny":true,"reason":"NoMatchingRoute","sandbox":{"namespace":"research","name":"alice-coding"},"destination":{"host":"api.github.com","port":443,"sni":"api.github.com"},"request":{"method":"GET","path":"/repos/boxeai/boxe"}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	env := Env{
		Stdin:  strings.NewReader(ndjson),
		Stdout: &stdout,
		Stderr: &stderr,
		// NewClients is nil: proves --events - never touches kubeconfig.
	}
	code := RunAdvise([]string{"--events", "-", "--sandbox", "alice-coding", "--selector", "boxe.ai/class=coding"}, env)
	if code != ExitOK {
		t.Fatalf("RunAdvise exited %d: stderr=%s", code, stderr.String())
	}

	// Generated YAML must load cleanly through policyfile and pass lint with zero errors/warnings.
	set, err := policyfile.Load([]string{"-"}, strings.NewReader(stdout.String()), "research")
	if err != nil {
		t.Fatalf("generated YAML failed policyfile.Load: %v\n%s", err, stdout.String())
	}
	for _, f := range lint.Run(set) {
		if f.Severity != lint.Info {
			t.Errorf("generated policy has lint finding: %s\n%s", f, stdout.String())
		}
	}
}
