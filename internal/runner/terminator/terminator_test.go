package terminator

import (
	"net/http"
	"testing"
)

func TestStampIdentityHeadersStripsGuestSpoofs(t *testing.T) {
	term := &Terminator{
		opts: Options{
			Identity: ChannelIdentity{
				Namespace:   "research",
				SandboxName: "sbx-1",
				SandboxUID:  "sbx-uid-1",
				PodUID:      "pod-uid-1",
				InstanceUID: "inst-uid-1",
			},
		},
	}
	h := http.Header{
		"X-Boxe-Runner-Namespace": []string{"evil-ns"},
		"X-Boxe-Runner-Sandbox":   []string{"victim"},
		"X-Boxe-Custom-Spoof":     []string{"1"},
		"Proxy-Authorization":     []string{"Bearer guest-fake"},
		"Authorization":           []string{"Bearer guest-fake"},
		"Content-Type":            []string{"application/dns-message"},
	}
	term.stampIdentityHeaders(h)

	if got := h.Get(HeaderRunnerNamespace); got != "research" {
		t.Fatalf("namespace = %q, want research", got)
	}
	if got := h.Get(HeaderRunnerSandbox); got != "sbx-1" {
		t.Fatalf("sandbox = %q, want sbx-1", got)
	}
	if got := h.Get("X-Boxe-Custom-Spoof"); got != "" {
		t.Fatalf("spoofed X-Boxe-* header survived: %q", got)
	}
	if got := h.Get("Proxy-Authorization"); got != "" {
		t.Fatalf("guest Proxy-Authorization survived: %q", got)
	}
	if got := h.Get("Content-Type"); got != "application/dns-message" {
		t.Fatalf("non-boxe header lost: %q", got)
	}
}
