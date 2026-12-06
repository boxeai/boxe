package sandboxcli

import (
	"errors"
	"fmt"
	"testing"

	"k8s.io/streaming/pkg/httpstream"
)

// The WebSocket executor's upgrade failure, as client-go returns it, falls
// back to SPDY; any other error does not.
func TestFallBackToSPDY(t *testing.T) {
	upgrade := fmt.Errorf("dial: %w", &httpstream.UpgradeFailureError{Cause: errors.New("403")})
	if !fallBackToSPDY(upgrade) {
		t.Errorf("upgrade failure %v: no fallback", upgrade)
	}
	if !fallBackToSPDY(errors.New("proxy: unknown scheme: https")) {
		t.Error("HTTPS proxy error: no fallback")
	}
	if fallBackToSPDY(errors.New("connection refused")) {
		t.Error("other error: fallback")
	}
}
