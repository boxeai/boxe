package identity

import (
	"context"
	"log/slog"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/samueltorres/boxe/internal/localca"
)

// WatchedPool is a PoolSource that also signals changes, such as
// localca.SecretWatcher.
type WatchedPool interface {
	PoolSource
	Changed() <-chan struct{}
}

// RunTrustBundle keeps ClusterTrustBundle TrustBundleName (signer SignerName)
// equal to the Sandbox CA pool's roots, on every pool change and every resync,
// until ctx is done.
func RunTrustBundle(ctx context.Context, cs kubernetes.Interface, pools WatchedPool, resync time.Duration) {
	runBundle(ctx, pools, resync, TrustBundleName, func(pool *localca.Pool) error { return EnsureTrustBundle(ctx, cs, pool) })
}

// runBundle calls ensure with the current pool on every pool change and
// every resync, until ctx is done.
func runBundle(ctx context.Context, pools WatchedPool, resync time.Duration, name string, ensure func(*localca.Pool) error) {
	t := time.NewTicker(resync)
	defer t.Stop()
	for {
		if pool := pools.Current(); pool != nil {
			if err := ensure(pool); err != nil {
				slog.Error("reconciling ClusterTrustBundle", "name", name, "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-pools.Changed():
		case <-t.C:
		}
	}
}

// EnsureTrustBundle publishes pool's roots as the Sandbox identity trust
// bundle.
func EnsureTrustBundle(ctx context.Context, cs kubernetes.Interface, pool *localca.Pool) error {
	return localca.EnsureClusterTrustBundle(ctx, cs, TrustBundleName, SignerName,
		map[string]string{"app.kubernetes.io/part-of": "boxe", "boxe.dev/trust-bundle": "sandbox-identity"}, pool)
}
