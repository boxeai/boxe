package identity

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"github.com/samueltorres/boxe/internal/localca"
)

type changingPool struct {
	staticPool
	ch chan struct{}
}

func (c changingPool) Changed() <-chan struct{} { return c.ch }

// The Sandbox CA's roots are published under signer boxe.dev/sandbox-identity
// as ClusterTrustBundle boxe.dev:sandbox-identity:primary.
func TestTrustBundle(t *testing.T) {
	cs := k8sfake.NewClientset()
	pool := newPool(t, localca.KeyTypeECDSAP256, 24*time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src := &changingPool{staticPool{pool}, make(chan struct{}, 1)}
	go RunTrustBundle(ctx, cs, src, time.Hour)

	wait := func(want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			ctb, err := cs.CertificatesV1().ClusterTrustBundles().Get(ctx, "boxe.dev:sandbox-identity:primary", metav1.GetOptions{})
			if err == nil && ctb.Spec.SignerName == "boxe.dev/sandbox-identity" && ctb.Spec.TrustBundle == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("ClusterTrustBundle not as expected: %v %v", ctb, err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	wait(pool.TrustBundlePEM())
}
