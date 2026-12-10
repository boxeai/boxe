package egress

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func makeTestJWT(exp time.Time) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	body, _ := json.Marshal(map[string]any{"exp": exp.Unix()})
	pay := base64.RawURLEncoding.EncodeToString(body)
	return hdr + "." + pay + ".sig"
}

func TestKubeTokenReviewerAudienceAndCache(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	tok := makeTestJWT(now.Add(10 * time.Minute))

	t.Run("rejects empty audiences (fail closed)", func(t *testing.T) {
		cs := fake.NewClientset()
		cs.PrependReactor("create", "tokenreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
			return true, &authenticationv1.TokenReview{
				Status: authenticationv1.TokenReviewStatus{
					Authenticated: true,
					Audiences:     nil,
					User: authenticationv1.UserInfo{
						Username: "system:serviceaccount:boxe-system:boxe-runner",
						Extra: map[string]authenticationv1.ExtraValue{
							extraPodName:  {"boxe-runner-abc"},
							extraPodUID:   {"pod-uid-1"},
							extraNodeName: {"node-1"},
						},
					},
				},
			}, nil
		})
		r := &KubeTokenReviewer{Client: cs, Now: func() time.Time { return now }}
		_, err := r.Review(context.Background(), tok)
		if !errors.Is(err, ErrTokenInvalid) {
			t.Fatalf("got err=%v, want ErrTokenInvalid", err)
		}
	})

	t.Run("accepts matching audience and serves from cache", func(t *testing.T) {
		var calls atomic.Int32
		cs := fake.NewClientset()
		cs.PrependReactor("create", "tokenreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
			calls.Add(1)
			return true, &authenticationv1.TokenReview{
				Status: authenticationv1.TokenReviewStatus{
					Authenticated: true,
					Audiences:     []string{ForwarderAudience},
					User: authenticationv1.UserInfo{
						Username: "system:serviceaccount:boxe-system:boxe-runner",
						Extra: map[string]authenticationv1.ExtraValue{
							extraPodName:  {"boxe-runner-abc"},
							extraPodUID:   {"pod-uid-1"},
							extraNodeName: {"node-1"},
						},
					},
				},
			}, nil
		})
		cur := now
		r := &KubeTokenReviewer{Client: cs, Now: func() time.Time { return cur }}
		info, err := r.Review(context.Background(), tok)
		if err != nil {
			t.Fatalf("first Review failed: %v", err)
		}
		if info.NodeName != "node-1" || info.ServiceAccount != "boxe-runner" {
			t.Fatalf("unexpected info: %+v", info)
		}
		if _, err := r.Review(context.Background(), tok); err != nil {
			t.Fatalf("cached Review failed: %v", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("expected 1 TokenReview call, got %d", calls.Load())
		}
		// Advance past MaxTTL (5m) -> must re-review.
		cur = now.Add(6 * time.Minute)
		if _, err := r.Review(context.Background(), tok); err != nil {
			t.Fatalf("post-TTL Review failed: %v", err)
		}
		if calls.Load() != 2 {
			t.Fatalf("expected 2 TokenReview calls after TTL, got %d", calls.Load())
		}
	})
}
