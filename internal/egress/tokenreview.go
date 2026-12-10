package egress

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	// ForwarderAudience is the TokenReview audience required for Sandbox pod
	// tokens presented to boxe-egress.
	ForwarderAudience = "boxe-egress"

	maxTokenCacheTTL     = 5 * time.Minute
	maxTokenCacheEntries = 16384
	tokenReviewTimeout   = 5 * time.Second

	extraPodName  = "authentication.kubernetes.io/pod-name"
	extraPodUID   = "authentication.kubernetes.io/pod-uid"
	extraNodeName = "authentication.kubernetes.io/node-name"
	saPrefix      = "system:serviceaccount:"
)

// ErrTokenInvalid indicates the bearer token failed authentication or lacked
// required pod claims (403, not 503).
var ErrTokenInvalid = errors.New("token invalid")

// TokenInfo is the pod and service-account identity extracted from a verified
// Kubernetes projected ServiceAccountToken.
type TokenInfo struct {
	Namespace      string
	ServiceAccount string
	PodName        string
	PodUID         string
	NodeName       string
	ExpiresAt      time.Time
}

// TokenReviewer authenticates a bearer token and returns the bound pod's
// namespace, name, and UID. Errors wrapping ErrTokenInvalid are 403 refusals;
// other errors are transient reviewer/API failures (503).
type TokenReviewer interface {
	Review(ctx context.Context, token string) (TokenInfo, error)
}

// KubeTokenReviewer verifies tokens via authentication.k8s.io/v1 TokenReview
// with audience boxe-egress and positive-caches verified tokens by sha256(token)
// for min(exp, 5m).
type KubeTokenReviewer struct {
	Client   kubernetes.Interface
	Audience string
	MaxTTL   time.Duration
	Timeout  time.Duration
	Now      func() time.Time

	mu       sync.Mutex
	cache    map[[32]byte]cachedToken
	inflight map[[32]byte]*reviewCall
}

type reviewCall struct {
	done chan struct{}
	info TokenInfo
	err  error
}

type cachedToken struct {
	info      TokenInfo
	cacheTill time.Time
}

func (k *KubeTokenReviewer) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

func (k *KubeTokenReviewer) audience() string {
	if k.Audience != "" {
		return k.Audience
	}
	return ForwarderAudience
}

func (k *KubeTokenReviewer) maxTTL() time.Duration {
	if k.MaxTTL > 0 {
		return k.MaxTTL
	}
	return maxTokenCacheTTL
}

func (k *KubeTokenReviewer) timeout() time.Duration {
	if k.Timeout > 0 {
		return k.Timeout
	}
	return tokenReviewTimeout
}

// Review authenticates token, serving positive hits from the in-memory cache
// until min(token.exp, now + MaxTTL). Negative results are never cached.
func (k *KubeTokenReviewer) Review(ctx context.Context, token string) (TokenInfo, error) {
	if token == "" {
		return TokenInfo{}, fmt.Errorf("%w: empty token", ErrTokenInvalid)
	}
	now := k.now()
	sum := sha256.Sum256([]byte(token))

	k.mu.Lock()
	if entry, ok := k.cache[sum]; ok && now.Before(entry.cacheTill) {
		k.mu.Unlock()
		return entry.info, nil
	}
	if call, ok := k.inflight[sum]; ok {
		k.mu.Unlock()
		select {
		case <-call.done:
			return call.info, call.err
		case <-ctx.Done():
			return TokenInfo{}, ctx.Err()
		}
	}
	call := &reviewCall{done: make(chan struct{})}
	if k.inflight == nil {
		k.inflight = make(map[[32]byte]*reviewCall)
	}
	k.inflight[sum] = call
	k.mu.Unlock()

	info, err := k.reviewUncached(ctx, token, sum, now)

	k.mu.Lock()
	call.info = info
	call.err = err
	delete(k.inflight, sum)
	close(call.done)
	k.mu.Unlock()
	return info, err
}

func (k *KubeTokenReviewer) reviewUncached(ctx context.Context, token string, sum [32]byte, now time.Time) (TokenInfo, error) {
	if k.Client == nil {
		return TokenInfo{}, errors.New("token reviewer client not configured")
	}
	aud := k.audience()
	// Use an independent bounded timeout so one caller's short deadline does not
	// fail concurrent callers deduplicated on the same rotated token.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), k.timeout())
	defer cancel()

	res, err := k.Client.AuthenticationV1().TokenReviews().Create(rctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{
			Token:     token,
			Audiences: []string{aud},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return TokenInfo{}, fmt.Errorf("TokenReview API call: %w", err)
	}
	if !res.Status.Authenticated || res.Status.Error != "" {
		msg := res.Status.Error
		if msg == "" {
			msg = "not authenticated"
		}
		return TokenInfo{}, fmt.Errorf("%w: %s", ErrTokenInvalid, msg)
	}
	if !slices.Contains(res.Status.Audiences, aud) {
		return TokenInfo{}, fmt.Errorf("%w: token audiences %v do not include %q", ErrTokenInvalid, res.Status.Audiences, aud)
	}
	ns, sa, ok := serviceAccountParts(res.Status.User.Username)
	if !ok {
		return TokenInfo{}, fmt.Errorf("%w: subject is not a service account", ErrTokenInvalid)
	}
	podName := firstExtra(res.Status.User.Extra, extraPodName)
	podUID := firstExtra(res.Status.User.Extra, extraPodUID)
	nodeName := firstExtra(res.Status.User.Extra, extraNodeName)
	if podName == "" || podUID == "" {
		return TokenInfo{}, fmt.Errorf("%w: token is not bound to a pod", ErrTokenInvalid)
	}

	exp := jwtExpiry(token)
	cacheTill := now.Add(k.maxTTL())
	if !exp.IsZero() {
		if !now.Before(exp) {
			return TokenInfo{}, fmt.Errorf("%w: token expired", ErrTokenInvalid)
		}
		if exp.Before(cacheTill) {
			cacheTill = exp
		}
	}
	info := TokenInfo{
		Namespace:      ns,
		ServiceAccount: sa,
		PodName:        podName,
		PodUID:         podUID,
		NodeName:       nodeName,
		ExpiresAt:      exp,
	}

	k.mu.Lock()
	if k.cache == nil {
		k.cache = make(map[[32]byte]cachedToken)
	}
	if len(k.cache) >= maxTokenCacheEntries {
		for key, e := range k.cache {
			if !now.Before(e.cacheTill) {
				delete(k.cache, key)
			}
		}
		if len(k.cache) >= maxTokenCacheEntries {
			// Evict a bounded quarter of entries instead of wiping the entire
			// cache to avoid thundering herds against kube-apiserver.
			evict := maxTokenCacheEntries / 4
			for key := range k.cache {
				delete(k.cache, key)
				evict--
				if evict <= 0 {
					break
				}
			}
		}
	}
	k.cache[sum] = cachedToken{info: info, cacheTill: cacheTill}
	k.mu.Unlock()

	return info, nil
}

func serviceAccountParts(username string) (string, string, bool) {
	rest, ok := strings.CutPrefix(username, saPrefix)
	if !ok {
		return "", "", false
	}
	ns, sa, ok := strings.Cut(rest, ":")
	if !ok || ns == "" || sa == "" || strings.Contains(sa, ":") {
		return "", "", false
	}
	return ns, sa, true
}

func firstExtra(extra map[string]authenticationv1.ExtraValue, key string) string {
	vals := extra[key]
	if len(vals) != 1 {
		return ""
	}
	return vals[0]
}

// jwtExpiry extracts the unverified exp claim from a JWT solely to bound the
// positive cache TTL below the token's expiry after TokenReview has already
// verified the token. Returns zero time if unparsable.
func jwtExpiry(token string) time.Time {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil || claims.Exp <= 0 {
		return time.Time{}
	}
	return time.Unix(claims.Exp, 0).UTC()
}
