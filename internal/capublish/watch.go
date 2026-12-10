package capublish

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	certsv1 "k8s.io/api/certificates/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
)

const (
	defaultResync     = 5 * time.Minute
	defaultDebounce   = 200 * time.Millisecond
	defaultRetryInit  = time.Second
	defaultRetryMax   = 30 * time.Second
	watchReconnectMin = time.Second
	watchReconnectMax = 30 * time.Second
)

// Watcher keeps boxe's CA root ClusterTrustBundles and the Guest trust bundle
// reconciled against the configured intermediate Secrets and public-roots
// ClusterTrustBundles. It is safe to run as a single-replica Deployment with
// the same minimal RBAC as one-shot Publish (plus watch on the named
// intermediate Secrets and on ClusterTrustBundles).
type Watcher struct {
	CS       kubernetes.Interface
	Config   *Config
	Only     string
	Resync   time.Duration
	Debounce time.Duration
	RetryMin time.Duration
	RetryMax time.Duration
	Now      func() time.Time
	Log      *slog.Logger

	mu        sync.RWMutex
	published bool
	lastErr   error
}

// Ready reports whether the latest publish succeeded.
func (w *Watcher) Ready() error {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.lastErr != nil {
		return w.lastErr
	}
	if !w.published {
		return errors.New("initial CA publish has not completed")
	}
	return nil
}

func (w *Watcher) setStatus(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.published = true
	w.lastErr = err
}

// Run watches the configured intermediate Secrets and ClusterTrustBundles and
// republishes whenever they change, on error with exponential backoff, and on
// a periodic safety resync. It returns nil when ctx is canceled.
func (w *Watcher) Run(ctx context.Context) error {
	if err := w.Config.Validate(); err != nil {
		return err
	}
	log := w.Log
	if log == nil {
		log = slog.Default()
	}
	resync := w.Resync
	if resync <= 0 {
		resync = defaultResync
	}
	debounce := w.Debounce
	if debounce <= 0 {
		debounce = defaultDebounce
	}
	retryMin := w.RetryMin
	if retryMin <= 0 {
		retryMin = defaultRetryInit
	}
	retryMax := w.RetryMax
	if retryMax <= 0 {
		retryMax = defaultRetryMax
	}
	nowFn := w.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	managedBundles := map[string]bool{GuestTrustBundle: true}
	for _, ca := range w.Config.CAs {
		if w.Only != "" && ca.Name != w.Only {
			continue
		}
		if k, ok := Known[ca.Name]; ok {
			managedBundles[k.TrustBundle] = true
		}
	}

	poke := make(chan struct{}, 1)
	trigger := func() {
		select {
		case poke <- struct{}{}:
		default:
		}
	}

	var wg sync.WaitGroup

	// Watch ClusterTrustBundles for public-roots changes or drift on our bundles.
	wg.Add(1)
	go func() {
		defer wg.Done()
		watchLoop(ctx, log, "clustertrustbundles",
			func(ctx context.Context) (watch.Interface, error) {
				return w.CS.CertificatesV1().ClusterTrustBundles().Watch(ctx, metav1.ListOptions{
					AllowWatchBookmarks: true,
				})
			},
			func(ev watch.Event) bool {
				b, ok := ev.Object.(*certsv1.ClusterTrustBundle)
				if !ok {
					return true
				}
				return b.Spec.SignerName == PublicRootsSigner || managedBundles[b.Name]
			},
			trigger,
		)
	}()

	// Watch each configured intermediate Secret by name (matches RBAC resourceNames).
	for _, ca := range w.Config.CAs {
		if w.Only != "" && ca.Name != w.Only {
			continue
		}
		secretName := ca.Secret
		wg.Add(1)
		go func() {
			defer wg.Done()
			selector := fields.OneTermEqualSelector("metadata.name", secretName).String()
			watchLoop(ctx, log, "secret/"+secretName,
				func(ctx context.Context) (watch.Interface, error) {
					return w.CS.CoreV1().Secrets(w.Config.Namespace).Watch(ctx, metav1.ListOptions{
						FieldSelector:       selector,
						AllowWatchBookmarks: true,
					})
				},
				func(watch.Event) bool { return true },
				trigger,
			)
		}()
	}

	retry := retryMin
	runOnce := func() time.Duration {
		err := Publish(ctx, w.CS, w.Config, w.Only, nowFn(), log)
		w.setStatus(err)
		if err != nil {
			d := retry
			retry = min(retry*2, retryMax)
			log.Error("CA publish failed; will retry", "retryIn", d, "err", err)
			return d
		}
		retry = retryMin
		return resync
	}

	next := runOnce()
	timer := time.NewTimer(next)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil
		case <-timer.C:
			timer.Reset(runOnce())
		case <-poke:
			// Coalesce rapid bursts of watch events.
			if !sleepCtx(ctx, debounce) {
				wg.Wait()
				return nil
			}
			// Drain any poke that arrived during debounce.
			select {
			case <-poke:
			default:
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(runOnce())
		}
	}
}

func watchLoop(
	ctx context.Context,
	log *slog.Logger,
	what string,
	open func(context.Context) (watch.Interface, error),
	relevant func(watch.Event) bool,
	trigger func(),
) {
	backoff := watchReconnectMin
	connectedOnce := false
	for {
		if ctx.Err() != nil {
			return
		}
		wi, err := open(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Warn("watch open failed; retrying", "resource", what, "retryIn", backoff, "err", err)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, watchReconnectMax)
			continue
		}
		backoff = watchReconnectMin
		if connectedOnce {
			// Reconcile once after a reconnect in case events were missed while disconnected.
			trigger()
		}
		connectedOnce = true

		ch := wi.ResultChan()
		for {
			select {
			case <-ctx.Done():
				wi.Stop()
				return
			case ev, ok := <-ch:
				if !ok {
					goto reconnect
				}
				switch ev.Type {
				case watch.Added, watch.Modified, watch.Deleted:
					if relevant(ev) {
						trigger()
					}
				case watch.Error:
					log.Warn("watch error event; reconnecting", "resource", what, "object", ev.Object)
					wi.Stop()
					goto reconnect
				}
			}
		}
	reconnect:
		if !sleepCtx(ctx, backoff) {
			return
		}
		backoff = min(backoff*2, watchReconnectMax)
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
