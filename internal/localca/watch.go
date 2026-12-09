package localca

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

// maxNotBeforeRetrySkew bounds how far ahead a newly issued certificate's
// NotBefore may be for SecretWatcher to schedule a short retry instead of
// waiting for the next informer resync.
const maxNotBeforeRetrySkew = 5 * time.Minute

// SecretWatcher keeps the latest valid CA from one kubernetes.io/tls
// Secret, using an informer restricted to that Secret's name. A Secret that
// is deleted or stops parsing keeps the last valid CA in place and is
// logged; until a first valid CA is seen, Current returns nil and the
// caller must not sign.
type SecretWatcher struct {
	namespace, name string
	ca              atomic.Pointer[CA]
	changed         chan struct{}
	informer        cache.SharedIndexInformer

	mu      sync.Mutex
	retry   *time.Timer
	stopped bool
	now     func() time.Time
}

// NewSecretWatcher returns a watcher for namespace/name. Call Run to start it.
func NewSecretWatcher(cs kubernetes.Interface, namespace, name string) *SecretWatcher {
	w := &SecretWatcher{namespace: namespace, name: name, changed: make(chan struct{}, 1)}
	f := informers.NewSharedInformerFactoryWithOptions(cs, 10*time.Minute,
		informers.WithNamespace(namespace),
		informers.WithTweakListOptions(func(o *metav1.ListOptions) {
			o.FieldSelector = fields.OneTermEqualSelector("metadata.name", name).String()
		}))
	w.informer = f.Core().V1().Secrets().Informer()
	_, _ = w.informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { w.update(obj) },
		UpdateFunc: func(_, obj any) { w.update(obj) },
		DeleteFunc: func(any) {
			w.cancelRetry()
			slog.Error("signing CA Secret deleted; keeping the last loaded CA", "secret", w.namespace+"/"+w.name)
		},
	})
	return w
}

func (w *SecretWatcher) clock() time.Time {
	if w.now != nil {
		return w.now()
	}
	return time.Now()
}

func (w *SecretWatcher) cancelRetry() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.retry != nil {
		w.retry.Stop()
		w.retry = nil
	}
}

func (w *SecretWatcher) update(obj any) {
	s, ok := obj.(*corev1.Secret)
	if !ok || s.Name != w.name {
		return
	}
	w.cancelRetry()
	now := w.clock()
	ca, err := FromSecret(s, now)
	if err != nil {
		var nyv *notYetValidError
		if errors.As(err, &nyv) {
			if wait := nyv.notBefore.Sub(now); wait > 0 && wait <= maxNotBeforeRetrySkew {
				snap := s.DeepCopy()
				w.mu.Lock()
				if !w.stopped {
					w.retry = time.AfterFunc(wait+10*time.Millisecond, func() { w.update(snap) })
				}
				w.mu.Unlock()
				slog.Info("signing CA Secret is not yet valid; retrying at NotBefore",
					"secret", w.namespace+"/"+w.name, "resourceVersion", s.ResourceVersion,
					"notBefore", nyv.notBefore.UTC().Format(time.RFC3339))
				return
			}
		}
		slog.Error("signing CA Secret is invalid; keeping the last loaded CA", "secret", w.namespace+"/"+w.name, "resourceVersion", s.ResourceVersion, "err", err)
		return
	}
	if cur := w.ca.Load(); cur != nil && cur.Certificate.Equal(ca.Certificate) && cur.Root.Equal(ca.Root) {
		return
	}
	w.ca.Store(ca)
	slog.Info("signing CA loaded", "secret", w.namespace+"/"+w.name, "resourceVersion", s.ResourceVersion, "ca", ca.ID,
		"notAfter", ca.NotAfter().UTC().Format(time.RFC3339))
	select {
	case w.changed <- struct{}{}:
	default:
	}
}

// Run runs the informer until ctx is done.
func (w *SecretWatcher) Run(ctx context.Context) {
	w.informer.Run(ctx.Done())
	w.mu.Lock()
	w.stopped = true
	if w.retry != nil {
		w.retry.Stop()
		w.retry = nil
	}
	w.mu.Unlock()
}

// HasSynced reports whether the initial list has been delivered.
func (w *SecretWatcher) HasSynced() bool { return w.informer.HasSynced() }

// Current returns the latest valid CA, or nil if none has been seen.
func (w *SecretWatcher) Current() *CA { return w.ca.Load() }

// Changed is signalled (coalesced) each time a new CA is loaded.
func (w *SecretWatcher) Changed() <-chan struct{} { return w.changed }

// DirSource reloads a CA from a kubernetes.io/tls Secret mounted as a
// volume: the files tls.crt, tls.key and ca.crt in Dir. It keeps the last
// valid CA: a read that fails, or that catches the kubelet between two
// versions of the Secret (a key that does not match its certificate),
// changes nothing and the next Reload tries again.
type DirSource struct {
	Dir string

	mu  sync.Mutex
	ca  *CA
	raw [3][]byte
}

// Reload reads the files; on any error the previous CA stays.
func (d *DirSource) Reload() error {
	var raw [3][]byte
	for i, name := range []string{corev1.TLSCertKey, corev1.TLSPrivateKeyKey, corev1.ServiceAccountRootCAKey} {
		b, err := os.ReadFile(filepath.Join(d.Dir, name))
		if err != nil {
			return err
		}
		raw[i] = b
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ca != nil && bytes.Equal(raw[0], d.raw[0]) && bytes.Equal(raw[1], d.raw[1]) && bytes.Equal(raw[2], d.raw[2]) {
		return nil
	}
	ca, err := Parse(raw[0], raw[1], raw[2], time.Now())
	if err != nil {
		return err
	}
	d.ca, d.raw = ca, raw
	slog.Info("signing CA loaded", "dir", d.Dir, "ca", ca.ID, "notAfter", ca.NotAfter().UTC().Format(time.RFC3339))
	return nil
}

// Current returns the last valid CA, or nil if none was loaded.
func (d *DirSource) Current() *CA {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ca
}

// Every calls Reload every interval until ctx is done, logging failures.
func (d *DirSource) Every(ctx context.Context, interval time.Duration, log *slog.Logger) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := d.Reload(); err != nil {
				log.Error("reloading the signing CA; keeping the previous one", "dir", d.Dir, "err", err)
			}
		}
	}
}
