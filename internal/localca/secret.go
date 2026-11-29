package localca

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

// SecretKey is the data key under which the serialised pool is stored.
const SecretKey = "pool.json"

// EnsureSecret makes sure the Secret namespace/name holds a CA pool. If the
// Secret exists it is parsed and left untouched: existing key material is never
// regenerated. If it does not, a pool with one freshly generated CA is created.
// created reports whether this call created it.
func EnsureSecret(ctx context.Context, cs kubernetes.Interface, namespace, name, caID string, validity time.Duration) (pool *Pool, created bool, err error) {
	return EnsureSecretWith(ctx, cs, namespace, name, func() (*CA, error) { return GenerateCA(caID, KeyTypeECDSAP256, validity) })
}

// EnsureSecretWith is EnsureSecret with the pool's first CA made by
// generate, called only when the Secret does not exist.
func EnsureSecretWith(ctx context.Context, cs kubernetes.Interface, namespace, name string, generate func() (*CA, error)) (pool *Pool, created bool, err error) {
	api := cs.CoreV1().Secrets(namespace)
	existing, err := api.Get(ctx, name, metav1.GetOptions{})
	switch {
	case err == nil:
		pool, err := poolFromSecret(existing)
		if err != nil {
			return nil, false, fmt.Errorf("existing Secret %s/%s is not a usable CA pool (refusing to overwrite it): %w", namespace, name, err)
		}
		return pool, false, nil
	case !apierrors.IsNotFound(err):
		return nil, false, fmt.Errorf("reading Secret %s/%s: %w", namespace, name, err)
	}

	ca, err := generate()
	if err != nil {
		return nil, false, err
	}
	pool = &Pool{CAs: []*CA{ca}, ActiveForSigning: ca.ID}
	data, err := Marshal(pool)
	if err != nil {
		return nil, false, err
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels:    map[string]string{"app.kubernetes.io/part-of": "boxe", "boxe.dev/ca-pool": name},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{SecretKey: data},
	}
	if _, err := api.Create(ctx, secret, metav1.CreateOptions{}); err != nil {
		if apierrors.IsAlreadyExists(err) {
			// Someone else won the race; use theirs.
			return EnsureSecretWith(ctx, cs, namespace, name, generate)
		}
		return nil, false, fmt.Errorf("creating Secret %s/%s: %w", namespace, name, err)
	}
	return pool, true, nil
}

func poolFromSecret(s *corev1.Secret) (*Pool, error) {
	data, ok := s.Data[SecretKey]
	if !ok {
		return nil, fmt.Errorf("no %q key", SecretKey)
	}
	return Unmarshal(data)
}

// SecretWatcher keeps the latest valid pool from one Secret, using an informer
// restricted to that Secret's name. A Secret that is deleted or stops parsing
// keeps the last valid pool in place and is logged; until a first valid pool is
// seen, Current returns nil and the caller must not sign.
type SecretWatcher struct {
	namespace, name string
	pool            atomic.Pointer[Pool]
	changed         chan struct{}
	informer        cache.SharedIndexInformer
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
			slog.Error("CA pool Secret deleted; keeping the last loaded pool", "secret", w.namespace+"/"+w.name)
		},
	})
	return w
}

func (w *SecretWatcher) update(obj any) {
	s, ok := obj.(*corev1.Secret)
	if !ok || s.Name != w.name {
		return
	}
	pool, err := poolFromSecret(s)
	if err != nil {
		slog.Error("CA pool Secret is invalid; keeping the last loaded pool", "secret", w.namespace+"/"+w.name, "resourceVersion", s.ResourceVersion, "err", err)
		return
	}
	w.pool.Store(pool)
	ids := make([]string, 0, len(pool.CAs))
	for _, ca := range pool.CAs {
		ids = append(ids, ca.ID)
	}
	slog.Info("CA pool loaded", "secret", w.namespace+"/"+w.name, "resourceVersion", s.ResourceVersion, "cas", ids, "active", pool.ActiveForSigning)
	select {
	case w.changed <- struct{}{}:
	default:
	}
}

// Run runs the informer until ctx is done.
func (w *SecretWatcher) Run(ctx context.Context) { w.informer.Run(ctx.Done()) }

// HasSynced reports whether the initial list has been delivered.
func (w *SecretWatcher) HasSynced() bool { return w.informer.HasSynced() }

// Current returns the latest valid pool, or nil if none has been seen.
func (w *SecretWatcher) Current() *Pool { return w.pool.Load() }

// Changed is signalled (coalesced) each time a new pool is loaded.
func (w *SecretWatcher) Changed() <-chan struct{} { return w.changed }

// ErrNoPool is returned when no valid pool has been loaded yet.
var ErrNoPool = errors.New("no CA pool loaded")
