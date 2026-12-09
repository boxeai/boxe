package sandboxtoken

import (
	"context"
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
	"k8s.io/client-go/util/retry"
)

// secretKey is the data key under which the serialised pool is stored.
const secretKey = "pool.json"

// EnsureSecret makes sure the Secret namespace/name holds a key pool. An
// existing Secret is parsed and never overwritten; a missing one is created
// with one generated key of bits bits, active.
func EnsureSecret(ctx context.Context, cs kubernetes.Interface, namespace, name string, bits int) (pool *Pool, created bool, err error) {
	api := cs.CoreV1().Secrets(namespace)
	existing, err := api.Get(ctx, name, metav1.GetOptions{})
	switch {
	case err == nil:
		p, err := poolFromSecret(existing)
		if err != nil {
			return nil, false, fmt.Errorf("existing Secret %s/%s is not a usable token key pool (refusing to overwrite it): %w", namespace, name, err)
		}
		return p, false, nil
	case !apierrors.IsNotFound(err):
		return nil, false, fmt.Errorf("reading Secret %s/%s: %w", namespace, name, err)
	}
	k, err := GenerateKey(bits, time.Now())
	if err != nil {
		return nil, false, err
	}
	pool, err = NewPool(k)
	if err != nil {
		return nil, false, err
	}
	data, err := marshalPool(pool)
	if err != nil {
		return nil, false, err
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: namespace,
			Labels: map[string]string{"app.kubernetes.io/part-of": "boxe", "boxe.dev/token-key-pool": name},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{secretKey: data},
	}
	if _, err := api.Create(ctx, secret, metav1.CreateOptions{}); err != nil {
		if apierrors.IsAlreadyExists(err) {
			return EnsureSecret(ctx, cs, namespace, name, bits)
		}
		return nil, false, fmt.Errorf("creating Secret %s/%s: %w", namespace, name, err)
	}
	return pool, true, nil
}

// UpdateSecret reads the pool from the Secret, applies change, and writes it
// back, retrying on a write conflict. Nothing is written if change fails or
// the result does not marshal.
func UpdateSecret(ctx context.Context, cs kubernetes.Interface, namespace, name string, change func(*Pool) error) (*Pool, error) {
	api := cs.CoreV1().Secrets(namespace)
	var out *Pool
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		s, err := api.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		p, err := poolFromSecret(s)
		if err != nil {
			return fmt.Errorf("Secret %s/%s: %w", namespace, name, err)
		}
		if err := change(p); err != nil {
			return err
		}
		data, err := marshalPool(p)
		if err != nil {
			return err
		}
		s = s.DeepCopy()
		s.Data[secretKey] = data
		if _, err := api.Update(ctx, s, metav1.UpdateOptions{}); err != nil {
			return err
		}
		out = p
		return nil
	})
	return out, err
}

// ReadSecret returns the pool in the Secret.
func ReadSecret(ctx context.Context, cs kubernetes.Interface, namespace, name string) (*Pool, error) {
	s, err := cs.CoreV1().Secrets(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	return poolFromSecret(s)
}

func poolFromSecret(s *corev1.Secret) (*Pool, error) {
	data, ok := s.Data[secretKey]
	if !ok {
		return nil, fmt.Errorf("no %q key", secretKey)
	}
	return unmarshalPool(data)
}

// SecretWatcher keeps the latest valid pool from one Secret, through an
// informer field-selected on its name. A Secret that is deleted or stops
// parsing keeps the last valid pool and is logged; until a first valid pool
// is seen Current returns nil, and nothing may be signed or published.
type SecretWatcher struct {
	namespace, name string
	pool            atomic.Pointer[Pool]
	informer        cache.SharedIndexInformer
}

// NewSecretWatcher returns a watcher for namespace/name. Call Run to start
// it.
func NewSecretWatcher(cs kubernetes.Interface, namespace, name string) *SecretWatcher {
	w := &SecretWatcher{namespace: namespace, name: name}
	f := informers.NewSharedInformerFactoryWithOptions(cs, 10*time.Minute,
		informers.WithNamespace(namespace),
		informers.WithTweakListOptions(func(o *metav1.ListOptions) {
			o.FieldSelector = fields.OneTermEqualSelector("metadata.name", name).String()
		}))
	w.informer = f.Core().V1().Secrets().Informer()
	_, _ = w.informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    w.update,
		UpdateFunc: func(_, obj any) { w.update(obj) },
		DeleteFunc: func(any) {
			slog.Error("token key pool Secret deleted; keeping the last loaded pool", "secret", w.namespace+"/"+w.name)
		},
	})
	return w
}

func (w *SecretWatcher) update(obj any) {
	s, ok := obj.(*corev1.Secret)
	if !ok || s.Name != w.name {
		return
	}
	p, err := poolFromSecret(s)
	if err != nil {
		slog.Error("token key pool Secret is invalid; keeping the last loaded pool", "secret", w.namespace+"/"+w.name, "resourceVersion", s.ResourceVersion, "err", err)
		return
	}
	w.pool.Store(p)
	ids := make([]string, 0, len(p.Keys))
	for _, k := range p.Keys {
		ids = append(ids, k.ID)
	}
	slog.Info("token key pool loaded", "secret", w.namespace+"/"+w.name, "resourceVersion", s.ResourceVersion, "keys", ids, "active", p.Active)
}

// Run runs the informer until ctx is done.
func (w *SecretWatcher) Run(ctx context.Context) { w.informer.Run(ctx.Done()) }

// Current returns the latest valid pool, or nil if none has been seen.
func (w *SecretWatcher) Current() *Pool { return w.pool.Load() }
