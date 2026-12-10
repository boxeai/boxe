package egress

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

const (
	// UpstreamCAConfigMap is the optional ConfigMap holding extra PEM CA
	// certificates trusted by boxe-egress for upstream TLS re-origination.
	UpstreamCAConfigMap = "boxe-egress-upstream-ca"
	// UpstreamCABaseFile is the base public-roots bundle copied into the shared
	// upstream-ca directory by the upstream-ca init container.
	UpstreamCABaseFile = "base.pem"
	// UpstreamCABundleFile is the combined bundle Envoy watches via SDS.
	UpstreamCABundleFile = "ca.pem"
)

// UpstreamCAWatcher watches the optional boxe-egress-upstream-ca ConfigMap and
// atomically rewrites <dir>/ca.pem (base.pem + sorted ConfigMap PEM entries) so
// Envoy's file-watched SDS reloads upstream trust roots without restarting.
type UpstreamCAWatcher struct {
	namespace, name string
	dir             string
	log             *slog.Logger
	mu              sync.Mutex
	informer        cache.SharedIndexInformer
}

// NewUpstreamCAWatcher returns a watcher for ConfigMap namespace/name that
// writes the merged bundle into dir. Call Run to start it.
func NewUpstreamCAWatcher(cs kubernetes.Interface, namespace, name, dir string, log *slog.Logger) *UpstreamCAWatcher {
	if log == nil {
		log = slog.Default()
	}
	w := &UpstreamCAWatcher{
		namespace: namespace,
		name:      name,
		dir:       dir,
		log:       log,
	}
	f := informers.NewSharedInformerFactoryWithOptions(cs, 10*time.Minute,
		informers.WithNamespace(namespace),
		informers.WithTweakListOptions(func(o *metav1.ListOptions) {
			o.FieldSelector = fields.OneTermEqualSelector("metadata.name", name).String()
		}))
	w.informer = f.Core().V1().ConfigMaps().Informer()
	_, _ = w.informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    w.onObject,
		UpdateFunc: func(_, obj any) { w.onObject(obj) },
		DeleteFunc: func(any) { w.reconcile(nil) },
	})
	return w
}

func (w *UpstreamCAWatcher) onObject(obj any) {
	cm, ok := obj.(*corev1.ConfigMap)
	if !ok || cm.Name != w.name {
		return
	}
	w.reconcile(cm)
}

// reconcile merges base.pem with cm's PEM certificates and atomically replaces
// ca.pem when the content changes. Invalid PEM keeps the previous bundle.
func (w *UpstreamCAWatcher) reconcile(cm *corev1.ConfigMap) {
	w.mu.Lock()
	defer w.mu.Unlock()

	base, err := os.ReadFile(filepath.Join(w.dir, UpstreamCABaseFile))
	if err != nil {
		w.log.Error("reading base upstream CA bundle; keeping previous bundle", "dir", w.dir, "err", err)
		return
	}

	var buf bytes.Buffer
	buf.Write(base)
	extraKeys := 0
	extraCerts := 0
	rv := ""
	if cm != nil {
		rv = cm.ResourceVersion
		keys := make([]string, 0, len(cm.Data))
		for k := range cm.Data {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			raw := strings.TrimSpace(cm.Data[k])
			if raw == "" {
				continue
			}
			n, err := validatePEMCertificates([]byte(raw))
			if err != nil {
				w.log.Error("upstream CA ConfigMap has invalid PEM; keeping previous bundle",
					"configmap", w.namespace+"/"+w.name, "resource_version", rv, "key", k, "err", err)
				return
			}
			if buf.Len() > 0 && buf.Bytes()[buf.Len()-1] != '\n' {
				buf.WriteByte('\n')
			}
			buf.WriteString(raw)
			buf.WriteByte('\n')
			extraKeys++
			extraCerts += n
		}
	}

	target := filepath.Join(w.dir, UpstreamCABundleFile)
	if existing, err := os.ReadFile(target); err == nil && bytes.Equal(existing, buf.Bytes()) {
		return
	}
	if err := writeAtomic(w.dir, target, buf.Bytes()); err != nil {
		w.log.Error("writing upstream CA bundle; keeping previous bundle",
			"configmap", w.namespace+"/"+w.name, "resource_version", rv, "err", err)
		return
	}
	w.log.Info("upstream CA bundle updated",
		"configmap", w.namespace+"/"+w.name, "resource_version", rv,
		"extra_keys", extraKeys, "extra_certs", extraCerts)
}

// Run runs the informer until ctx is done.
func (w *UpstreamCAWatcher) Run(ctx context.Context) { w.informer.Run(ctx.Done()) }

// validatePEMCertificates ensures data contains one or more valid X.509
// CERTIFICATE PEM blocks and no trailing non-PEM bytes.
func validatePEMCertificates(data []byte) (int, error) {
	rest := data
	count := 0
	for {
		rest = bytes.TrimSpace(rest)
		if len(rest) == 0 {
			break
		}
		block, next := pem.Decode(rest)
		if block == nil {
			return 0, fmt.Errorf("non-PEM data at byte %d", len(data)-len(rest))
		}
		if block.Type != "CERTIFICATE" {
			return 0, fmt.Errorf("unexpected PEM block %q (want CERTIFICATE)", block.Type)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return 0, fmt.Errorf("invalid X.509 certificate: %w", err)
		}
		count++
		rest = next
	}
	if count == 0 {
		return 0, fmt.Errorf("no PEM certificates found")
	}
	return count, nil
}

// writeAtomic writes data to a temporary file in dir and renames it onto
// target, firing an IN_MOVED_TO event in dir for Envoy's watched_directory.
func writeAtomic(dir, target string, data []byte) error {
	f, err := os.CreateTemp(dir, ".ca.pem.*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		return err
	}
	ok = true
	return nil
}
