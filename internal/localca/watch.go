package localca

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
)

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
	ca, err := parse(raw[0], raw[1], raw[2], time.Now())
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
