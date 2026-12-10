package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"log/slog"
	"time"

	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
)

// kubeConfig is the in-cluster client config, or the one of the kubeconfig
// file at path when path is set (development outside a cluster).
func kubeConfig(path string) (*rest.Config, error) {
	if path == "" {
		return rest.InClusterConfig()
	}
	return clientcmd.BuildConfigFromFlags("", path)
}

// componentCertificate loads the component's certificate, key and trust
// bundle, and reloads them as they are renewed until ctx is done. Each
// certificate it loads is logged, by SPIFFE ID and serial.
func componentCertificate(ctx context.Context, log *slog.Logger, certFile, keyFile, trustBundle string) (*tlsconfig.Source, error) {
	src, err := tlsconfig.NewSource(certFile, keyFile, trustBundle, tlsconfig.WithOnRotate(func(leaf *x509.Certificate) {
		id, _ := spiffeid.FromCertificate(leaf)
		log.Info("component certificate loaded", "id", id.String(), "serial", leaf.SerialNumber.Text(16),
			"not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
	}))
	if err != nil {
		return nil, fmt.Errorf("loading component certificate: %w", err)
	}
	go src.Watch(ctx)
	return src, nil
}
