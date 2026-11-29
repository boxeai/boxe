package certminter

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	secretv3 "github.com/envoyproxy/go-control-plane/envoy/service/secret/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
)

// SecretTypeURL is the SDS resource type.
const SecretTypeURL = "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret"

// SDS answers Envoy's on-demand certificate selector over delta SDS: every
// subscribed resource name is a server name, answered with a leaf for it.
// Each resource carries a TTL ending a minute before the leaf expires, so
// Envoy drops it and subscribes again on the next handshake for that name.
// The design follows Substrate's sdsmint (Apache-2.0).
type SDS struct {
	secretv3.UnimplementedSecretDiscoveryServiceServer
	Minter *Minter
	Log    *slog.Logger

	nonce atomic.Uint64
}

// DeltaSecrets is one delta SDS stream. Each subscribed name is minted on
// its own goroutine and answered in its own response as soon as it is
// ready, so a slow mint never holds up another name on the same stream.
func (s *SDS) DeltaSecrets(stream secretv3.SecretDiscoveryService_DeltaSecretsServer) error {
	var (
		wg      sync.WaitGroup
		sendMu  sync.Mutex
		sendErr error
	)
	send := func(resp *discovery.DeltaDiscoveryResponse) {
		sendMu.Lock()
		defer sendMu.Unlock()
		if sendErr != nil {
			return
		}
		resp.Nonce = strconv.FormatUint(s.nonce.Add(1), 10)
		sendErr = stream.Send(resp)
	}
	defer wg.Wait()
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		sendMu.Lock()
		err = sendErr
		sendMu.Unlock()
		if err != nil {
			return err
		}
		if t := req.GetTypeUrl(); t != "" && t != SecretTypeURL {
			return fmt.Errorf("SDS stream: unexpected type %q", t)
		}
		if d := req.GetErrorDetail(); d != nil {
			s.Log.Error("envoy rejected a minted secret", "err", d.GetMessage(), "nonce", req.GetResponseNonce())
			continue
		}
		for _, name := range req.GetResourceNamesSubscribe() {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp := &discovery.DeltaDiscoveryResponse{TypeUrl: SecretTypeURL}
				leaf, err := s.Minter.Mint(name)
				if err != nil {
					// Envoy fails the waiting handshake for a removed name.
					// Refusals a Caller can cause at will (a junk or new name
					// past the bounds) are counted, not logged, so a flood of
					// them cannot flood the log either.
					if errors.Is(err, ErrNameRefused) || errors.Is(err, ErrRateLimited) || errors.Is(err, ErrCapReached) {
						s.Log.Debug("mint refused", "name", name, "err", err)
					} else {
						s.Log.Warn("mint refused", "name", name, "err", err)
					}
					resp.RemovedResources = []string{name}
					send(resp)
					return
				}
				res, err := resource(leaf)
				if err != nil {
					s.Log.Error("encoding a minted secret", "name", name, "err", err)
					resp.RemovedResources = []string{name}
					send(resp)
					return
				}
				resp.Resources = []*discovery.Resource{res}
				s.Log.Info("leaf served", "name", name, "serial", leaf.Serial, "not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
				send(resp)
			}()
		}
	}
}

// StreamSecrets and FetchSecrets are not used: Envoy's on-demand selector
// speaks delta SDS.

func resource(l *Leaf) (*discovery.Resource, error) {
	secret := &tlsv3.Secret{Name: l.Name, Type: &tlsv3.Secret_TlsCertificate{TlsCertificate: &tlsv3.TlsCertificate{
		CertificateChain: &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: l.ChainPEM}},
		PrivateKey:       &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: l.KeyPEM}},
	}}}
	body, err := anypb.New(secret)
	if err != nil {
		return nil, err
	}
	ttl := max(time.Until(l.NotAfter)-time.Minute, time.Second)
	return &discovery.Resource{Name: l.Name, Version: l.Serial, Resource: body, Ttl: durationpb.New(ttl)}, nil
}
