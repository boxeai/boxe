package certminter

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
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

// DeltaSecrets is one delta SDS stream. Requests are answered in order, one
// response per request that subscribes to something.
func (s *SDS) DeltaSecrets(stream secretv3.SecretDiscoveryService_DeltaSecretsServer) error {
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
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
		names := req.GetResourceNamesSubscribe()
		if len(names) == 0 {
			continue
		}
		resp := &discovery.DeltaDiscoveryResponse{TypeUrl: SecretTypeURL}
		for _, name := range names {
			leaf, err := s.Minter.Mint(name)
			if err != nil {
				// Envoy fails the waiting handshake for a removed name.
				s.Log.Warn("mint refused", "name", name, "err", err)
				resp.RemovedResources = append(resp.RemovedResources, name)
				continue
			}
			res, err := resource(leaf)
			if err != nil {
				return err
			}
			resp.Resources = append(resp.Resources, res)
			s.Log.Info("leaf served", "name", name, "serial", leaf.Serial, "not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
		}
		resp.Nonce = strconv.FormatUint(s.nonce.Add(1), 10)
		if err := stream.Send(resp); err != nil {
			return err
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
