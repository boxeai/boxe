package egress

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"sync/atomic"

	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	lds "github.com/envoyproxy/go-control-plane/envoy/service/listener/v3"
	"google.golang.org/protobuf/types/known/anypb"
)

// ListenerTypeURL is the LDS resource type.
const ListenerTypeURL = "type.googleapis.com/envoy.config.listener.v3.Listener"

// LDS serves mitm_listener to the Envoy in the same pod over state-of-the-
// world LDS. It is the xDS server P0.6 called for: it lives in boxe-extproc
// because the CONNECT leg may hand a policy key to a tunnel only after Envoy
// has acknowledged a listener holding that key's table, and that wait needs
// the decision path and the push path to share memory (Tables).
type LDS struct {
	lds.UnimplementedListenerDiscoveryServiceServer
	Tables *Tables
	Log    *slog.Logger

	nonce atomic.Uint64
}

// StreamListeners is one Envoy's LDS stream.
func (s *LDS) StreamListeners(stream lds.ListenerDiscoveryService_StreamListenersServer) error {
	ctx := stream.Context()
	reqs := make(chan *discovery.DiscoveryRequest)
	errc := make(chan error, 1)
	go func() {
		for {
			r, err := stream.Recv()
			if err != nil {
				errc <- err
				return
			}
			select {
			case reqs <- r:
			case <-ctx.Done():
				return
			}
		}
	}()

	var (
		subscribed bool
		sentNonce  string
		sentVer    string
	)
	snap, changed := s.Tables.Current()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errc:
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		case <-changed:
			snap, changed = s.Tables.Current()
			if !subscribed {
				continue
			}
		case r := <-reqs:
			if t := r.GetTypeUrl(); t != "" && t != ListenerTypeURL {
				return fmt.Errorf("LDS stream: unexpected type %q", t)
			}
			if r.GetResponseNonce() != "" && r.GetResponseNonce() == sentNonce {
				if d := r.GetErrorDetail(); d != nil {
					s.Log.Error("envoy rejected mitm_listener", "version", sentVer, "err", d.GetMessage())
				} else if r.GetVersionInfo() == sentVer {
					s.Tables.Acked(sentVer)
					s.Log.Info("envoy acknowledged mitm_listener", "version", sentVer)
				}
			}
			if subscribed && r.GetResponseNonce() != "" {
				// An ACK or NACK: nothing to send until the next snapshot.
				continue
			}
			subscribed = true
		}
		if snap == nil || snap.Version == sentVer {
			continue
		}
		res, err := anypb.New(snap.Listener)
		if err != nil {
			return err
		}
		sentNonce = strconv.FormatUint(s.nonce.Add(1), 10)
		sentVer = snap.Version
		if err := stream.Send(&discovery.DiscoveryResponse{
			VersionInfo: snap.Version, Resources: []*anypb.Any{res}, TypeUrl: ListenerTypeURL, Nonce: sentNonce,
		}); err != nil {
			return err
		}
	}
}
