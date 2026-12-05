package enforce

import (
	"context"
	"net/netip"
	"strings"
	"time"
)

// RoutesRefusedError: Release set the interface up and removed the mark,
// but did not restore these routes read from its alias, which are not host
// routes to the pod's own address.
type RoutesRefusedError struct{ Routes []string }

func (e *RoutesRefusedError) Error() string {
	return "routes in the quarantine mark not restored: " + strings.Join(e.Routes, " ")
}

// rtTableMain is RT_TABLE_MAIN.
const rtTableMain = 254

// HostRouteToPod reports whether a route read back from a quarantine mark
// may be restored: a host route (/32 or /128) in the main table, without a
// gateway, to an address podIP accepts. Anything else (a default route, a
// subnet, another table, a gateway) could only have been written by
// someone other than boxe-node, since a CNI routes a pod veth to the pod's
// own address.
func HostRouteToPod(dst netip.Prefix, table int, gateway bool, podIP func(netip.Addr) bool) bool {
	if !dst.IsValid() || !dst.IsSingleIP() || table != rtTableMain || gateway || podIP == nil {
		return false
	}
	return podIP(dst.Addr().Unmap())
}

// Resubscribe runs watch until ctx ends. When watch returns while ctx is
// still live (its subscription broke), failed is told and watch is run
// again after a backoff that doubles from first up to most, and starts
// from first again after a subscription that lasted most.
func Resubscribe(ctx context.Context, first, most time.Duration, watch func(context.Context) error, failed func(err error, retryIn time.Duration)) {
	wait := first
	for {
		start := time.Now()
		err := watch(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) >= most {
			wait = first
		}
		failed(err, wait)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, most)
	}
}
