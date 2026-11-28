package dnsrelay

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// ParseUpstreams parses a comma-separated list of resolvers, each an IPv4
// address with an optional port (default 53).
func ParseUpstreams(s string) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if ap, err := netip.ParseAddrPort(f); err == nil && ap.Addr().Is4() && ap.Port() != 0 {
			out = append(out, ap)
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil || !a.Is4() {
			return nil, fmt.Errorf("DNS upstream %q: want IPv4[:PORT]", f)
		}
		out = append(out, netip.AddrPortFrom(a, 53))
	}
	return out, nil
}

// ResolvConfUpstreams returns the IPv4 nameservers of a resolv.conf, on port
// 53, in order. Others (IPv6, unparsable) are skipped.
func ResolvConfUpstreams(r io.Reader) []netip.AddrPort {
	var out []netip.AddrPort
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		if a, err := netip.ParseAddr(f[1]); err == nil && a.Is4() {
			out = append(out, netip.AddrPortFrom(a, 53))
		}
	}
	return out
}
