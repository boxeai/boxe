package dnsrelay

import (
	"bufio"
	"io"
	"net/netip"
	"strings"
)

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
