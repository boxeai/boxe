package fence

import (
	"net"
	"strings"
	"testing"
)

func TestNetNSNameAndPath(t *testing.T) {
	name, err := NetNSName("bfd9c4fb-3b40-49c5-bca6-7c992bdcf8b1")
	if err != nil {
		t.Fatalf("NetNSName: %v", err)
	}
	if name != "bx-bfd9c4fb-3b40-49c5-bca6-7c992bdcf8b1" {
		t.Fatalf("got %q, want bx-bfd9c4fb-3b40-49c5-bca6-7c992bdcf8b1", name)
	}
	p, err := NetNSPath("gate1")
	if err != nil || p != "/run/netns/bx-gate1" {
		t.Fatalf("NetNSPath = (%q, %v)", p, err)
	}
	tooLong := strings.Repeat("a", 65)
	for _, bad := range []string{"", "../bad", "a/b", "bad_id", "has space", "dot.id", tooLong} {
		if _, err := NetNSName(bad); err == nil {
			t.Errorf("NetNSName(%q) succeeded, want error", bad)
		}
		if _, err := NetNSPath(bad); err == nil {
			t.Errorf("NetNSPath(%q) succeeded, want error", bad)
		}
	}
}

func TestFenceAddressingInvariants(t *testing.T) {
	gwIP := net.ParseIP(GatewayIP).To4()
	guestIP := net.ParseIP(GuestIP).To4()
	if gwIP == nil || guestIP == nil {
		t.Fatalf("GatewayIP=%q GuestIP=%q must be valid IPv4 addresses", GatewayIP, GuestIP)
	}
	_, subnet, err := net.ParseCIDR(GatewayIP + "/30")
	if err != nil {
		t.Fatalf("parse /30 subnet: %v", err)
	}
	if !subnet.Contains(guestIP) {
		t.Fatalf("GuestIP %s is not in Gateway /30 subnet %s", GuestIP, subnet)
	}
	if gwIP.Equal(guestIP) {
		t.Fatal("GatewayIP and GuestIP must differ")
	}

	gwMAC, err := net.ParseMAC(GatewayMAC)
	if err != nil {
		t.Fatalf("GatewayMAC %q invalid: %v", GatewayMAC, err)
	}
	guestMAC, err := net.ParseMAC(GuestMAC)
	if err != nil {
		t.Fatalf("GuestMAC %q invalid: %v", GuestMAC, err)
	}
	// Both MACs must be locally administered unicast (bit 0 = 0, bit 1 = 1).
	for label, mac := range map[string]net.HardwareAddr{"GatewayMAC": gwMAC, "GuestMAC": guestMAC} {
		if len(mac) != 6 {
			t.Fatalf("%s length = %d, want 6", label, len(mac))
		}
		if mac[0]&0x01 != 0 {
			t.Errorf("%s %s has multicast bit set", label, mac)
		}
		if mac[0]&0x02 == 0 {
			t.Errorf("%s %s is not locally administered", label, mac)
		}
	}
	if GatewayPort != 8443 || DNSPort != 53 {
		t.Fatalf("unexpected ports: GatewayPort=%d DNSPort=%d", GatewayPort, DNSPort)
	}
}
