package transport

import (
	"net/netip"
	"testing"
)

func TestRoutable(t *testing.T) {
	// First and last address of each range, and whether the neighbours are routable.
	for _, c := range []struct {
		first, last   string
		before, after bool
	}{
		{"0.0.0.0", "0.255.255.255", false, true},
		{"10.0.0.0", "10.255.255.255", true, true},
		{"100.64.0.0", "100.127.255.255", true, true},
		{"127.0.0.0", "127.255.255.255", true, true},
		{"169.254.0.0", "169.254.255.255", true, true},
		{"172.16.0.0", "172.31.255.255", true, true},
		{"192.0.0.0", "192.0.0.255", true, true},
		{"192.0.2.0", "192.0.2.255", true, true},
		{"192.88.99.0", "192.88.99.255", true, true},
		{"192.168.0.0", "192.168.255.255", true, true},
		{"198.18.0.0", "198.19.255.255", true, true},
		{"198.51.100.0", "198.51.100.255", true, true},
		{"203.0.113.0", "203.0.113.255", true, true},
		{"224.0.0.0", "239.255.255.255", true, false},
		{"240.0.0.0", "255.255.255.255", false, false},

		{"::", "::1", false, true},
		{"64:ff9b:1::", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff", true, true},
		{"100::", "100::ffff:ffff:ffff:ffff", true, false},
		{"100:0:0:1::", "100::1:ffff:ffff:ffff:ffff", false, true},
		{"2001::", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", true, true},
		{"2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", true, true},
		{"2002::", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true, true},
		{"3fff::", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", true, true},
		{"5f00::", "5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true, true},
		{"fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true, true},
		{"fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true, false},
		{"fec0::", "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false, false},
		{"ff00::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false, false},
	} {
		first, last := netip.MustParseAddr(c.first), netip.MustParseAddr(c.last)
		if Routable(first) || Routable(last) {
			t.Errorf("%s - %s: an end is routable", first, last)
		}
		if got := Routable(first.Prev()); got != c.before {
			t.Errorf("%s: %v", first.Prev(), got)
		}
		if got := Routable(last.Next()); got != c.after {
			t.Errorf("%s: %v", last.Next(), got)
		}
	}
	for text, want := range map[string]bool{
		"192.31.196.10":          true,
		"2620:4f:8000::1":        true,
		"8.8.8.8":                true,
		"::ffff:10.0.0.1":        false,
		"::ffff:192.31.196.10":   true,
		"64:ff9b::a00:1":         false, // 10.0.0.1
		"64:ff9b::c01f:c40a":     true,  // 192.31.196.10
		"fe80::1%eth0":           false,
		"::ffff:255.255.255.255": false,
		"64:ff9b:0:0:0:1::":      true, // behind the NAT64 prefix
	} {
		if got := Routable(netip.MustParseAddr(text)); got != want {
			t.Errorf("%s: %v", text, got)
		}
	}
	if Routable(netip.Addr{}) {
		t.Error("the invalid address is routable")
	}
}
