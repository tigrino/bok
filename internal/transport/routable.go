package transport

import (
	"net/netip"
	"slices"

	"github.com/tigrino/bok/internal/codec"
)

// notRoutable lists the ranges that the IANA special-purpose address registries do not
// mark as globally reachable, and multicast. Smaller reachable ranges inside
// 192.0.0.0/24 and 2001::/23 are ignored: most are anycast addresses, which belong to
// several nodes.
var notRoutable = func() []netip.Prefix {
	var list []netip.Prefix
	for _, p := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",

		"::/128", "::1/128", "64:ff9b:1::/48", "100::/64",
		"100:0:0:1::/64", "2001::/23", "2001:db8::/32", "2002::/16",
		"3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10",
		"fec0::/10", "ff00::/8",
	} {
		list = append(list, netip.MustParsePrefix(p))
	}
	return list
}()

// Routable reports whether an address is globally routable and can therefore belong to
// one node only. Private addresses can exist in several networks at the same time, so
// an error sent from one of them could be used against another node.
func Routable(a netip.Addr) bool {
	a = codec.CanonicalAddr(a)
	return a.IsValid() && !slices.ContainsFunc(notRoutable, func(p netip.Prefix) bool {
		return p.Contains(a)
	})
}
