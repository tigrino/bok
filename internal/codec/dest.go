package codec

import (
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
)

// NAT64 gateways reach the IPv4 address in the last four bytes (RFC 6052).
var nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")

// CanonicalAddr returns the form of an address that sender and receiver have in common.
// It removes the zone and returns IPv4-mapped and NAT64 addresses as IPv4.
func CanonicalAddr(a netip.Addr) netip.Addr {
	a = a.WithZone("").Unmap()
	if nat64Prefix.Contains(a) {
		b := a.As16()
		return netip.AddrFrom4([4]byte(b[12:]))
	}
	return a
}

// DestHash returns the value that binds a sealed datagram to its destination.
func DestHash(ap netip.AddrPort) uint32 {
	// As16 returns zeros for the invalid zero address, while other methods panic.
	addr := CanonicalAddr(ap.Addr()).As16()
	var b [18]byte
	copy(b[:], addr[:])
	binary.BigEndian.PutUint16(b[16:], ap.Port())
	sum := sha256.Sum256(b[:])
	return binary.BigEndian.Uint32(sum[:])
}
