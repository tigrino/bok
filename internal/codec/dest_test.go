package codec

import (
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestCanonicalAddr(t *testing.T) {
	for _, c := range []struct{ addr, want string }{
		{"203.0.113.10", "203.0.113.10"},
		{"::ffff:203.0.113.10", "203.0.113.10"},
		{"::ffff:203.0.113.10%eth0", "203.0.113.10"},
		{"64:ff9b::cb00:710a", "203.0.113.10"},
		{"64:ff9b::cb00:710a%eth0", "203.0.113.10"},
		{"64:ff9b::", "0.0.0.0"},
		{"64:ff9b::ffff:ffff", "255.255.255.255"},
		{"64:ff9b::1:0:0", "64:ff9b::1:0:0"},
		{"64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff", "64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff"},
		{"64:ff9b:1::cb00:710a", "64:ff9b:1::cb00:710a"},
		{"2001:db8::10", "2001:db8::10"},
		{"fe80::1%eth0", "fe80::1"},
		{"::", "::"},
	} {
		if got := CanonicalAddr(netip.MustParseAddr(c.addr)); got != netip.MustParseAddr(c.want) {
			t.Errorf("%s: %s, want %s", c.addr, got, c.want)
		}
	}
	if got := CanonicalAddr(netip.Addr{}); got.IsValid() {
		t.Errorf("zero address: %s", got)
	}
}

func TestDestHashOfZeroAddress(t *testing.T) {
	sum := sha256.Sum256(append(make([]byte, 16), 0x5d, 0x09))
	want := binary.BigEndian.Uint32(sum[:])
	if got := DestHash(netip.AddrPortFrom(netip.Addr{}, 0x5d09)); got != want {
		t.Errorf("%08x, want %08x", got, want)
	}
}
