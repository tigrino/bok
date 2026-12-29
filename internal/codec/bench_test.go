package codec

import (
	"fmt"
	"net/netip"
	"testing"
)

// One operation is a Mask and the Unmask that restores the packet.
func BenchmarkMaskUnmask(b *testing.B) {
	k := vectorKey(b)
	for _, c := range []struct {
		name   string
		packet []byte
	}{
		{"data-1364", dataPacket(1364)},
		{"relayed-1364", relayedPacket(1364)},
		{"relayed-9000", relayedPacket(9000)},
	} {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(c.packet)))
			for b.Loop() {
				if !k.Mask(c.packet) || !k.Unmask(c.packet) {
					b.Fatal("round trip fails")
				}
			}
		})
	}
}

func BenchmarkUnmaskForeign(b *testing.B) {
	k := vectorKey(b)
	datagram := pattern(1364)
	b.ReportAllocs()
	for b.Loop() {
		if k.Unmask(datagram) {
			b.Fatal("foreign datagram accepted")
		}
	}
}

func BenchmarkSeal(b *testing.B) {
	k := vectorKey(b)
	nonce := testNonce()
	e := Envelope{Kind: KindPacket, Packet: pattern(300)}
	dst := make([]byte, 0, 600)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := k.Seal(dst, nonce, e, 600-Overhead-300); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkOpen(b *testing.B) {
	k := vectorKey(b)
	datagram := mustSeal(b, k, Envelope{Kind: KindPacket, Packet: pattern(300)}, 600-Overhead-300)
	dst := make([]byte, 0, len(datagram))
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := k.Open(dst, datagram); !ok {
			b.Fatal("datagram refused")
		}
	}
}

func BenchmarkOpenForeign(b *testing.B) {
	k := vectorKey(b)
	for _, n := range []int{64, 1232} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			datagram, dst := pattern(n), make([]byte, 0, n)
			b.ReportAllocs()
			for b.Loop() {
				if _, ok := k.Open(dst, datagram); ok {
					b.Fatal("foreign datagram accepted")
				}
			}
		})
	}
}

func BenchmarkDestHash(b *testing.B) {
	dest := netip.MustParseAddrPort("203.0.113.10:23817")
	b.ReportAllocs()
	for b.Loop() {
		DestHash(dest)
	}
}
