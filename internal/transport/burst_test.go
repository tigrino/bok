package transport

import (
	"net/netip"
	"testing"
	"time"
)

func numberedAddr(i int) netip.AddrPort { return netip.AddrPortFrom(peer.Addr(), uint16(i)) }

func TestBurst(t *testing.T) {
	var b burstTable
	for _, c := range []struct {
		addr netip.AddrPort
		up   time.Duration
		want bool
	}{
		{peer, 100 * time.Second, true},
		{peer, 100 * time.Second, false},
		{otherPeer, 101 * time.Second, true},
		{peer, 130 * time.Second, false},  // exactly 30 seconds
		{peer, 160 * time.Second, false},  // every handshake extends the burst
		{peer, 190*time.Second + 1, true}, // more than 30 seconds
		{peer, 191 * time.Second, false},
	} {
		if got := b.begin(c.addr, c.up); got != c.want {
			t.Errorf("%v at %v: %v", c.addr, c.up, got)
		}
	}
}

func TestBurstTableIsLimited(t *testing.T) {
	var b burstTable
	for i := range burstMax {
		b.begin(numberedAddr(i), time.Duration(i)*time.Microsecond)
	}
	// Known addresses do not need room.
	if b.begin(numberedAddr(1), time.Second) || len(b.last) != burstMax {
		t.Error("a known address was treated as new")
	}
	// Address 0 is the oldest one now.
	if !b.begin(numberedAddr(burstMax), time.Second) || len(b.last) != burstMax {
		t.Errorf("%d entries", len(b.last))
	}
	if _, ok := b.last[numberedAddr(0)]; ok {
		t.Error("the oldest entry is still there")
	}
	if _, ok := b.last[numberedAddr(1)]; !ok {
		t.Error("a newer entry was dropped")
	}
	// Everything except the two entries from the first second has expired.
	if !b.begin(numberedAddr(burstMax+1), 30*time.Second+500*time.Millisecond) || len(b.last) != 3 {
		t.Errorf("%d entries after the others have expired", len(b.last))
	}
}
