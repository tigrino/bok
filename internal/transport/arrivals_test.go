package transport

import (
	"bytes"
	"net/netip"
	"sync"
	"testing"

	"github.com/tigrino/bok/internal/codec"
)

func TestArrivals(t *testing.T) {
	key := testKey(t, 0)
	const index, sealedIndex, other = 0x01020304, 5, 9
	e := newEnv(t, testSettings([]*codec.Key{key}))
	masked := func(p []byte) []byte { key.Mask(p); return p }
	sealed := func(p []byte) []byte { return e.sealPacket(key, p, peer) }
	repeated := sealed(testPacket())
	e.socket.receive(peer, bytes.Clone(repeated))

	for name, c := range map[string]struct {
		datagram []byte
		index    uint32
		want     bool
	}{
		"data":                     {masked(dataPacket(100)), index, true},
		"relayed data":             {masked(relayed(dataPacket(100))), index, true},
		"test packet":              {sealed(testPacket()), sealedIndex, true},
		"relayed test packet":      {sealed(relayed(testPacket())), sealedIndex, true},
		"index of the relay":       {masked(relayed(dataPacket(100))), 0x0a0b0c0d, false},
		"another tunnel":           {masked(dataPacket(100)), other, false},
		"second handshake message": {sealed(handshake2()), sealedIndex, false},
		"relayed handshake":        {sealed(relayed(handshake2())), sealedIndex, false},
		"recv_error":               {sealed(recvError(sealedIndex)), sealedIndex, false},
		"relayed packet too short": {sealed(nebulaPacket(0x11010000, sealedIndex, 1, 8)), sealedIndex, false},
		"decoy":                    {e.seal(key, codec.Envelope{Kind: codec.KindDecoy, Time: e.stamp()}, 20), sealedIndex, false},
		"foreign":                  {bytes.Repeat([]byte{0x5a}, 100), index, false},
		"repeated":                 {repeated, sealedIndex, false},
	} {
		e.tr.Watch([]uint32{c.index})
		e.socket.receive(peer, c.datagram)
		if got := e.tr.Heard(c.index); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
		if e.tr.Heard(c.index) {
			t.Errorf("%s: heard twice", name)
		}
		e.tr.Watch(nil)
	}
}

func TestWatch(t *testing.T) {
	key := testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}))
	const index = 0x01020304
	receive := func() {
		d := dataPacket(100)
		key.Mask(d)
		e.socket.receive(peer, d)
	}
	receive()
	e.tr.Watch([]uint32{index})
	if e.tr.Heard(index) {
		t.Error("heard something from before")
	}
	receive()
	e.tr.Watch([]uint32{7, index})
	if !e.tr.Heard(index) || e.tr.Heard(7) || e.tr.Heard(8) {
		t.Error("a longer list does not keep what has arrived")
	}
	receive()
	e.tr.Watch(nil)
	if e.tr.Heard(index) {
		t.Error("heard without watching")
	}
	e.tr.Watch([]uint32{index})
	if e.tr.Heard(index) {
		t.Error("watching again does not begin anew")
	}
}

// TestWatchWhileReceiving is for the race detector.
func TestWatchWhileReceiving(t *testing.T) {
	key := testKey(t, 0)
	tr := New(testSettings([]*codec.Key{key}), func() Deps { d, _, _, _ := newDeps(0); return d }())
	packet := dataPacket(100)
	key.Mask(packet)
	var readers sync.WaitGroup
	for range 2 {
		socket := newTestSocket()
		tr.Wrap(socket).ListenOut(func(netip.AddrPort, []byte) {}, func() {})
		readers.Go(func() {
			for range 2000 {
				socket.receive(peer, bytes.Clone(packet))
			}
		})
	}
	for i := range 2000 {
		tr.Watch([]uint32{0x01020304, uint32(i)}[:i%3])
		tr.Heard(0x01020304)
	}
	readers.Wait()
}
