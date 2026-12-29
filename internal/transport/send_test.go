package transport

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/tigrino/bok/internal/codec"
)

func TestWriteToMasked(t *testing.T) {
	key := testKey(t, 0)
	for name, packet := range map[string][]byte{
		"direct":  dataPacket(1300),
		"minimum": dataPacket(16),
		"relayed": relayed(dataPacket(1300)),
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, testSettings([]*codec.Key{key, testKey(t, 1)}))
			b := bytes.Clone(packet)
			e.changes(map[string]int64{"bok.tx.masked": 1}, func() {
				if err := e.conn.WriteTo(b, peer); err != nil {
					t.Fatal(err)
				}
			})
			sent := e.socket.take()
			if len(sent) != 1 || sent[0].addr != peer || len(sent[0].data) != len(packet) {
				t.Fatalf("sent %v", sent)
			}
			if bytes.Equal(sent[0].data[:16], packet[:16]) {
				t.Error("the header is visible")
			}
			if !key.Unmask(sent[0].data) || !bytes.Equal(sent[0].data, packet) {
				t.Error("the first key does not restore the packet")
			}
		})
	}
}

func TestWriteToSealed(t *testing.T) {
	key := testKey(t, 0)
	for name, packet := range map[string][]byte{
		"handshake 2":        handshake2(),
		"test":               testPacket(),
		"lighthouse":         nebulaPacket(0x13000000, 1, 2, 60),
		"header only":        nebulaPacket(0x15000000, 1, 2, 0),
		"relayed handshake":  relayed(handshake1()),
		"relayed control":    relayed(testPacket()),
		"relayed relay":      relayed(relayed(dataPacket(100))),
		"data, too short":    dataPacket(15),
		"data, subtype 2":    nebulaPacket(0x11020000, 1, 2, 100),
		"data, reserved set": nebulaPacket(0x11000001, 1, 2, 100),
		"other version":      nebulaPacket(0x21000000, 1, 2, 100),
		"above the limit":    nebulaPacket(0x10000000, 1, 2, 3000),
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, testSettings([]*codec.Key{key, testKey(t, 1)}))
			b := bytes.Clone(packet)
			e.changes(map[string]int64{"bok.tx.sealed": 1}, func() {
				if err := e.conn.WriteTo(b, peer); err != nil {
					t.Fatal(err)
				}
			})
			if !bytes.Equal(b, packet) {
				t.Error("the packet of the caller was changed")
			}
			sent := e.socket.take()
			if len(sent) != 1 || sent[0].addr != peer {
				t.Fatalf("sent %v", sent)
			}
			got := e.open(key, sent[0].data)
			if got.Kind != codec.KindPacket || got.Time != e.stamp() || got.Dest != codec.DestHash(peer) {
				t.Errorf("envelope %+v", got)
			}
			if !bytes.Equal(got.Packet, packet) {
				t.Error("wrong packet")
			}
			if len(sent[0].data) > max(1232, len(packet)+codec.Overhead) {
				t.Errorf("datagram of %d bytes", len(sent[0].data))
			}
		})
	}
}

// The padding must reach both ends of its range, and no datagram may exceed the limit.
func TestPaddingRange(t *testing.T) {
	for _, c := range []struct{ packet, low, high int }{
		{316, 368, 880},    // limited by PaddingMax
		{1000, 1052, 1232}, // limited by MaxDatagram
		{1180, 1232, 1232}, // no room
		{1400, 1452, 1452}, // already above the limit
	} {
		for _, top := range []bool{false, true} {
			e := newEnv(t, testSettings([]*codec.Key{testKey(t, 0)}))
			want := c.low
			e.random.pick = func(int) int { return 0 }
			if top {
				want = c.high
				e.random.pick = func(n int) int { return n - 1 }
			}
			if err := e.conn.WriteTo(nebulaPacket(0x14000000, 1, 2, c.packet-16), peer); err != nil {
				t.Fatal(err)
			}
			if got := len(e.socket.take()[0].data); got != want {
				t.Errorf("packet of %d bytes: datagram of %d bytes, want %d", c.packet, got, want)
			}
		}
	}
}

func TestDecoySizes(t *testing.T) {
	s := testSettings([]*codec.Key{testKey(t, 0)})
	s.Junk.SizeMin, s.Junk.SizeMax = codec.Overhead, 1232
	e := newEnv(t, s)
	for want, pick := range map[int]func(int) int{
		codec.Overhead: func(int) int { return 0 },
		1232:           func(n int) int { return n - 1 },
	} {
		e.random.pick = pick
		e.conn.WriteTo([]byte{1}, peer)
		if got := len(e.socket.take()[0].data); got != want {
			t.Errorf("decoy of %d bytes, want %d", got, want)
		}
	}
}

func TestSealedTwiceDiffers(t *testing.T) {
	e := newEnv(t, testSettings([]*codec.Key{testKey(t, 0)}))
	for range 2 {
		e.conn.WriteTo(handshake2(), peer)
	}
	sent := e.socket.take()
	if bytes.Equal(sent[0].data[:codec.NonceLen], sent[1].data[:codec.NonceLen]) {
		t.Error("a nonce was used twice")
	}
}

func TestPunchBecomesDecoy(t *testing.T) {
	key := testKey(t, 0)
	fail := errors.New("no route")
	for _, punch := range [][]byte{nil, {}, {0}, {1}, make([]byte, 15)} {
		e := newEnv(t, testSettings([]*codec.Key{key}))
		e.changes(map[string]int64{"bok.tx.decoys": 1}, func() {
			if err := e.conn.WriteTo(punch, peer); err != nil {
				t.Fatal(err)
			}
		})
		sent := e.socket.take()
		if len(sent) != 1 || sent[0].addr != peer {
			t.Fatalf("sent %v", sent)
		}
		if n := len(sent[0].data); n < 64 || n > 512 {
			t.Errorf("decoy of %d bytes", n)
		}
		got := e.open(key, sent[0].data)
		if got.Kind != codec.KindDecoy || len(got.Packet) != 0 || got.Time != e.stamp() || got.Dest != codec.DestHash(peer) {
			t.Errorf("envelope %+v", got)
		}
		e.socket.writeErr = func(int) error { return fail }
		if err := e.conn.WriteTo(punch, peer); err != fail {
			t.Errorf("error %v, want the one of the socket", err)
		}
	}
}

func TestJunkBeforeHandshake(t *testing.T) {
	key := testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}))
	send := func(to netip.AddrPort) (decoys int) {
		t.Helper()
		if err := e.conn.WriteTo(handshake1(), to); err != nil {
			t.Fatal(err)
		}
		sent := e.socket.take()
		for i, s := range sent {
			got := e.open(key, s.data)
			if s.addr != to || got.Dest != codec.DestHash(to) || got.Time != e.stamp() {
				t.Errorf("wrong address or time: %v %+v", s.addr, got)
			}
			if last := i == len(sent)-1; last != (got.Kind == codec.KindPacket) {
				t.Errorf("packet %d of %d has kind %d", i+1, len(sent), got.Kind)
			}
		}
		return len(sent) - 1
	}
	seen := map[int]bool{}
	for range 100 {
		n := send(peer)
		if n < 2 || n > 5 {
			t.Fatalf("%d decoys", n)
		}
		seen[n] = true
		if n := send(peer); n != 0 {
			t.Fatalf("%d decoys before a repeated handshake", n)
		}
		e.clock.advance(31 * time.Second)
	}
	if len(seen) != 4 {
		t.Errorf("numbers of decoys: %v, want 2 to 5", seen)
	}
	send(peer)
	if send(otherPeer) == 0 {
		t.Error("no junk for another address")
	}

	// Without junk, only the handshake is left.
	s := testSettings([]*codec.Key{key})
	s.Junk.CountMin, s.Junk.CountMax = 0, 0
	e.tr.Apply(s)
	e.clock.advance(time.Minute)
	if n := send(peer); n != 0 {
		t.Errorf("%d decoys, although junk is off", n)
	}
}

func TestJunkStopsAtError(t *testing.T) {
	e := newEnv(t, testSettings([]*codec.Key{testKey(t, 0)}))
	e.random.pick = func(n int) int { return n - 1 } // five decoys
	first, last := errors.New("decoy"), errors.New("handshake")
	e.socket.writeErr = func(n int) error {
		switch n {
		case 2:
			return first
		case 3:
			return last
		}
		return nil
	}
	e.changes(map[string]int64{"bok.tx.decoys": 2, "bok.tx.sealed": 1}, func() {
		if err := e.conn.WriteTo(handshake1(), peer); err != last {
			t.Errorf("error %v, want the one of the handshake", err)
		}
	})
}

func TestWriteErrorsAreUnchanged(t *testing.T) {
	e := newEnv(t, testSettings([]*codec.Key{testKey(t, 0)}))
	fail := errors.New("no route")
	e.socket.writeErr = func(int) error { return fail }
	// Packets count as sent before the write.
	e.changes(map[string]int64{"bok.tx.masked": 1, "bok.tx.sealed": 1}, func() {
		for _, p := range [][]byte{dataPacket(100), testPacket()} {
			if err := e.conn.WriteTo(p, peer); err != fail {
				t.Errorf("error %v", err)
			}
		}
	})
}

func TestTooLarge(t *testing.T) {
	e := newEnv(t, testSettings([]*codec.Key{testKey(t, 0)}))
	e.changes(map[string]int64{"bok.tx.sealed": 1}, func() {
		if err := e.conn.WriteTo(nebulaPacket(0x14000000, 1, 2, codec.MaxPacket-16), peer); err != nil {
			t.Error(err)
		}
		if err := e.conn.WriteTo(nebulaPacket(0x14000000, 1, 2, codec.MaxPacket-15), peer); err != codec.ErrTooLarge {
			t.Errorf("error %v", err)
		}
	})
	if n := len(e.socket.take()); n != 1 {
		t.Errorf("%d datagrams sent", n)
	}
}
