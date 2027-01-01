package transport

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula/udp"

	"github.com/tigrino/bok/internal/codec"
)

// idleSocket does nothing, so that only the work of Bok is measured.
type idleSocket struct {
	udp.NoopConn
	receive udp.EncReader
	flush   func()
}

func (s *idleSocket) ListenOut(r udp.EncReader, flush func()) error {
	s.receive, s.flush = r, flush
	return nil
}

func newIdle(t testing.TB, keys ...*codec.Key) (*Transport, *idleSocket, udp.Conn) {
	d, _, _, _ := newDeps(slog.LevelInfo)
	d.Clock, d.Random = SystemClock(), SystemRandom()
	tr := New(testSettings(keys, ownRoutable), d)
	tr.guard.startUptime -= time.Hour // accept packets stamped with the present
	s := &idleSocket{}
	c := tr.Wrap(s)
	if err := c.ListenOut(func(netip.AddrPort, []byte) {}, func() {}); err != nil {
		t.Fatal(err)
	}
	return tr, s, c
}

const batchLen = 64

// Buffers are masked again in each round, so their headers have to be restored.
func resetBatch(bufs [][]byte, packet []byte) {
	for _, b := range bufs {
		copy(b, packet[:32])
	}
}

func newBatch(packet []byte) (bufs [][]byte, addrs []netip.AddrPort) {
	for range batchLen {
		bufs, addrs = append(bufs, bytes.Clone(packet)), append(addrs, peer)
	}
	return bufs, addrs
}

// raceDetector is true if the tests were built with it.
var raceDetector bool

func TestMaskedPacketsDoNotAllocate(t *testing.T) {
	if raceDetector {
		t.Skip("with the race detector, sync.Pool drops entries at random")
	}
	key, other := testKey(t, 0), testKey(t, 1)
	tr, socket, _ := newIdle(t, other, key)
	tr.Watch([]uint32{0x01020304})
	_, _, sender := newIdle(t, key)
	for name, packet := range map[string][]byte{"direct": dataPacket(1300), "relayed": relayed(dataPacket(1300))} {
		b := bytes.Clone(packet)
		if n := testing.AllocsPerRun(1000, func() {
			copy(b, packet[:32])
			sender.WriteTo(b, peer)
		}); n != 0 {
			t.Errorf("%s: WriteTo allocates %v times", name, n)
		}
		bufs, addrs := newBatch(packet)
		if n := testing.AllocsPerRun(100, func() {
			resetBatch(bufs, packet)
			sender.WriteBatch(bufs, addrs)
		}); n != 0 {
			t.Errorf("%s: WriteBatch allocates %v times", name, n)
		}
		masked := bytes.Clone(packet)
		key.Mask(masked)
		if n := testing.AllocsPerRun(1000, func() {
			copy(b, masked)
			socket.receive(peer, b)
			socket.flush()
		}); n != 0 {
			t.Errorf("%s: receiving allocates %v times", name, n)
		}
	}
	// A flood without the key must not cost memory either.
	for _, size := range []int{20, 64, 1232, 9001} {
		foreign := bytes.Repeat([]byte{0x5a}, size)
		if n := testing.AllocsPerRun(1000, func() { socket.receive(peer, foreign) }); n != 0 {
			t.Errorf("a foreign datagram of %d bytes allocates %v times", size, n)
		}
	}
}

// Sealed packets need a buffer each, which must return to the pool in every case.
func TestSealBuffersAreReused(t *testing.T) {
	if raceDetector {
		t.Skip("with the race detector, sync.Pool drops entries at random")
	}
	_, _, c := newIdle(t, testKey(t, 0))
	for name, packet := range map[string][]byte{
		"sealed":    testPacket(),
		"large":     nebulaPacket(0x14000000, 1, 2, 5000), // the buffer has to grow once
		"punch":     {1},
		"too large": nebulaPacket(0x14000000, 1, 2, codec.MaxPacket),
	} {
		if n := testing.AllocsPerRun(1000, func() { c.WriteTo(packet, peer) }); n != 0 {
			t.Errorf("%s: WriteTo allocates %v times", name, n)
		}
	}
	// The lists of a mixed batch are allocated, but nothing per packet.
	bufs, addrs := newBatch(relayed(handshake1()))
	if n := testing.AllocsPerRun(100, func() { c.WriteBatch(bufs, addrs) }); n >= batchLen/2 {
		t.Errorf("a batch of %d sealed packets allocates %v times", batchLen, n)
	}
}

func BenchmarkSend(b *testing.B) {
	key := testKey(b, 0)
	_, _, c := newIdle(b, key)
	for _, bc := range []struct {
		name   string
		packet []byte
	}{
		{"direct", dataPacket(1300)},
		{"relayed", relayed(dataPacket(1300))},
		{"sealed", testPacket()},
	} {
		b.Run(bc.name, func(b *testing.B) {
			buf := bytes.Clone(bc.packet)
			b.ReportAllocs()
			b.SetBytes(int64(len(buf)))
			for b.Loop() {
				copy(buf, bc.packet[:32])
				c.WriteTo(buf, peer)
			}
		})
	}
}

// One operation is a batch of 64 packets.
func BenchmarkSendBatch(b *testing.B) {
	key := testKey(b, 0)
	_, _, c := newIdle(b, key)
	for _, bc := range []struct {
		name   string
		packet []byte
	}{
		{"direct", dataPacket(1300)},
		{"relayed", relayed(dataPacket(1300))},
		{"relayed handshake", relayed(handshake1())},
	} {
		b.Run(bc.name, func(b *testing.B) {
			bufs, addrs := newBatch(bc.packet)
			b.ReportAllocs()
			b.SetBytes(int64(batchLen * len(bc.packet)))
			for b.Loop() {
				resetBatch(bufs, bc.packet)
				c.WriteBatch(bufs, addrs)
			}
		})
	}
}

func BenchmarkReceive(b *testing.B) {
	key, other := testKey(b, 0), testKey(b, 1)
	direct, relay := dataPacket(1300), relayed(dataPacket(1300))
	key.Mask(direct)
	key.Mask(relay)
	for _, bc := range []struct {
		name     string
		datagram []byte
	}{
		{"direct", direct},
		{"relayed", relay},
		{"foreign 64", make([]byte, 64)},
		{"foreign 1232", make([]byte, 1232)},
	} {
		for keys, list := range [][]*codec.Key{{key}, {other, key}} {
			b.Run(fmt.Sprintf("%s/%d keys", bc.name, keys+1), func(b *testing.B) {
				_, socket, _ := newIdle(b, list...)
				buf := make([]byte, len(bc.datagram))
				b.ReportAllocs()
				b.SetBytes(int64(len(buf)))
				for b.Loop() {
					copy(buf, bc.datagram)
					socket.receive(peer, buf)
				}
			})
		}
	}
	b.Run("sealed", func(b *testing.B) {
		_, socket, _ := newIdle(b, key)
		r := SystemRandom()
		packet := testPacket()
		clock := SystemClock()
		var buf []byte
		b.ReportAllocs()
		for b.Loop() {
			// Every nonce is accepted once only, so sealing is part of the measurement.
			buf, _ = key.Seal(buf, r.Nonce(), codec.Envelope{
				Kind: codec.KindPacket, Time: uint32(clock.Now().Unix()),
				Dest: codec.DestHash(ownRoutable), Packet: packet,
			}, 256)
			socket.receive(peer, buf)
			socket.flush()
		}
	})
}
