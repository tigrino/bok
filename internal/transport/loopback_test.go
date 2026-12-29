package transport

import (
	"bytes"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/slackhq/nebula/udp"

	"github.com/tigrino/bok/internal/codec"
)

// TestNebulaSockets sends packets between two nodes through the real sockets of Nebula
// on the loopback interface.
func TestNebulaSockets(t *testing.T) {
	key := testKey(t, 0)
	type packet struct {
		from netip.AddrPort
		data []byte
	}
	type node struct {
		tr   *Transport
		conn udp.Conn
		addr netip.AddrPort
		got  chan packet
	}
	start := func() *node {
		d, _, _, _ := newDeps(slog.LevelWarn)
		d.Clock, d.Random = SystemClock(), SystemRandom()
		tr := New(testSettings([]*codec.Key{key}, netip.MustParseAddrPort("127.0.0.1:0")), d)
		tr.guard.startUptime -= time.Hour // accept packets stamped with the present
		socket, err := udp.NewListener(d.Log, udp.Settings{
			Listen: netip.MustParseAddrPort("127.0.0.1:0"), Batch: 64, Offloads: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		n := &node{tr: tr, conn: tr.Wrap(socket), got: make(chan packet, 1000)}
		if n.addr, err = n.conn.LocalAddr(); err != nil {
			t.Fatal(err)
		}
		return n
	}
	a, b := start(), start()

	var readers sync.WaitGroup
	for _, n := range []*node{a, b} {
		readers.Go(func() {
			n.conn.ListenOut(func(from netip.AddrPort, p []byte) {
				n.got <- packet{from, bytes.Clone(p)}
			}, func() {})
		})
	}
	defer func() {
		// In this order as in Nebula: wake the readers, then release the sockets.
		for _, n := range []*node{a, b} {
			if s, ok := n.conn.(shutdowner); ok {
				s.Shutdown()
			} else {
				n.conn.Close()
			}
		}
		readers.Wait()
		for _, n := range []*node{a, b} {
			if _, ok := n.conn.(shutdowner); ok {
				n.conn.Close()
			}
		}
	}()

	expect := func(n *node, from netip.AddrPort, want ...[]byte) {
		t.Helper()
		for i, w := range want {
			select {
			case p := <-n.got:
				if p.from != from || !bytes.Equal(p.data, w) {
					t.Fatalf("packet %d is wrong: %d bytes from %v", i, len(p.data), p.from)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("packet %d did not arrive, counters %v", i, n.tr.Status().Counters)
			}
		}
	}

	if err := a.conn.WriteTo(handshake1(), b.addr); err != nil {
		t.Fatal(err)
	}
	expect(b, a.addr, handshake1())
	if err := b.conn.WriteTo(handshake2(), a.addr); err != nil {
		t.Fatal(err)
	}
	expect(a, b.addr, handshake2())
	if err := a.conn.WriteTo(relayed(dataPacket(1300)), b.addr); err != nil {
		t.Fatal(err)
	}
	expect(b, a.addr, relayed(dataPacket(1300)))

	// A batch with runs of equal size, which the socket may combine, and sealed packets.
	var bufs, want [][]byte
	var addrs []netip.AddrPort
	for i := range 60 {
		p := dataPacket(1300)
		if i%20 == 10 {
			p = relayed(testPacket())
		}
		bufs, want, addrs = append(bufs, p), append(want, bytes.Clone(p)), append(addrs, b.addr)
	}
	if n, err := a.conn.WriteBatch(bufs, addrs); n != len(bufs) || err != nil {
		t.Fatalf("%d packets written, %v", n, err)
	}
	expect(b, a.addr, want...)

	c := b.tr.Status().Counters
	if c["bok.rx.decoys"] < 2 || c["bok.drop.foreign"] != 0 || c["bok.rx.opened"] != 4 || c["bok.rx.unmasked"] != 58 {
		t.Errorf("counters %v", c)
	}
}
