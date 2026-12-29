package transport

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/rcrowley/go-metrics"

	"github.com/tigrino/bok/internal/codec"
)

func TestApplyRotation(t *testing.T) {
	k1, k2 := testKey(t, 0), testKey(t, 1)
	e := newEnv(t, testSettings([]*codec.Key{k1}, ownRoutable))
	second := newTestSocket()
	conn2 := e.tr.Wrap(second)

	oldPacket, replayed := e.sealPacket(k1, testPacket(), ownRoutable), e.sealPacket(k1, testPacket(), ownRoutable)
	newPacket := e.sealPacket(k2, testPacket(), ownRoutable)
	e.socket.receive(peer, bytes.Clone(replayed))
	e.conn.WriteTo(handshake1(), peer)
	e.socket.take()
	e.changes(map[string]int64{"bok.drop.foreign": 1}, func() { e.socket.receive(peer, bytes.Clone(newPacket)) })

	// Second pass of a rotation: both keys, the new one sends.
	e.tr.Apply(testSettings([]*codec.Key{k2, k1}, ownRoutable))
	e.changes(map[string]int64{"bok.rx.opened": 2, "bok.nonces": 2, "bok.drop.replayed": 1}, func() {
		e.socket.receive(peer, bytes.Clone(newPacket))
		e.socket.receive(peer, oldPacket)
		e.socket.receive(peer, replayed) // the cache survives
	})
	for i, w := range []interface {
		WriteTo([]byte, netip.AddrPort) error
	}{e.conn, conn2} {
		d := dataPacket(100)
		if w.WriteTo(d, peer); !k2.Unmask(d) {
			t.Errorf("socket %d does not send with the new key", i+1)
		}
	}
	e.socket.take()
	e.conn.WriteTo(handshake1(), peer)
	if n := len(e.socket.take()); n != 1 {
		t.Errorf("%d packets, the burst table was lost", n)
	}
	name1, name2 := keyCounterName(k1), keyCounterName(k2)
	count := func(name string) int64 {
		t.Helper()
		c, ok := e.registry.Get(name).(metrics.Counter)
		if !ok {
			t.Fatalf("%s is not registered", name)
		}
		return c.Count()
	}
	if count(name1) != 2 || count(name2) != 1 {
		t.Errorf("counters %d and %d", count(name1), count(name2))
	}

	// Third pass: the old key is gone, and with it its counter.
	e.tr.Apply(testSettings([]*codec.Key{k2}, ownRoutable))
	if e.registry.Get(name1) != nil {
		t.Error("the counter of the removed key is still registered")
	}
	if count(name2) != 1 {
		t.Error("the counter of the remaining key was reset")
	}
	e.changes(map[string]int64{"bok.drop.foreign": 1}, func() {
		e.socket.receive(peer, e.sealPacket(k1, testPacket(), ownRoutable))
	})
	e.tr.Apply(testSettings([]*codec.Key{k2, k1}, ownRoutable))
	if count(name1) != 0 {
		t.Error("the counter of a returning key does not start at 0")
	}
}

// A reload in the middle of a call must not affect the packets that are still to come.
func TestApplyDuringOneCall(t *testing.T) {
	k1, k2 := testKey(t, 0), testKey(t, 1)
	for name, write := range map[string]func(*env) error{
		"handshake with junk": func(e *env) error { return e.conn.WriteTo(handshake1(), peer) },
		"batch": func(e *env) error {
			_, err := e.conn.WriteBatch([][]byte{{1}, testPacket(), {1}, relayed(testPacket())},
				[]netip.AddrPort{peer, peer, peer, peer})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, testSettings([]*codec.Key{k1}))
			e.socket.writeErr = func(n int) error {
				if n == 1 {
					e.tr.Apply(testSettings([]*codec.Key{k2}))
				}
				return nil
			}
			if err := write(e); err != nil {
				t.Fatal(err)
			}
			sent := e.socket.take()
			if len(sent) < 3 {
				t.Fatalf("%d packets", len(sent))
			}
			for _, s := range sent {
				e.open(k1, s.data)
			}
			e.conn.WriteTo(testPacket(), peer)
			e.open(k2, e.socket.take()[0].data)
		})
	}
}

func TestApplyAddresses(t *testing.T) {
	key := testKey(t, 0)
	keys := []*codec.Key{key}
	e := newEnv(t, testSettings(keys, ownPrivate))
	try := func(to netip.AddrPort, name string) {
		t.Helper()
		want := map[string]int64{name: 1}
		if name == "bok.rx.opened" {
			want["bok.nonces"] = 1
		}
		e.changes(want, func() { e.socket.receive(peer, e.sealPacket(key, testPacket(), to)) })
	}
	try(ownRoutable, "bok.drop.destination")
	e.tr.Apply(testSettings(keys, ownRoutable))
	try(ownRoutable, "bok.rx.opened")
	try(ownPrivate, "bok.drop.destination")
	e.tr.Apply(testSettings(keys))
	try(ownPrivate, "bok.rx.opened")
}

// Two entries can have the same hash. One routable entry is enough then.
func TestRoutableIfOneEntryIs(t *testing.T) {
	st := newState(testSettings([]*codec.Key{testKey(t, 0)}, ownRoutable, ownRoutable), 0, metrics.NewRegistry())
	if len(st.routable) != 1 || !st.routable[codec.DestHash(ownRoutable)] {
		t.Errorf("destinations %v", st.routable)
	}
	private, routable, ok := collidingAddrs()
	if !ok {
		t.Fatal("no collision found")
	}
	for _, order := range [][]netip.AddrPort{{private, routable}, {routable, private}} {
		st := newState(testSettings([]*codec.Key{testKey(t, 0)}, order...), 0, metrics.NewRegistry())
		if len(st.routable) != 1 || !st.routable[codec.DestHash(routable)] {
			t.Errorf("%v: destinations %v", order, st.routable)
		}
	}
}

// collidingAddrs finds a private and a routable address with the same hash. Among
// 2^17 of each, there are about four pairs.
func collidingAddrs() (private, routable netip.AddrPort, ok bool) {
	addr := func(a, b byte, i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{a, b, byte(i >> 8), byte(i)}), uint16(1+i>>16))
	}
	seen := make(map[uint32]netip.AddrPort, 1<<17)
	for i := range 1 << 17 {
		a := addr(10, 0, i)
		seen[codec.DestHash(a)] = a
	}
	for i := range 1 << 17 {
		a := addr(8, 8, i)
		if p, found := seen[codec.DestHash(a)]; found {
			return p, a, true
		}
	}
	return private, routable, false
}
