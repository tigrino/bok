package transport

import (
	"bytes"
	"encoding/binary"
	"math"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/tigrino/bok/internal/codec"
)

func TestReceiveMasked(t *testing.T) {
	k1, k2 := testKey(t, 0), testKey(t, 1)
	for _, packet := range [][]byte{dataPacket(16), dataPacket(1300), relayed(dataPacket(16)), relayed(dataPacket(1300))} {
		for i, key := range []*codec.Key{k1, k2} {
			// public_addrs does not matter for tunnel data.
			e := newEnv(t, testSettings([]*codec.Key{k1, k2}, ownRoutable))
			d := bytes.Clone(packet)
			key.Mask(d)
			e.changes(map[string]int64{"bok.rx.unmasked": 1}, func() { e.socket.receive(peer, d) })
			if len(e.got) != 1 || e.got[0].from != peer || !bytes.Equal(e.got[0].packet, packet) {
				t.Fatalf("got %v", e.got)
			}
			if &e.got[0].packet[0] != &d[0] {
				t.Error("the packet was copied")
			}
			if keys := e.tr.Status().Keys; keys[i].Received != 1 || keys[1-i].Received != 0 {
				t.Errorf("keys %v", keys)
			}
		}
	}
}

func TestReceiveSealed(t *testing.T) {
	k1, k2 := testKey(t, 0), testKey(t, 1)
	for i, key := range []*codec.Key{k1, k2} {
		e := newEnv(t, testSettings([]*codec.Key{k1, k2}))
		// Without public_addrs, every destination is accepted.
		d := e.sealPacket(key, handshake1(), otherPeer)
		before := bytes.Clone(d)
		e.changes(map[string]int64{"bok.rx.opened": 1, "bok.nonces": 1}, func() { e.socket.receive(peer, d) })
		if len(e.got) != 1 || e.got[0].from != peer || !bytes.Equal(e.got[0].packet, handshake1()) {
			t.Fatalf("got %v", e.got)
		}
		if !bytes.Equal(d, before) {
			t.Error("the datagram was changed")
		}
		if keys := e.tr.Status().Keys; keys[i].Received != 1 || keys[1-i].Received != 0 {
			t.Errorf("keys %v", keys)
		}
	}
}

func TestForeign(t *testing.T) {
	secret, key := testSecret(0), testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}))
	masked := dataPacket(100)
	key.Mask(masked)
	otherMasked := dataPacket(100)
	testKey(t, 9).Mask(otherMasked)
	sealed := e.sealPacket(key, handshake1(), peer)
	changed := bytes.Clone(sealed)
	changed[len(changed)-20] ^= 1

	// Plaintexts of 60 bytes with a correct tag that break the rules of the envelope.
	malformed := func(change func(p []byte)) []byte {
		p := make([]byte, 60)
		p[0] = byte(codec.KindPacket)
		binary.BigEndian.PutUint16(p[2:], 16)
		binary.BigEndian.PutUint32(p[4:], e.stamp())
		change(p)
		return sealRaw(t, secret, e.nonces.Nonce(), p)
	}

	for name, d := range map[string][]byte{
		"empty":                   {},
		"nil":                     nil,
		"1 byte":                  {1},
		"31 bytes":                masked[:31],
		"32 bytes":                make([]byte, 32),
		"51 bytes":                sealed[:51],
		"52 bytes":                sealed[:52],
		"plain data":              dataPacket(100),
		"plain handshake":         handshake1(),
		"other key, masked":       otherMasked,
		"other key, sealed":       e.sealPacket(testKey(t, 9), handshake1(), peer),
		"changed":                 changed,
		"truncated":               sealed[:len(sealed)-1],
		"largest":                 make([]byte, 65535),
		"larger than possible":    make([]byte, 1<<17),
		"reserved is set":         malformed(func(p []byte) { p[1] = 1 }),
		"kind 0":                  malformed(func(p []byte) { p[0] = 0 }),
		"kind 3":                  malformed(func(p []byte) { p[0] = 3 }),
		"length above the end":    malformed(func(p []byte) { p[3] = 49 }),
		"length below the header": malformed(func(p []byte) { p[3] = 15 }),
		"decoy with a packet":     malformed(func(p []byte) { p[0] = 2 }),
	} {
		t.Run(name, func(t *testing.T) {
			e.t = t
			before := bytes.Clone(d)
			e.changes(map[string]int64{"bok.drop.foreign": 1}, func() { e.socket.receive(peer, d) })
			if len(e.got) != 0 {
				t.Error("the packet was passed on")
			}
			if len(e.socket.take()) != 0 {
				t.Error("there was an answer")
			}
			if !bytes.Equal(d, before) {
				t.Error("the datagram was changed")
			}
		})
	}
	e.t = t
	// The unchanged packet is still accepted, so the cases failed for the right reason.
	e.changes(map[string]int64{"bok.rx.opened": 2, "bok.nonces": 2}, func() {
		e.socket.receive(peer, sealed)
		e.socket.receive(peer, malformed(func([]byte) {}))
	})
}

func TestReceiveDecoy(t *testing.T) {
	key := testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}, ownRoutable))
	d := e.seal(key, codec.Envelope{Kind: codec.KindDecoy, Time: e.stamp(), Dest: 1}, 100)
	// Neither the destination nor the nonce of a decoy is checked or remembered.
	e.changes(map[string]int64{"bok.rx.decoys": 2}, func() {
		e.socket.receive(peer, d)
		e.socket.receive(peer, d)
	})
	if len(e.got) != 0 || e.tr.Status().Keys[0].Received != 2 {
		t.Error("the decoy was passed on or not counted for its key")
	}
	old := e.seal(key, codec.Envelope{Kind: codec.KindDecoy, Time: e.stamp() - 121}, 100)
	e.changes(map[string]int64{"bok.drop.time": 1}, func() { e.socket.receive(peer, old) })
}

func TestDestination(t *testing.T) {
	key := testKey(t, 0)
	v6 := netip.MustParseAddrPort("[2620:4f:8000::10]:23817")
	e := newEnv(t, testSettings([]*codec.Key{key}, netip.AddrPortFrom(ownRoutable.Addr(), 0), ownPrivate, v6))
	for to, ok := range map[netip.AddrPort]bool{
		ownRoutable: true,
		ownPrivate:  true,
		v6:          true,
		netip.MustParseAddrPort("[::ffff:192.31.196.10]:23817"): true,
		netip.MustParseAddrPort("[64:ff9b::c01f:c40a]:23817"):   true,
		netip.MustParseAddrPort("192.31.196.10:23818"):          false,
		netip.MustParseAddrPort("192.31.196.11:23817"):          false,
		{}: false,
	} {
		want := map[string]int64{"bok.drop.destination": 1}
		if ok {
			want = map[string]int64{"bok.rx.opened": 1, "bok.nonces": 1}
		}
		d := e.sealPacket(key, handshake1(), to)
		e.changes(want, func() { e.socket.receive(peer, d) })
	}
	if n := e.tr.Status().Keys[0].Received; n != 5 {
		t.Errorf("%d packets counted for the key, want only the accepted ones", n)
	}
}

func TestReplay(t *testing.T) {
	key := testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}))
	second := newTestSocket()
	e.tr.Wrap(second).ListenOut(func(netip.AddrPort, []byte) { t.Error("passed on by the second socket") }, func() {})
	d := e.sealPacket(key, handshake1(), peer)
	e.changes(map[string]int64{"bok.rx.opened": 1, "bok.nonces": 1, "bok.drop.replayed": 3}, func() {
		e.socket.receive(peer, bytes.Clone(d))
		e.socket.receive(peer, bytes.Clone(d))
		e.socket.receive(otherPeer, bytes.Clone(d))
		second.receive(peer, bytes.Clone(d))
	})
	if len(e.got) != 1 {
		t.Errorf("%d packets passed on", len(e.got))
	}
}

func TestTimeLimits(t *testing.T) {
	key := testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}))
	// The fraction must not matter, all comparisons use whole seconds.
	e.clock.advance(999 * time.Millisecond)
	now := e.clock.Now().Unix()
	for diff, ok := range map[int64]bool{
		-121: false, -120: true, -119: true, 0: true, 119: true, 120: true, 121: false,
		-now: false, math.MaxUint32 - now: false,
	} {
		d := e.seal(key, codec.Envelope{Kind: codec.KindPacket, Time: uint32(now + diff), Packet: handshake1()}, 0)
		want := map[string]int64{"bok.drop.time": 1}
		if ok {
			want = map[string]int64{"bok.rx.opened": 1, "bok.nonces": 1}
		}
		e.changes(want, func() { e.socket.receive(peer, d) })
	}
}

// With a clock that does not fit into the 32 bits of the format, nothing is accepted.
func TestClockOutsideTheFormat(t *testing.T) {
	key := testKey(t, 0)
	for _, now := range []int64{math.MaxUint32 + 1000, -1000, 1 << 40} {
		e := newEnv(t, testSettings([]*codec.Key{key}))
		e.clock.step(time.Unix(now, 0).Sub(e.clock.Now()))
		e.clock.now = time.Unix(now, 0)
		e.changes(map[string]int64{"bok.drop.time": 1}, func() {
			e.socket.receive(peer, e.sealPacket(key, handshake1(), peer))
		})
	}
}

func TestStartCheck(t *testing.T) {
	key := testKey(t, 0)
	start := func() *env {
		d, clock, _, log := newDeps(0)
		e := &env{t: t, clock: clock, log: log, socket: newTestSocket(), nonces: newTestRandom()}
		e.tr = New(testSettings([]*codec.Key{key}), d)
		e.conn = e.tr.Wrap(e.socket)
		e.listen()
		return e
	}
	accepted := func(e *env, stamp time.Time) bool {
		before := len(e.got)
		e.socket.receive(peer, e.seal(key, codec.Envelope{
			Kind: codec.KindPacket, Time: uint32(stamp.Unix()), Packet: handshake1(),
		}, 0))
		return len(e.got) > before
	}

	e := start()
	for _, wait := range []time.Duration{0, time.Second, 60 * time.Second, 58 * time.Second, time.Second} {
		e.clock.advance(wait)
		if accepted(e, startTime.Add(-time.Second)) || accepted(e, startTime) {
			t.Errorf("a packet from before the start was accepted at %v", e.clock.Now().Sub(startTime))
		}
		if !accepted(e, startTime.Add(time.Second)) {
			t.Errorf("a packet from after the start was rejected at %v", e.clock.Now().Sub(startTime))
		}
	}

	// The clock is an hour slow at the start and corrected after ten seconds. The start
	// moves with it.
	e = start()
	e.clock.advance(10 * time.Second)
	e.clock.step(time.Hour)
	if accepted(e, startTime.Add(time.Hour)) {
		t.Error("a packet from before the corrected start was accepted")
	}
	if !accepted(e, startTime.Add(time.Hour+time.Second)) {
		t.Error("a packet from after the corrected start was rejected")
	}
}

func TestClockStepBackwards(t *testing.T) {
	key := testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}))
	d := e.sealPacket(key, handshake1(), peer)
	e.socket.receive(peer, bytes.Clone(d))
	// The packet is old enough to be rejected by its time, then the clock goes back.
	e.clock.advance(200 * time.Second)
	e.clock.step(-200 * time.Second)
	e.changes(map[string]int64{"bok.drop.replayed": 1}, func() { e.socket.receive(peer, bytes.Clone(d)) })
	if n := len(e.log.lines("The local clock was changed or the system was suspended")); n != 1 {
		t.Errorf("%d log lines", n)
	}
}

func TestRecvError(t *testing.T) {
	key := testKey(t, 0)
	const index = 0x0a0b0c0d
	packet := nebulaPacket(0x14000000, index, 9, 16)
	answers := func(e *env, to netip.AddrPort, errIndex uint32) int {
		e.socket.take()
		if err := e.conn.WriteTo(recvError(errIndex), to); err != nil {
			t.Error(err)
		}
		return len(e.socket.take())
	}

	for name, c := range map[string]struct {
		public []netip.AddrPort
		to     netip.AddrPort
		want   int
	}{
		"routable":        {[]netip.AddrPort{ownRoutable}, ownRoutable, 1},
		"private":         {[]netip.AddrPort{ownRoutable, ownPrivate}, ownPrivate, 0},
		"no public_addrs": {nil, ownRoutable, 0},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, testSettings([]*codec.Key{key}, c.public...))
			second := e.tr.Wrap(newTestSocket())
			calls := 0
			e.onDeliver = func(delivered) {
				calls++
				if n := answers(e, peer, index); n != c.want {
					t.Errorf("%d answers during the packet, want %d", n, c.want)
				}
				if answers(e, peer, index+1) != 0 {
					t.Error("answer for another index")
				}
				if answers(e, otherPeer, index) != 0 {
					t.Error("answer to another address")
				}
				// Nebula always answers through its first socket.
				socket := second.(*conn).socket.(*testSocket)
				if second.WriteTo(recvError(index), peer); len(socket.take()) != c.want {
					t.Error("wrong decision on another socket")
				}
			}
			d := e.sealPacket(key, packet, c.to)
			e.socket.receive(peer, bytes.Clone(d))
			if calls != 1 {
				t.Fatal("the packet was not passed on")
			}
			if answers(e, peer, index) != 0 {
				t.Error("answer after the packet")
			}
			e.socket.receive(peer, d)
			if calls != 1 {
				t.Error("a copy was passed on")
			}
			if n := len(e.tr.guard.notes); n != 0 {
				t.Errorf("%d notes left", n)
			}
		})
	}

	t.Run("masked", func(t *testing.T) {
		e := newEnv(t, testSettings([]*codec.Key{key}, ownRoutable))
		e.onDeliver = func(delivered) {
			e.changes(map[string]int64{"bok.recv_error.held": 1}, func() {
				if answers(e, peer, 0x01020304) != 0 {
					t.Error("answer to tunnel data")
				}
			})
		}
		d := dataPacket(100)
		key.Mask(d)
		e.socket.receive(peer, d)
		if len(e.got) != 1 {
			t.Error("the packet was not passed on")
		}
	})

	t.Run("sealed form", func(t *testing.T) {
		e := newEnv(t, testSettings([]*codec.Key{key}, ownRoutable))
		e.onDeliver = func(delivered) {
			e.changes(map[string]int64{"bok.tx.sealed": 1}, func() { e.conn.WriteTo(recvError(index), peer) })
		}
		e.socket.receive(peer, e.sealPacket(key, packet, ownRoutable))
		sent := e.socket.take()
		if len(sent) != 1 || !bytes.Equal(e.open(key, sent[0].data).Packet, recvError(index)) {
			t.Error("the recv_error was not sealed")
		}
	})
}

// Two sockets process packets with the same address and index at the same time. The end
// of one must not take the permission away from the other.
func TestRecvErrorForTwoPackets(t *testing.T) {
	key := testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}, ownRoutable))
	second := newTestSocket()
	inner := 0
	e.tr.Wrap(second).ListenOut(func(netip.AddrPort, []byte) { inner++ }, func() {})
	index := packetIndex(testPacket())
	answered := func() bool {
		e.conn.WriteTo(recvError(index), peer)
		return len(e.socket.take()) == 1
	}
	e.onDeliver = func(delivered) {
		second.receive(peer, e.sealPacket(key, testPacket(), ownRoutable))
		if inner != 1 {
			t.Error("the second packet was not passed on")
		}
		if !answered() {
			t.Error("no answer to the first packet after the end of the second")
		}
	}
	e.socket.receive(peer, e.sealPacket(key, testPacket(), ownRoutable))
	if len(e.got) != 1 {
		t.Error("the first packet was not passed on")
	}
	if answered() {
		t.Error("answer after the end of both packets")
	}
}

// A panic in Nebula must not leave a permission behind.
func TestNoteAfterPanic(t *testing.T) {
	key := testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}, ownRoutable))
	e.onDeliver = func(delivered) { panic("test") }
	func() {
		defer func() { recover() }()
		e.socket.receive(peer, e.sealPacket(key, testPacket(), ownRoutable))
	}()
	if len(e.tr.guard.notes) != 0 {
		t.Error("the note is still there")
	}
}

func TestPacketsStayValidUntilFlush(t *testing.T) {
	key := testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}))
	for batch := range 3 {
		e.got = nil
		var want [][]byte
		for i := range 100 {
			p := nebulaPacket(0x14000000, uint32(batch*1000+i), 9, 16+i*80)
			want = append(want, p)
			e.socket.receive(peer, e.sealPacket(key, p, peer))
			// Dropped datagrams in between must not disturb the others.
			e.socket.receive(peer, make([]byte, 9001))
		}
		if len(e.got) != len(want) {
			t.Fatalf("%d packets", len(e.got))
		}
		for i, d := range e.got {
			if !bytes.Equal(d.packet, want[i]) {
				t.Fatalf("batch %d: packet %d was overwritten", batch, i)
			}
			if cap(d.packet) != len(d.packet) {
				t.Fatalf("packet %d has room for %d bytes more", i, cap(d.packet)-len(d.packet))
			}
		}
		// Nebula changes packets in place. That must not reach the neighbours.
		for i := 0; i < len(e.got); i += 2 {
			clear(e.got[i].packet)
		}
		for i := 1; i < len(e.got); i += 2 {
			if !bytes.Equal(e.got[i].packet, want[i]) {
				t.Fatalf("packet %d was changed through its neighbour", i)
			}
		}
		e.socket.flush()
	}
	if e.flushes != 3 {
		t.Errorf("%d flushes", e.flushes)
	}
}

// The memory of opened packets is used again after every flush, so that a reader needs
// no more than for its largest batch.
func TestReaderMemoryIsBounded(t *testing.T) {
	key := testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}))
	// 40 packets of 4000 bytes do not fit into one block.
	packet := nebulaPacket(0x14000000, 1, 9, 4000)
	var first []*byte // where each packet of the first batch was
	for batch := range 200 {
		e.got = nil
		for range 40 {
			e.socket.receive(peer, e.sealPacket(key, packet, peer))
		}
		e.socket.flush()
		if len(e.got) != 40 {
			t.Fatalf("%d packets", len(e.got))
		}
		for i, d := range e.got {
			if batch == 0 {
				first = append(first, &d.packet[0])
			} else if &d.packet[0] != first[i] {
				t.Fatalf("batch %d: packet %d got new memory", batch, i)
			}
		}
	}
}

// Nebula reads the packets of a batch while it flushes. A datagram that is received at
// that moment shows whether their memory has already been given up.
func TestMemoryIsKeptUntilFlushReturns(t *testing.T) {
	key := testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}))
	first := nebulaPacket(0x14000000, 1, 9, 100)
	second := nebulaPacket(0x14000000, 2, 10, 100)
	flushed := false
	e.conn.ListenOut(func(from netip.AddrPort, p []byte) {
		e.got = append(e.got, delivered{from, p})
	}, func() {
		flushed = true
		e.socket.receive(peer, e.sealPacket(key, second, peer))
		if len(e.got) != 2 || !bytes.Equal(e.got[0].packet, first) || !bytes.Equal(e.got[1].packet, second) {
			t.Error("a packet was overwritten before the end of flush")
		}
	})
	e.socket.receive(peer, e.sealPacket(key, first, peer))
	e.socket.flush()
	if !flushed {
		t.Error("flush was not called")
	}
}

func TestFlushAfterDroppedBatch(t *testing.T) {
	e := newEnv(t, testSettings([]*codec.Key{testKey(t, 0)}))
	for range 5 {
		e.socket.receive(peer, make([]byte, 100))
	}
	e.socket.flush()
	e.socket.flush()
	if e.flushes != 2 || len(e.got) != 0 {
		t.Errorf("%d flushes, %d packets", e.flushes, len(e.got))
	}
}

func TestArena(t *testing.T) {
	var a arena
	first := a.next(100)
	if len(first) != 0 || cap(first) != 100 {
		t.Fatalf("len %d, cap %d", len(first), cap(first))
	}
	start := func(b []byte) *byte { return &b[:1][0] }
	if start(a.next(50)) != start(first) {
		t.Error("space that was not kept is not used again")
	}
	a.keep()
	second := a.next(arenaBlockLen) // needs a new block
	if start(second) == start(first) {
		t.Error("kept space was used again")
	}
	if got := a.next(50); start(got) != &a.blocks[0][50] {
		t.Error("the rest of the first block was given up for a packet that was not kept")
	}
	a.next(arenaBlockLen)
	a.keep()
	a.reset()
	for range 1000 { // a batch may not need more memory than the one before
		a.next(arenaBlockLen)
		a.keep()
		a.next(1)
		a.keep()
		a.reset()
	}
	if len(a.blocks) != 2 {
		t.Errorf("%d blocks", len(a.blocks))
	}
	if !slices.Equal([]int{len(a.blocks[0]), len(a.blocks[1])}, []int{arenaBlockLen, arenaBlockLen}) {
		t.Error("wrong block size")
	}
	if got := a.next(2 * arenaBlockLen); cap(got) != 2*arenaBlockLen {
		t.Error("too little space for a very large datagram")
	}
}
