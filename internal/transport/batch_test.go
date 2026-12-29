package transport

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/tigrino/bok/internal/codec"
)

func clonePackets(p [][]byte) [][]byte {
	c := make([][]byte, len(p))
	for i := range p {
		c[i] = bytes.Clone(p[i])
	}
	return c
}

func TestBatchOfDataKeepsSlices(t *testing.T) {
	key := testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}))
	plain := [][]byte{dataPacket(1300), relayed(dataPacket(600)), dataPacket(16)}
	bufs, addrs := clonePackets(plain), []netip.AddrPort{peer, otherPeer, peer}
	e.changes(map[string]int64{"bok.tx.masked": 3}, func() {
		if n, err := e.conn.WriteBatch(bufs, addrs); n != 3 || err != nil {
			t.Errorf("result %d, %v", n, err)
		}
	})
	if e.socket.batches != 1 {
		t.Errorf("%d calls", e.socket.batches)
	}
	for i, s := range e.socket.take() {
		if s.addr != addrs[i] || !key.Unmask(s.data) || !bytes.Equal(s.data, plain[i]) {
			t.Errorf("packet %d is wrong", i)
		}
	}
	if n, err := e.conn.WriteBatch(nil, nil); n != 0 || err != nil {
		t.Errorf("empty batch: %d, %v", n, err)
	}
}

func TestBatchWithDifferentLengths(t *testing.T) {
	e := newEnv(t, testSettings([]*codec.Key{testKey(t, 0)}))
	b := dataPacket(100)
	e.changes(map[string]int64{}, func() {
		if n, err := e.conn.WriteBatch([][]byte{b}, nil); n != 0 || err == nil {
			t.Errorf("result %d, %v", n, err)
		}
	})
	if !bytes.Equal(b, dataPacket(100)) || e.socket.batches != 0 {
		t.Error("something was changed or sent")
	}
}

func TestMixedBatch(t *testing.T) {
	key := testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}))
	a := func(port uint16) netip.AddrPort { return netip.AddrPortFrom(peer.Addr(), port) }
	plain := [][]byte{
		0: dataPacket(100),
		1: relayed(handshake1()), // sealed in its position
		2: relayed(dataPacket(200)),
		3: {1},          // punch: a decoy of its own
		4: handshake1(), // with junk, on its own
		5: dataPacket(3),
		6: recvError(9), // held back
		7: relayed(testPacket()),
		8: nebulaPacket(0x11020000, 1, 2, codec.MaxPacket), // cannot be sealed
		9: dataPacket(100),
	}
	bufs := clonePackets(plain)
	var addrs []netip.AddrPort
	for i := range bufs {
		addrs = append(addrs, a(uint16(1000+i)))
	}
	callerBufs, callerAddrs := slices.Clone(bufs), slices.Clone(addrs)
	e.random.pick = func(int) int { return 0 } // two decoys as junk

	// The socket reports one packet less than it got: 6 in the batch.
	fail := errors.New("partial")
	e.socket.written = func(n int) (int, error) { return n - 1, fail }
	e.changes(map[string]int64{
		"bok.tx.masked": 3, "bok.tx.sealed": 4, "bok.tx.decoys": 3, "bok.recv_error.held": 1,
	}, func() {
		n, err := e.conn.WriteBatch(bufs, addrs)
		if err != fail {
			t.Errorf("error %v", err)
		}
		if n != 5+3 { // punch, handshake and the held recv_error were written singly
			t.Errorf("result %d", n)
		}
	})

	for i := range bufs {
		if &bufs[i][0] != &callerBufs[i][0] || len(bufs[i]) != len(callerBufs[i]) {
			t.Errorf("slice %d of the caller was replaced", i)
		}
		if masked := i == 0 || i == 2 || i == 9; !masked && !bytes.Equal(bufs[i], plain[i]) {
			t.Errorf("packet %d was changed", i)
		}
	}
	if !slices.Equal(addrs, callerAddrs) {
		t.Error("the addresses of the caller were changed")
	}

	var batch, single []sentPacket
	for _, s := range e.socket.take() {
		if s.batch {
			batch = append(batch, s)
		} else {
			single = append(single, s)
		}
	}
	order := []int{0, 1, 2, 5, 7, 9}
	if len(batch) != len(order) {
		t.Fatalf("%d packets in the batch", len(batch))
	}
	for pos, i := range order {
		s := batch[pos]
		if s.addr != addrs[i] {
			t.Errorf("packet %d went to %v", i, s.addr)
		}
		if i == 0 || i == 2 || i == 9 {
			if !key.Unmask(s.data) || !bytes.Equal(s.data, plain[i]) {
				t.Errorf("packet %d is wrong", i)
			}
			continue
		}
		got := e.open(key, s.data)
		if got.Kind != codec.KindPacket || got.Dest != codec.DestHash(addrs[i]) || !bytes.Equal(got.Packet, plain[i]) {
			t.Errorf("packet %d is wrong", i)
		}
	}
	if len(single) != 4 { // punch, two decoys, handshake
		t.Fatalf("%d single packets", len(single))
	}
	for i, wantAddr := range []netip.AddrPort{addrs[3], addrs[4], addrs[4], addrs[4]} {
		got := e.open(key, single[i].data)
		wantKind := codec.KindDecoy
		if i == 3 {
			wantKind = codec.KindPacket
		}
		if single[i].addr != wantAddr || got.Kind != wantKind {
			t.Errorf("single packet %d: %v to %v", i, got.Kind, single[i].addr)
		}
	}
}

func TestMixedBatchSingleFailure(t *testing.T) {
	e := newEnv(t, testSettings([]*codec.Key{testKey(t, 0)}))
	e.socket.writeErr = func(int) error { return errors.New("no route") }
	n, err := e.conn.WriteBatch([][]byte{testPacket(), dataPacket(50)}, []netip.AddrPort{peer, peer})
	if n != 1 || err != nil {
		t.Errorf("result %d, %v", n, err)
	}
}
