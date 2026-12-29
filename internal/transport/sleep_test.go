package transport

import (
	"bytes"
	"testing"
	"time"

	"github.com/tigrino/bok/internal/codec"
)

// While a system sleeps, the wall clock and, on Linux and Android, the uptime continue,
// but no packet is processed. With the test clock that is a jump of both.

const clockStepMessage = "The local clock was changed or the system was suspended"

func TestSleepAndStartCheck(t *testing.T) {
	key := testKey(t, 0)
	d, clock, _, log := newDeps(0)
	e := &env{t: t, clock: clock, log: log, socket: newTestSocket(), nonces: newTestRandom()}
	e.tr = New(testSettings([]*codec.Key{key}), d)
	e.conn = e.tr.Wrap(e.socket)
	e.listen()
	accepted := func(stamp time.Time) bool {
		before := len(e.got)
		e.socket.receive(peer, e.seal(key, codec.Envelope{
			Kind: codec.KindPacket, Time: uint32(stamp.Unix()), Packet: testPacket(),
		}, 0))
		return len(e.got) > before
	}

	// The start stays where it was, so packets sent during the sleep are accepted.
	clock.advance(10 * time.Second)
	clock.advance(100 * time.Second)
	if accepted(startTime) {
		t.Error("a packet from before the start was accepted after the sleep")
	}
	if !accepted(startTime.Add(time.Second)) || !accepted(startTime.Add(50*time.Second)) {
		t.Error("a packet from after the start was rejected after the sleep")
	}
	clock.advance(8 * time.Hour)
	if !accepted(clock.Now().Add(-120*time.Second)) || accepted(clock.Now().Add(-121*time.Second)) {
		t.Error("wrong time limit after a long sleep")
	}
	if n := len(log.lines(clockStepMessage)); n != 0 {
		t.Errorf("%d lines about a clock step", n)
	}
}

// With a clock that stops during sleep, as on some other systems, the calculated start
// moves forward. This only rejects more, and the step is logged.
func TestSleepWithStoppedUptime(t *testing.T) {
	key := testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}))
	copied := e.sealPacket(key, testPacket(), peer)
	e.changes(map[string]int64{"bok.rx.opened": 1, "bok.nonces": 1}, func() {
		e.socket.receive(peer, bytes.Clone(copied))
	})
	e.clock.step(100 * time.Second)
	e.changes(map[string]int64{"bok.drop.replayed": 1}, func() { e.socket.receive(peer, copied) })
	if n := len(e.log.lines(clockStepMessage)); n != 1 {
		t.Errorf("%d lines about a clock step", n)
	}
}

func TestSleepAndNonceCache(t *testing.T) {
	key := testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}))
	// As far in the future as allowed, so that it stays valid for 240 seconds.
	d := e.seal(key, codec.Envelope{
		Kind: codec.KindPacket, Time: e.stamp() + 120, Packet: testPacket(),
	}, 0)
	receive := func() { e.socket.receive(peer, bytes.Clone(d)) }
	e.changes(map[string]int64{"bok.rx.opened": 1, "bok.nonces": 1}, receive)
	e.clock.advance(240 * time.Second)
	e.changes(map[string]int64{"bok.drop.replayed": 1}, receive)
	e.clock.advance(time.Second)
	e.changes(map[string]int64{"bok.drop.time": 1}, receive)

	// The first packet after a long sleep replaces the old nonces.
	e.clock.advance(8 * time.Hour)
	e.changes(map[string]int64{"bok.rx.opened": 1}, func() {
		e.socket.receive(peer, e.sealPacket(key, testPacket(), peer))
	})
	if n := e.tr.Status().Counters["bok.nonces"]; n != 1 {
		t.Errorf("%d nonces after the sleep", n)
	}
	e.changes(map[string]int64{"bok.drop.time": 1}, receive)
}

func TestSleepAndBurstTable(t *testing.T) {
	e := newEnv(t, testSettings([]*codec.Key{testKey(t, 0)}))
	packets := func() int {
		e.conn.WriteTo(handshake1(), peer)
		return len(e.socket.take())
	}
	if packets() < 3 {
		t.Error("no junk before the first handshake")
	}
	e.clock.advance(30 * time.Second)
	if n := packets(); n != 1 {
		t.Errorf("%d packets after a short sleep", n)
	}
	e.clock.advance(31 * time.Second)
	if packets() < 3 {
		t.Error("no junk after a longer sleep")
	}
}
