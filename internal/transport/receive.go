package transport

import (
	"net/netip"

	"github.com/slackhq/nebula/udp"

	"github.com/tigrino/bok/internal/codec"
)

// ListenOut passes restored packets to r. Everything else is dropped silently, so
// that nobody without the key gets an answer.
func (c *conn) ListenOut(r udp.EncReader, flush func()) error {
	rd := &reader{t: c.t, deliver: r}
	return c.socket.ListenOut(rd.receive, func() {
		// Nebula has to see every flush, also after a batch without a single packet.
		// The arena comes last, because Nebula reads the packets until flush returns.
		flush()
		rd.arena.reset()
	})
}

// reader is the receiving side of one socket. It is used by one goroutine only.
type reader struct {
	t       *Transport
	deliver udp.EncReader
	arena   arena
}

// receive handles one datagram. Until a key has accepted it, nothing may be
// allocated, locked or changed except a counter: a flood of foreign datagrams has to
// stay cheap.
func (r *reader) receive(from netip.AddrPort, datagram []byte) {
	t := r.t
	if len(datagram) < minMasked {
		r.foreign(from, datagram)
		return
	}
	st := t.active.Load()
	for i, k := range st.settings.Keys {
		if k.Unmask(datagram) {
			t.counters.rxUnmasked.Inc(1)
			st.received[i].Inc(1)
			t.arrivals.note(datagram)
			r.deliver(from, datagram)
			return
		}
	}
	if len(datagram) < codec.Overhead {
		r.foreign(from, datagram)
		return
	}
	// Opening in place is impossible, because a failed attempt with one key would
	// destroy the datagram for the next one.
	space := r.arena.next(len(datagram) - sealOverhead)
	for i, k := range st.settings.Keys {
		if e, ok := k.Open(space, datagram); ok {
			r.opened(st, i, from, datagram, e)
			return
		}
	}
	r.foreign(from, datagram)
}

func (r *reader) foreign(from netip.AddrPort, datagram []byte) {
	r.t.counters.dropForeign.Inc(1)
	r.t.log.foreign(from, len(datagram))
}

// opened handles a datagram that was sealed with the key at the given position. The
// sender knew the key, but the datagram may still be a copy.
func (r *reader) opened(st *state, key int, from netip.AddrPort, datagram []byte, e codec.Envelope) {
	t := r.t
	now, up := t.clock.Now(), t.clock.Uptime()
	if step := t.guard.clockStep(now, up); step != 0 {
		t.log.clockStep(step)
	}
	switch t.guard.checkTime(e.Time, now, up) {
	case timeWrong:
		t.counters.dropTime.Inc(1)
		t.log.wrongTime(from, int64(e.Time)-now.Unix())
		return
	case timeBeforeStart:
		t.counters.dropTime.Inc(1)
		t.log.beforeStart(from)
		return
	}
	if e.Kind == codec.KindDecoy {
		t.counters.rxDecoys.Inc(1)
		st.received[key].Inc(1)
		return
	}
	routable, listed := st.routable[e.Dest]
	if st.restricted && !listed {
		t.counters.dropDestination.Inc(1)
		t.log.destination(from)
		return
	}
	fresh, evicted := t.guard.addNonce([nonceKeyLen]byte(datagram[:nonceKeyLen]), up)
	if evicted > 0 {
		t.log.cacheFull(evicted)
	}
	if !fresh {
		t.counters.dropReplayed.Inc(1)
		t.log.replayed(from)
		return
	}
	t.counters.rxOpened.Inc(1)
	st.received[key].Inc(1)
	r.arena.keep()
	t.arrivals.note(e.Packet)
	if routable {
		r.deliverWithNote(from, e.Packet)
		return
	}
	r.deliver(from, e.Packet)
}

// deliverWithNote allows Nebula to answer this packet with a recv_error. Nebula sends
// it before it returns, so the permission ends with the call.
func (r *reader) deliverWithNote(from netip.AddrPort, packet []byte) {
	n := note{from, packetIndex(packet)}
	r.t.guard.allowError(n)
	defer r.t.guard.endError(n)
	r.deliver(from, packet)
}
