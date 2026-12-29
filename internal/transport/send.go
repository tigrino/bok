package transport

import (
	"fmt"
	"net/netip"

	"github.com/tigrino/bok/internal/codec"
)

// WriteTo disguises one packet and sends it. Tunnel data is changed in place, which
// is safe because Nebula does not read it again. All other packets are copied, since
// Nebula sends the same handshake several times from the same memory.
func (c *conn) WriteTo(b []byte, addr netip.AddrPort) error {
	return c.send(c.t.active.Load(), b, addr)
}

func (c *conn) send(st *state, b []byte, addr netip.AddrPort) error {
	t := c.t
	if st.sendKey().Mask(b) {
		t.counters.txMasked.Inc(1)
		return c.socket.WriteTo(b, addr)
	}
	if len(b) < codec.HeaderLen {
		// A punch opens a NAT by its mere existence, whatever it contains.
		return c.sendDecoy(st, addr)
	}
	if b[0] == typeRecvError && !t.guard.errorAllowed(note{addr, packetIndex(b)}) {
		// Nebula must not notice, so this is not an error.
		t.counters.errorHeld.Inc(1)
		t.log.errorHeld(addr)
		return nil
	}
	if isFirstHandshake(b) && t.bursts.begin(addr, t.clock.Uptime()) {
		c.sendJunk(st, addr)
	}
	buf, err := t.sealPacket(st, b, addr)
	if err != nil {
		return err
	}
	defer t.buffers.Put(buf)
	return c.socket.WriteTo(*buf, addr)
}

// sendJunk hides the size and the number of the packets that start a connection.
// The caller cannot do anything about a failure, and the handshake that follows
// reports its own.
func (c *conn) sendJunk(st *state, addr netip.AddrPort) {
	j := &st.settings.Junk
	for range c.t.between(j.CountMin, j.CountMax) {
		if c.sendDecoy(st, addr) != nil {
			return
		}
	}
}

func (c *conn) sendDecoy(st *state, addr netip.AddrPort) error {
	t := c.t
	j := &st.settings.Junk
	padding := t.between(j.SizeMin, j.SizeMax) - codec.Overhead
	buf, err := t.seal(st, codec.KindDecoy, nil, addr, padding)
	if err != nil {
		return err
	}
	defer t.buffers.Put(buf)
	t.counters.txDecoys.Inc(1)
	return c.socket.WriteTo(*buf, addr)
}

// WriteBatch disguises the packets and passes them on in one call. The result counts
// Nebula's packets only, because Nebula compares it with the length of the batch.
func (c *conn) WriteBatch(bufs [][]byte, addrs []netip.AddrPort) (int, error) {
	if len(bufs) != len(addrs) {
		return 0, fmt.Errorf("batch has %d packets but %d addresses", len(bufs), len(addrs))
	}
	st := c.t.active.Load()
	key := st.sendKey()
	var rest []int // positions of the packets that cannot be masked, nearly always none
	for i, b := range bufs {
		if !key.Mask(b) {
			rest = append(rest, i)
		}
	}
	c.t.counters.txMasked.Inc(int64(len(bufs) - len(rest)))
	if len(rest) == 0 {
		return c.socket.WriteBatch(bufs, addrs)
	}
	return c.writeMixed(st, bufs, addrs, rest)
}

// writeMixed sends a batch in which the packets at the positions in rest still have
// to be disguised. On a relay these are forwarded handshakes and control packets.
// They grow, and there is no room behind them in Nebula's buffers.
func (c *conn) writeMixed(st *state, bufs [][]byte, addrs []netip.AddrPort, rest []int) (int, error) {
	t := c.t
	out := make([][]byte, 0, len(bufs))
	to := make([]netip.AddrPort, 0, len(bufs))
	sealed := make([]*[]byte, 0, len(rest))
	defer func() {
		for _, buf := range sealed {
			t.buffers.Put(buf)
		}
	}()

	single := 0
	for i, b := range bufs {
		if len(rest) > 0 && rest[0] == i {
			rest = rest[1:]
			if len(b) < codec.HeaderLen || b[0] != typeMessage {
				// Nebula does not put such packets into a batch. If it ever does, the
				// rules for punches, handshakes and recv_error must still apply.
				if c.send(st, b, addrs[i]) == nil {
					single++
				}
				continue
			}
			buf, err := t.sealPacket(st, b, addrs[i])
			if err != nil {
				continue // the short count tells Nebula
			}
			sealed = append(sealed, buf)
			b = *buf
		}
		out = append(out, b)
		to = append(to, addrs[i])
	}
	written, err := c.socket.WriteBatch(out, to)
	return written + single, err
}

// sealPacket seals a Nebula packet with random padding.
func (t *Transport) sealPacket(st *state, packet []byte, addr netip.AddrPort) (*[]byte, error) {
	s := st.settings
	padding := t.between(0, codec.MaxPadding(len(packet), s.MaxDatagram, s.PaddingMax))
	buf, err := t.seal(st, codec.KindPacket, packet, addr, padding)
	if err == nil {
		t.counters.txSealed.Inc(1)
	}
	return buf, err
}

// seal returns the datagram in a buffer from the pool. The caller puts it back after
// writing, all sockets have copied the data by then.
func (t *Transport) seal(st *state, kind codec.Kind, packet []byte, addr netip.AddrPort, padding int) (*[]byte, error) {
	buf := t.buffers.Get().(*[]byte)
	datagram, err := st.sendKey().Seal(*buf, t.random.Nonce(), codec.Envelope{
		Kind:   kind,
		Time:   uint32(t.clock.Now().Unix()),
		Dest:   codec.DestHash(addr),
		Packet: packet,
	}, padding)
	if err != nil {
		t.buffers.Put(buf)
		return nil, err
	}
	*buf = datagram
	return buf, nil
}

// between returns an evenly distributed number from low to high, both included.
func (t *Transport) between(low, high int) int {
	return low + t.random.IntN(high-low+1)
}
