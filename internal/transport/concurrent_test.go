package transport

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tigrino/bok/internal/codec"
)

// collector is a socket that checks what leaves instead of recording it.
type collector struct {
	*testSocket
	check func([]byte)
}

func (c *collector) WriteTo(b []byte, _ netip.AddrPort) error { c.check(b); return nil }

func (c *collector) WriteBatch(bufs [][]byte, _ []netip.AddrPort) (int, error) {
	for _, b := range bufs {
		c.check(b)
	}
	return len(bufs), nil
}

// Several sockets receive and send while the settings change all the time. Every
// packet has to arrive unchanged, nothing may leave undisguised, and nothing may be
// counted twice. The race detector checks the rest.
func TestApplyDuringTraffic(t *testing.T) {
	const sockets, senders, rounds, batch = 4, 2, 300, 16
	k1, k2 := testKey(t, 0), testKey(t, 1)
	settings := []*Settings{
		testSettings([]*codec.Key{k1, k2}, ownRoutable),
		testSettings([]*codec.Key{k2, k1}, ownRoutable, ownPrivate),
		testSettings([]*codec.Key{k1, k2}),
	}
	d, _, _, _ := newDeps(slog.LevelWarn)
	d.Clock, d.Random = SystemClock(), SystemRandom()
	tr := New(settings[0], d)
	// The packets are stamped with the present, which is not after the start yet.
	tr.guard.startUptime -= time.Hour

	keys := []*codec.Key{k1, k2}
	var sent, arrived, wrong, answers, forbidden atomic.Int64
	check := func(b []byte) {
		sent.Add(1)
		for _, k := range keys {
			if e, ok := k.Open(nil, b); ok {
				if len(e.Packet) >= 16 && e.Packet[0] == typeRecvError {
					answers.Add(1)
				}
				return
			}
			if c := bytes.Clone(b); k.Unmask(c) {
				if !bytes.Equal(c[16:], dataPacket(200)[16:]) && !bytes.Equal(c[32:], relayed(dataPacket(200))[32:]) {
					wrong.Add(1)
				}
				return
			}
		}
		wrong.Add(1)
	}

	stop := make(chan struct{})
	var background, traffic sync.WaitGroup
	background.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				tr.Apply(settings[i%len(settings)])
				tr.Status()
			}
		}
	})

	for n := range sockets {
		socket := &collector{newTestSocket(), check}
		c := tr.Wrap(socket)
		from := netip.AddrPortFrom(peer.Addr(), uint16(1000+n))

		for range senders {
			traffic.Go(func() {
				for i := range rounds {
					c.WriteTo(dataPacket(200), from)
					c.WriteTo(handshake1(), numberedAddr(i))
					c.WriteTo([]byte{1}, from)
					c.WriteBatch([][]byte{dataPacket(200), relayed(handshake2()), relayed(dataPacket(200))},
						[]netip.AddrPort{from, from, from})
					// Outside of the processing of a packet no recv_error may leave.
					before := tr.counters.errorHeld.Count()
					c.WriteTo(recvError(0xffffffff), from)
					if tr.counters.errorHeld.Count() == before {
						forbidden.Add(1)
					}
				}
			})
		}

		traffic.Go(func() {
			var held [][]byte
			c.ListenOut(func(a netip.AddrPort, p []byte) {
				arrived.Add(1)
				held = append(held, p)
				c.WriteTo(recvError(packetIndex(p)), a)
			}, func() {
				for i, p := range held {
					// Even positions are sealed, the others masked.
					body := testPacket()[16:]
					if i%2 == 1 {
						body = dataPacket(200)[16:]
					}
					if !bytes.Equal(p[16:], body) {
						wrong.Add(1)
					}
				}
				held = held[:0]
			})
			for i := range rounds {
				key := keys[i%2]
				for j := range batch {
					p := testPacket()
					binary.BigEndian.PutUint32(p[4:], uint32(i*batch+j))
					sealed, err := key.Seal(nil, d.Random.Nonce(), codec.Envelope{
						Kind: codec.KindPacket, Time: uint32(time.Now().Unix()),
						Dest: codec.DestHash(ownRoutable), Packet: p,
					}, j)
					if err != nil {
						t.Error(err)
						return
					}
					socket.receive(from, sealed)
					masked := dataPacket(200)
					key.Mask(masked)
					socket.receive(from, masked)
					socket.receive(from, make([]byte, 100))
				}
				socket.flush()
			}
		})
	}
	traffic.Wait()
	close(stop)
	background.Wait()

	if n := wrong.Load(); n != 0 {
		t.Errorf("%d packets were changed or left undisguised", n)
	}
	if n := forbidden.Load(); n != 0 {
		t.Errorf("%d recv_errors were not held back", n)
	}
	const received = sockets * rounds * batch
	if n := arrived.Load(); n != 2*received {
		t.Errorf("%d packets arrived, want %d", n, 2*received)
	}
	counters := tr.Status().Counters
	for name, want := range map[string]int64{
		"bok.rx.opened": received, "bok.rx.unmasked": received, "bok.drop.foreign": received,
		"bok.nonces": received, "bok.drop.time": 0, "bok.drop.destination": 0, "bok.drop.replayed": 0,
		"bok.tx.masked": sockets * senders * rounds * 3,
	} {
		if counters[name] != want {
			t.Errorf("%s is %d, want %d", name, counters[name], want)
		}
	}
	if got := counters["bok.tx.masked"] + counters["bok.tx.sealed"] + counters["bok.tx.decoys"]; got != sent.Load() {
		t.Errorf("%d packets counted as sent, but %d left", got, sent.Load())
	}
	// Answers are allowed with the first two settings only, which are in force about
	// two thirds of the time.
	if answers.Load() == 0 {
		t.Error("no recv_error left at all")
	}
	if len(tr.guard.notes) != 0 {
		t.Errorf("%d notes left", len(tr.guard.notes))
	}
}

// Copies of one packet arrive on all sockets at the same time.
func TestConcurrentReplay(t *testing.T) {
	key := testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}))
	var arrived atomic.Int64
	var sockets []*testSocket
	for range 8 {
		s := newTestSocket()
		e.tr.Wrap(s).ListenOut(func(netip.AddrPort, []byte) { arrived.Add(1) }, func() {})
		sockets = append(sockets, s)
	}
	const packets = 500
	for range packets {
		d := e.sealPacket(key, testPacket(), peer)
		var wg sync.WaitGroup
		for _, s := range sockets {
			wg.Go(func() { s.receive(peer, bytes.Clone(d)) })
		}
		wg.Wait()
	}
	if n := arrived.Load(); n != packets {
		t.Errorf("%d packets arrived, want %d", n, packets)
	}
}
