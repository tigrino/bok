package transport

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/tigrino/bok/internal/codec"
)

// How FuzzReceive builds a datagram from its input.
const (
	fuzzRaw     = iota // as it is
	fuzzMasked         // as tunnel data, so that the header is correct
	fuzzSealed         // as the packet in a correct envelope
	fuzzPlain          // as the plaintext of a correct seal, so that the envelope is arbitrary
	fuzzChanged        // sealed, with one bit changed afterwards
	fuzzForms
)

// FuzzReceive runs one datagram through the complete receive path, twice. It checks
// that every datagram is counted exactly once, that Nebula only gets what the counters
// say, and that an answer leaves only if all conditions are met.
func FuzzReceive(f *testing.F) {
	f.Add(uint8(fuzzRaw), []byte{}, int32(0), uint8(0), uint8(0))
	f.Add(uint8(fuzzRaw), dataPacket(100), int32(0), uint8(0), uint8(0))
	f.Add(uint8(fuzzMasked), dataPacket(100), int32(0), uint8(1), uint8(0))
	f.Add(uint8(fuzzMasked), relayed(dataPacket(100)), int32(0), uint8(0), uint8(0))
	f.Add(uint8(fuzzMasked), relayed(handshake1()), int32(0), uint8(0), uint8(0))
	f.Add(uint8(fuzzSealed), handshake1(), int32(0), uint8(0), uint8(10))
	f.Add(uint8(fuzzSealed), testPacket(), int32(-121), uint8(1), uint8(0))
	f.Add(uint8(fuzzSealed), testPacket(), int32(120), uint8(4), uint8(0))
	f.Add(uint8(fuzzSealed), recvError(3), int32(0), uint8(2), uint8(255))
	f.Add(uint8(fuzzSealed), []byte{1}, int32(0), uint8(0), uint8(0))
	f.Add(uint8(fuzzPlain), append([]byte{1, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0}, testPacket()...), int32(0), uint8(0), uint8(0))
	f.Add(uint8(fuzzPlain), []byte{2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, int32(0), uint8(0), uint8(0))
	f.Add(uint8(fuzzChanged), testPacket(), int32(0), uint8(0), uint8(40))

	keys := []*codec.Key{testKey(f, 0), testKey(f, 1)}
	settings := testSettings(keys, ownRoutable, ownPrivate)

	f.Fuzz(func(t *testing.T, form uint8, data []byte, age int32, flags, extra uint8) {
		if len(data) > codec.MaxPacket-256 {
			return
		}
		e := newEnv(t, settings)
		keyNumber := int(flags & 1)
		key := keys[keyNumber]
		to := [4]netip.AddrPort{ownRoutable, ownPrivate, otherPeer, {}}[flags>>1&3]
		stamp := uint32(e.clock.Now().Unix() - int64(age))
		inTime := age >= -120 && age <= 120

		datagram := bytes.Clone(data)
		want := "" // the only counter that may increase, if it is known
		switch form % fuzzForms {
		case fuzzMasked:
			if key.Mask(datagram) {
				want = "bok.rx.unmasked"
			}
		case fuzzSealed, fuzzChanged:
			datagram = e.seal(key, codec.Envelope{
				Kind: codec.KindPacket, Time: stamp, Dest: codec.DestHash(to), Packet: data,
			}, int(extra))
			switch {
			case form%fuzzForms == fuzzChanged:
				datagram[int(extra)*len(datagram)/256] ^= 1 << (flags >> 5)
				want = "bok.drop.foreign"
			case len(data) < codec.HeaderLen:
				want = "bok.drop.foreign"
			case !inTime:
				want = "bok.drop.time"
			case to != ownRoutable && to != ownPrivate:
				want = "bok.drop.destination"
			default:
				want = "bok.rx.opened"
			}
		case fuzzPlain:
			plain := make([]byte, max(12, len(data)))
			copy(plain, data)
			binary.BigEndian.PutUint32(plain[4:], stamp)
			datagram = sealRaw(t, testSecret(byte(keyNumber)), e.nonces.Nonce(), plain)
		}

		answered := 0
		e.onDeliver = func(d delivered) {
			if len(d.packet) < codec.HeaderLen {
				t.Fatalf("Nebula got %d bytes", len(d.packet))
			}
			index := packetIndex(d.packet)
			e.conn.WriteTo(recvError(index+1), peer)
			e.conn.WriteTo(recvError(index), otherPeer)
			if len(e.socket.take()) != 0 {
				t.Fatal("answer to the wrong address or index")
			}
			e.conn.WriteTo(recvError(index), peer)
			answered += len(e.socket.take())
		}

		receive := func() string {
			before := e.tr.Status()
			e.got, answered = nil, 0
			e.socket.receive(peer, bytes.Clone(datagram))
			after := e.tr.Status()

			counted, total := "", int64(0)
			for _, name := range []string{
				"bok.rx.unmasked", "bok.rx.opened", "bok.rx.decoys", "bok.drop.foreign",
				"bok.drop.time", "bok.drop.destination", "bok.drop.replayed",
			} {
				if n := after.Counters[name] - before.Counters[name]; n != 0 {
					counted, total = name, total+n
				}
			}
			if total != 1 {
				t.Fatalf("one datagram was counted %d times", total)
			}
			if passed := counted == "bok.rx.unmasked" || counted == "bok.rx.opened"; passed != (len(e.got) == 1) {
				t.Fatalf("%s, but Nebula got %d packets", counted, len(e.got))
			}
			var forKeys int64
			for i := range after.Keys {
				forKeys += after.Keys[i].Received - before.Keys[i].Received
			}
			if (forKeys == 1) != (counted[:7] == "bok.rx.") || forKeys > 1 {
				t.Fatalf("%s, but counted %d times for the keys", counted, forKeys)
			}
			if answered != 0 && counted != "bok.rx.opened" {
				t.Fatalf("%s, but a recv_error left", counted)
			}
			if len(e.socket.take()) != 0 {
				t.Fatal("Bok sent something on its own")
			}
			return counted
		}

		first := receive()
		if want != "" && first != want {
			t.Fatalf("counted as %s, want %s", first, want)
		}
		if first == "bok.rx.opened" {
			got := e.got[0].packet
			if cap(got) != len(got) {
				t.Fatal("the packet has spare capacity")
			}
			if form%fuzzForms == fuzzSealed && (!bytes.Equal(got, data) || (answered == 1) != (to == ownRoutable)) {
				t.Fatalf("wrong packet, or %d answers for a packet to %v", answered, to)
			}
		}
		if form%fuzzForms == fuzzMasked && first == "bok.rx.unmasked" && !bytes.Equal(e.got[0].packet, data) {
			t.Fatal("wrong packet")
		}

		second := receive()
		if first == "bok.rx.opened" {
			first = "bok.drop.replayed"
		}
		if second != first {
			t.Fatalf("the copy was counted as %s, want %s", second, first)
		}
		e.socket.flush()
	})
}
