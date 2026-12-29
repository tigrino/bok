package codec

import (
	"bytes"
	"testing"
)

// Random input practically never has a valid header or tag. The targets therefore use
// the input as a datagram, and also as plaintext that is encrypted correctly.

func FuzzUnmask(f *testing.F) {
	for _, v := range []string{vectorDataPlain, vectorDataMasked, vectorRelayedPlain, vectorRelayedMasked} {
		f.Add(fromHex(f, v))
	}
	f.Add([]byte{})
	f.Add(relayedPacket(63))
	f.Add(relayedPacket(HeaderLen + scratchBody + 1))
	k := vectorKey(f)
	block := aesBlock(f, vectorOuterKey)

	f.Fuzz(func(t *testing.T, input []byte) {
		b := bytes.Clone(input)
		if k.Unmask(b) && !k.Mask(b) {
			t.Fatal("Unmask returns a packet that Mask refuses")
		}
		if !bytes.Equal(b, input) {
			t.Fatal("datagram is not restored")
		}

		if k.Mask(b) && !k.Unmask(b) {
			t.Fatal("Mask returns a datagram that Unmask refuses")
		}
		if !bytes.Equal(b, input) {
			t.Fatal("packet is not restored")
		}

		// A correct header in front of a body that was not masked.
		if len(b) >= HeaderLen {
			block.Encrypt(b, b[:HeaderLen])
			datagram := bytes.Clone(b)
			if k.Unmask(b) && !k.Mask(b) {
				t.Fatal("Unmask returns a packet that Mask refuses")
			}
			if !bytes.Equal(b, datagram) {
				t.Fatal("datagram with a correct header is not restored")
			}
		}
	})
}

func FuzzOpen(f *testing.F) {
	f.Add(fromHex(f, vectorPacketDatagram))
	f.Add(fromHex(f, vectorDecoyDatagram))
	f.Add([]byte{})
	f.Add(append([]byte{1, 0, 0, 16, 0, 0, 0, 1, 0, 0, 0, 2}, pattern(20)...))
	f.Add([]byte{2, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0})
	f.Add([]byte{1, 0, 0xff, 0xff, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0})
	k := vectorKey(f)
	aead, nonce := sealCipher(f), testNonce()

	f.Fuzz(func(t *testing.T, input []byte) {
		for _, datagram := range [][]byte{
			bytes.Clone(input),
			aead.Seal(bytes.Clone(nonce[:]), nonce[:], input, nil),
		} {
			before := bytes.Clone(datagram)
			e, ok := k.Open(nil, datagram)
			if !bytes.Equal(datagram, before) {
				t.Fatal("Open has changed the datagram")
			}
			if !ok {
				continue
			}
			valid := e.Kind == KindPacket && len(e.Packet) >= HeaderLen ||
				e.Kind == KindDecoy && len(e.Packet) == 0
			if !valid || cap(e.Packet) != len(e.Packet) {
				t.Fatalf("Open returns %+v", e)
			}
			if len(datagram) > maxUDPPayload {
				continue
			}
			again, err := k.Seal(nil, nonce, e, len(datagram)-Overhead-len(e.Packet))
			if err != nil || len(again) != len(datagram) {
				t.Fatalf("Seal returns %d bytes, %v", len(again), err)
			}
			if got, ok := k.Open(nil, again); !ok || !equalEnvelope(got, e) {
				t.Fatalf("second Open returns %+v, %v, want %+v", got, ok, e)
			}
		}
	})
}

func FuzzDecodeKey(f *testing.F) {
	f.Add(vectorText)
	f.Add("")
	f.Add("bok1:")
	f.Add(vectorText[:48] + "\n")
	f.Add(vectorText[:47] + "/=")
	f.Fuzz(func(t *testing.T, text string) {
		secret, err := DecodeKey(text)
		if err != nil {
			if err != ErrKeyFormat || secret != [KeyLen]byte{} {
				t.Fatalf("%q: %x, %v", text, secret, err)
			}
			return
		}
		if got := EncodeKey(secret); got != text {
			t.Fatalf("%q is accepted as another form of %q", text, got)
		}
	})
}
