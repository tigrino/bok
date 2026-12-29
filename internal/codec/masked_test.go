package codec

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"testing"
)

// scratchBody is the largest body that fits into a new scratch buffer.
const scratchBody = 2048 - gcmNonceLen - gcmTagLen

// pattern returns n bytes that differ from their neighbours.
func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i>>8)
	}
	return b
}

func dataPacket(n int) []byte {
	b := pattern(n)
	binary.BigEndian.PutUint32(b, wordData)
	return b
}

func relayedPacket(n int) []byte {
	b := pattern(n)
	binary.BigEndian.PutUint32(b, wordRelayed)
	binary.BigEndian.PutUint32(b[HeaderLen:], wordData)
	return b
}

// expectUnmasked checks that Unmask refuses the datagram and leaves it unchanged.
func expectUnmasked(t *testing.T, k *Key, datagram []byte, what string) {
	t.Helper()
	before := bytes.Clone(datagram)
	if k.Unmask(datagram) {
		t.Errorf("%s: accepted", what)
	} else if !bytes.Equal(datagram, before) {
		t.Errorf("%s: refused, but the datagram has changed", what)
	}
}

func TestMaskRoundTrip(t *testing.T) {
	k := vectorKey(t)
	var lengths []int
	for n := HeaderLen + 4; n <= 130; n++ {
		lengths = append(lengths, n)
	}
	for _, n := range []int{scratchBody, HeaderLen + scratchBody, 9000, maxUDPPayload} {
		lengths = append(lengths, n-1, n, n+1)
	}
	for _, n := range lengths {
		for _, c := range []struct {
			name  string
			plain []byte
			min   int
		}{
			{"data", dataPacket(n), 32},
			{"relayed", relayedPacket(n), 64},
		} {
			b := bytes.Clone(c.plain)
			masked := k.Mask(b)
			if masked != (n >= c.min) {
				t.Fatalf("%s, %d bytes: Mask = %v", c.name, n, masked)
			}
			if !masked {
				if !bytes.Equal(b, c.plain) {
					t.Fatalf("%s, %d bytes: refused, but the packet has changed", c.name, n)
				}
				continue
			}
			if bytes.Equal(b[:HeaderLen], c.plain[:HeaderLen]) {
				t.Fatalf("%s, %d bytes: header is not masked", c.name, n)
			}
			if !k.Unmask(b) || !bytes.Equal(b, c.plain) {
				t.Fatalf("%s, %d bytes: Unmask does not restore the packet", c.name, n)
			}
		}
	}
}

// Every packet type other than the two patterns must be left for Seal, even if it
// differs in a single bit.
func TestMaskOtherPackets(t *testing.T) {
	k := vectorKey(t)
	check := func(packet []byte, what string) {
		t.Helper()
		before := bytes.Clone(packet)
		if k.Mask(packet) || !bytes.Equal(packet, before) {
			t.Errorf("%s: masked or changed", what)
		}
	}
	for bit := range 32 {
		p := relayedPacket(100)
		binary.BigEndian.PutUint32(p[HeaderLen:], wordData^1<<bit)
		check(p, fmt.Sprintf("relayed, inner bit %d", bit))

		for _, word := range []uint32{wordData ^ 1<<bit, wordRelayed ^ 1<<bit} {
			if word == wordData || word == wordRelayed {
				continue
			}
			p := relayedPacket(100)
			binary.BigEndian.PutUint32(p, word)
			check(p, fmt.Sprintf("first word %08x", word))
		}
	}
	nested := relayedPacket(100)
	binary.BigEndian.PutUint32(nested[HeaderLen:], wordRelayed)
	check(nested, "relayed packet in a relayed packet")
	check(nil, "empty")
	check([]byte{1}, "punch")
}

// xorCTR encrypts the body of a datagram whose header is already masked, with the
// standard counter mode.
func xorCTR(inner cipher.Block, datagram []byte) {
	counter := append(bytes.Clone(datagram[:12]), 0, 0, 0, 2)
	body := datagram[HeaderLen:]
	cipher.NewCTR(inner, counter).XORKeyStream(body, body)
}

func TestBodyEqualsCTR(t *testing.T) {
	k := vectorKey(t)
	block := aesBlock(t, vectorInnerKey)
	for n := 48; n <= 9000; n++ {
		plain := relayedPacket(HeaderLen + n)
		masked := bytes.Clone(plain)
		if !k.Mask(masked) {
			t.Fatalf("body of %d bytes: not masked", n)
		}
		want := append(bytes.Clone(masked[:HeaderLen]), plain[HeaderLen:]...)
		xorCTR(block, want)
		if !bytes.Equal(masked, want) {
			t.Fatalf("body of %d bytes differs from counter mode", n)
		}
	}
}

func TestUnmaskChangedBits(t *testing.T) {
	k := vectorKey(t)
	for _, c := range []struct {
		name  string
		plain []byte
		bits  int
	}{
		{"data", dataPacket(100), 8 * HeaderLen},
		{"relayed", relayedPacket(100), 8*HeaderLen + 32},
	} {
		masked := bytes.Clone(c.plain)
		k.Mask(masked)
		for bit := range c.bits {
			b := bytes.Clone(masked)
			b[bit/8] ^= 0x80 >> (bit % 8)
			expectUnmasked(t, k, b, fmt.Sprintf("%s, bit %d", c.name, bit))
		}
	}
}

func TestUnmaskForeign(t *testing.T) {
	k, other := vectorKey(t), otherKey(t)

	data, relayed := dataPacket(100), relayedPacket(100)
	other.Mask(data)
	other.Mask(relayed)
	expectUnmasked(t, k, data, "data with another key")
	expectUnmasked(t, k, relayed, "relayed data with another key")

	for n := range 130 {
		expectUnmasked(t, k, pattern(n), fmt.Sprintf("%d foreign bytes", n))
	}

	// Correctly encrypted datagrams that are too short. Mask never creates them.
	outer, inner := aesBlock(t, vectorOuterKey), aesBlock(t, vectorInnerKey)
	for n := HeaderLen; n < 32; n++ {
		b := dataPacket(n)
		outer.Encrypt(b, b[:HeaderLen])
		expectUnmasked(t, k, b, fmt.Sprintf("data of %d bytes", n))
	}
	for n := HeaderLen + 4; n < 64; n++ {
		b := relayedPacket(n)
		outer.Encrypt(b, b[:HeaderLen])
		xorCTR(inner, b)
		expectUnmasked(t, k, b, fmt.Sprintf("relayed data of %d bytes", n))
	}
}

// AllocsPerRun rounds down. That hides the few allocations after a garbage collection
// or with the race detector, both of which empty the pool, but not one in every call.
func TestMaskDoesNotAllocate(t *testing.T) {
	k, other := vectorKey(t), otherKey(t)
	check := func(what string, f func()) {
		t.Helper()
		if n := testing.AllocsPerRun(1000, f); n != 0 {
			t.Errorf("%s: %v allocations", what, n)
		}
	}
	packets := map[string][]byte{
		"data 32":   dataPacket(32),
		"data 1400": dataPacket(1400),
	}
	for _, n := range []int{
		64, 1364,
		scratchBody, scratchBody + 1,
		HeaderLen + scratchBody, HeaderLen + scratchBody + 1,
		9000, maxUDPPayload,
	} {
		packets[fmt.Sprintf("relayed %d", n)] = relayedPacket(n)
	}
	for name, plain := range packets {
		masked := bytes.Clone(plain)
		k.Mask(masked)
		b := make([]byte, len(plain))
		check("Mask "+name, func() {
			copy(b, plain)
			if !k.Mask(b) {
				t.Fatal("not masked")
			}
		})
		check("Unmask "+name, func() {
			copy(b, masked)
			if !k.Unmask(b) {
				t.Fatal("not unmasked")
			}
		})
		check("Unmask with another key "+name, func() {
			if other.Unmask(masked) {
				t.Fatal("unmasked with another key")
			}
		})
	}

	// The header is correct and the body is not, so the body is decrypted in vain.
	b := relayedPacket(1364)
	k.Mask(b)
	b[HeaderLen] ^= 1
	check("Unmask of a wrong body", func() {
		if k.Unmask(b) {
			t.Fatal("wrong body accepted")
		}
	})
}
