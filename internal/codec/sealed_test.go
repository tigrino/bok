package codec

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"testing"
)

func testNonce() (nonce [NonceLen]byte) {
	copy(nonce[:], pattern(NonceLen))
	return nonce
}

func mustSeal(tb testing.TB, k *Key, e Envelope, padding int) []byte {
	tb.Helper()
	datagram, err := k.Seal(nil, testNonce(), e, padding)
	if err != nil {
		tb.Fatal(err)
	}
	return datagram
}

func TestConstants(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want int
	}{
		{"KeyLen", KeyLen, 32},
		{"NonceLen", NonceLen, 24},
		{"Overhead", Overhead, 52},
		{"HeaderLen", HeaderLen, 16},
		{"MaxPacket", MaxPacket, 65455},
	} {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
}

func TestSealRoundTrip(t *testing.T) {
	k := vectorKey(t)
	lengths := []int{300, 1231, 1232, 1233, 9000, MaxPacket - 1, MaxPacket}
	for n := HeaderLen; n <= 130; n++ {
		lengths = append(lengths, n)
	}
	for _, n := range lengths {
		for _, padding := range []int{-1, 0, 1, 15, 16, 17, 400} {
			e := Envelope{KindPacket, 0x01020304, 0xa1b2c3d4, pattern(n)}
			datagram, err := k.Seal(nil, testNonce(), e, padding)
			size := Overhead + n + max(padding, 0)
			if size > 65507 {
				if !errors.Is(err, ErrTooLarge) {
					t.Errorf("%d bytes, padding %d: error %v", n, padding, err)
				}
				continue
			}
			if err != nil || len(datagram) != size {
				t.Fatalf("%d bytes, padding %d: %d bytes, %v", n, padding, len(datagram), err)
			}
			if !bytes.Equal(e.Packet, pattern(n)) {
				t.Fatalf("%d bytes: Seal has changed the packet", n)
			}
			got, ok := k.Open(nil, datagram)
			if !ok || !equalEnvelope(got, e) {
				t.Fatalf("%d bytes, padding %d: Open does not return the packet", n, padding)
			}
		}
	}
	for _, padding := range []int{0, 1, 1180, 65455} {
		e := Envelope{Kind: KindDecoy, Time: 1, Dest: 2}
		got, ok := k.Open(nil, mustSeal(t, k, e, padding))
		if !ok || !equalEnvelope(got, e) {
			t.Errorf("decoy with padding %d: %+v, %v", padding, got, ok)
		}
	}
}

func TestSealTooLarge(t *testing.T) {
	k := vectorKey(t)
	for _, c := range []struct{ packet, padding int }{
		{MaxPacket + 1, 0},
		{MaxPacket + 1, -1},
		{MaxPacket, 1},
		{HeaderLen, MaxPacket - HeaderLen + 1},
		{HeaderLen, math.MaxInt},
		{0, MaxPacket + 1},
		{1 << 17, 0},
	} {
		got, err := k.Seal(nil, testNonce(), Envelope{Kind: KindPacket, Packet: make([]byte, c.packet)}, c.padding)
		if !errors.Is(err, ErrTooLarge) || got != nil {
			t.Errorf("%d bytes, padding %d: %d bytes, %v", c.packet, c.padding, len(got), err)
		}
	}
}

func TestSealLayout(t *testing.T) {
	k := vectorKey(t)
	nonce := testNonce()
	packet := pattern(300)
	const padding = 50
	size := Overhead + len(packet) + padding

	// Old content of the buffer must not get into the datagram.
	dst := bytes.Repeat([]byte{0xff}, size)
	e := Envelope{KindPacket, 0x01020304, 0xa1b2c3d4, packet}
	datagram, err := k.Seal(dst[:7], nonce, e, padding)
	if err != nil {
		t.Fatal(err)
	}
	if &datagram[0] != &dst[0] {
		t.Error("Seal does not use a buffer that is large enough")
	}

	want := []byte{1, 0, 1, 44, 1, 2, 3, 4, 0xa1, 0xb2, 0xc3, 0xd4}
	want = append(append(want, packet...), make([]byte, padding)...)
	plain, err := sealCipher(t).Open(nil, datagram[:NonceLen], datagram[NonceLen:], nil)
	if err != nil || !bytes.Equal(plain, want) || !bytes.Equal(datagram[:NonceLen], nonce[:]) {
		t.Errorf("nonce %x, plaintext %x, %v", datagram[:NonceLen], plain, err)
	}

	small := bytes.Repeat([]byte{0xff}, size-1)
	other, err := k.Seal(small, nonce, e, padding)
	if err != nil || !bytes.Equal(other, datagram) {
		t.Errorf("a small buffer changes the result: %x, %v", other, err)
	}
}

func TestOpenBuffer(t *testing.T) {
	k := vectorKey(t)
	e := Envelope{KindPacket, 1, 2, pattern(300)}
	datagram := mustSeal(t, k, e, 100)

	exact := make([]byte, 0, len(datagram)-40)
	got, ok := k.Open(exact, datagram)
	if !ok || !equalEnvelope(got, e) {
		t.Fatal("Open fails with the exact capacity")
	}
	if &got.Packet[0] != &exact[:cap(exact)][envelopeLen] {
		t.Error("Open does not use a buffer that is large enough")
	}
	if cap(got.Packet) != len(got.Packet) {
		t.Errorf("packet has length %d and capacity %d", len(got.Packet), cap(got.Packet))
	}
	if got, ok := k.Open(make([]byte, 0, cap(exact)-1), datagram); !ok || !equalEnvelope(got, e) {
		t.Error("Open fails with a small buffer")
	}
	decoy, ok := k.Open(exact, mustSeal(t, k, Envelope{Kind: KindDecoy}, 10))
	if !ok || cap(decoy.Packet) != 0 {
		t.Errorf("decoy: %v, packet with capacity %d", ok, cap(decoy.Packet))
	}
}

// expectForeign checks that Open refuses the datagram and leaves it unchanged.
func expectForeign(t *testing.T, k *Key, datagram []byte, what string) {
	t.Helper()
	before := bytes.Clone(datagram)
	if _, ok := k.Open(nil, datagram); ok {
		t.Errorf("%s: accepted", what)
	}
	if !bytes.Equal(datagram, before) {
		t.Errorf("%s: the datagram has changed", what)
	}
}

func TestOpenForeign(t *testing.T) {
	k := vectorKey(t)
	datagram := mustSeal(t, k, Envelope{KindPacket, 1, 2, pattern(40)}, 20)

	for bit := range 8 * len(datagram) {
		b := bytes.Clone(datagram)
		b[bit/8] ^= 1 << (bit % 8)
		expectForeign(t, k, b, fmt.Sprintf("bit %d", bit))
	}
	for n := range datagram {
		expectForeign(t, k, datagram[:n], fmt.Sprintf("first %d bytes", n))
	}
	expectForeign(t, k, append(bytes.Clone(datagram), 0), "additional byte")
	expectForeign(t, otherKey(t), datagram, "another key")
}

func TestOpenMalformed(t *testing.T) {
	k, aead, nonce := vectorKey(t), sealCipher(t), testNonce()
	seal := func(plain []byte) []byte {
		return aead.Seal(bytes.Clone(nonce[:]), nonce[:], plain, nil)
	}
	for _, c := range []struct {
		name           string
		kind, reserved byte
		length, room   int // the announced length, and the bytes that follow
		ok             bool
	}{
		{"packet", 1, 0, 16, 16, true},
		{"packet with padding", 1, 0, 16, 40, true},
		{"decoy", 2, 0, 0, 0, true},
		{"decoy with padding", 2, 0, 0, 40, true},
		{"reserved", 1, 1, 16, 16, false},
		{"reserved, highest bit", 1, 0x80, 16, 16, false},
		{"reserved in a decoy", 2, 1, 0, 0, false},
		{"kind 0", 0, 0, 16, 16, false},
		{"kind 0, empty", 0, 0, 0, 0, false},
		{"kind 3", 3, 0, 16, 16, false},
		{"kind 255", 255, 0, 16, 16, false},
		{"length one too large", 1, 0, 17, 16, false},
		{"length without content", 1, 0, 16, 0, false},
		{"largest length", 1, 0, 65535, 100, false},
		{"empty packet", 1, 0, 0, 0, false},
		{"short packet", 1, 0, 15, 40, false},
		{"decoy with content", 2, 0, 1, 40, false},
		{"decoy with a packet", 2, 0, 16, 16, false},
	} {
		plain := make([]byte, envelopeLen, envelopeLen+c.room)
		plain[0], plain[1] = c.kind, c.reserved
		binary.BigEndian.PutUint16(plain[2:], uint16(c.length))
		// The padding is not zero here, which the receiver ignores.
		plain = append(plain, pattern(c.room)...)
		got, ok := k.Open(nil, seal(plain))
		if ok != c.ok {
			t.Errorf("%s: %v, want %v", c.name, ok, c.ok)
		}
		if ok && !bytes.Equal(got.Packet, pattern(c.length)) {
			t.Errorf("%s: packet %x", c.name, got.Packet)
		}
	}
	for n := range envelopeLen {
		expectForeign(t, k, seal(make([]byte, n)), fmt.Sprintf("envelope of %d bytes", n))
	}
}

func TestMaxPadding(t *testing.T) {
	for _, c := range []struct{ packet, datagram, padding, want int }{
		{300, 1232, 400, 400},
		{780, 1232, 400, 400},
		{781, 1232, 400, 399},
		{1179, 1232, 400, 1},
		{1180, 1232, 400, 0},
		{1181, 1232, 400, 0},
		{9000, 1232, 400, 0},
		{300, 1232, 0, 0},
		{0, 1232, 2000, 1180},
	} {
		if got := MaxPadding(c.packet, c.datagram, c.padding); got != c.want {
			t.Errorf("MaxPadding(%d, %d, %d) = %d, want %d", c.packet, c.datagram, c.padding, got, c.want)
		}
	}
}
