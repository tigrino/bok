package codec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// The vectors come from section 2.7 of doc/DESIGN.md. They were computed with a program
// that shares no code with this package.
const (
	vectorText        = "bok1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	vectorOuterKey    = "21a87130091183e90017a0103cb22ebf4f9b76b061c072696e1b137843c20ea2"
	vectorInnerKey    = "e223b0f237526c47c396bb524ca6e210d5a84fcf23ffb7640d4b5c1c5891d7af"
	vectorSealKey     = "cf8cd282c1022bd7c32b5d2fd97ea205fc1570fbe381f524a6c83b4f2821b64c"
	vectorFingerprint = "cc00c3b29479"

	vectorDataPlain = `
		11000000010203040000000000000005
		404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f`
	vectorDataMasked = `
		4d7c9c26bf7accf04519079c8154d4b0
		404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f`

	vectorRelayedPlain = `
		110100000a0b0c0d0102030405060708
		11000000010203040000000000000005
		404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
		e0e1e2e3e4e5e6e7e8e9eaebecedeeef`
	vectorRelayedMasked = `
		c9b55ba6cc5ff2a93c78165d82a0b60d
		aa3e4982319c83eb9d9e2895da14d71f
		bcc0c202329815e5d3ab8fd159e49f96223389f419bd5fbd2224b790a06116fb
		e3f77f3d1001333d0df4882b183d543d`

	vectorTime = 1767225600

	vectorPacketNonce    = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7"
	vectorPacket         = "100000000000000000000000000000018081828384858687"
	vectorPacketPadding  = 9
	vectorPacketDatagram = `
		a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7
		5295bcce88a74afa07feb84e3136385a589329459afda281851eee470653302f
		410227726c99ac067785220f16bd18470dc2902f0c399f6a50553a0a3f`

	vectorDecoyNonce    = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7"
	vectorDecoyPadding  = 12
	vectorDecoyDatagram = `
		c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7
		334b9385168781c3d9dfd962d0d5a0116757d5a5cb6383b7
		a6cdf8f82bef856dd755c8dc29a6ef2d`
)

func fromHex(tb testing.TB, s string) []byte {
	tb.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func vectorSecret() (secret [KeyLen]byte) {
	for i := range secret {
		secret[i] = byte(i)
	}
	return secret
}

func derive(tb testing.TB, secret [KeyLen]byte) *Key {
	tb.Helper()
	k, err := Derive(secret)
	if err != nil {
		tb.Fatal(err)
	}
	return k
}

func vectorKey(tb testing.TB) *Key {
	tb.Helper()
	return derive(tb, vectorSecret())
}

func otherKey(tb testing.TB) *Key {
	tb.Helper()
	secret := vectorSecret()
	secret[KeyLen-1] ^= 1
	return derive(tb, secret)
}

func aesBlock(tb testing.TB, hexKey string) cipher.Block {
	tb.Helper()
	b, err := aes.NewCipher(fromHex(tb, hexKey))
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func sealCipher(tb testing.TB) cipher.AEAD {
	tb.Helper()
	a, err := chacha20poly1305.NewX(fromHex(tb, vectorSealKey))
	if err != nil {
		tb.Fatal(err)
	}
	return a
}

func TestVectorKey(t *testing.T) {
	if got := EncodeKey(vectorSecret()); got != vectorText {
		t.Errorf("EncodeKey = %q, want %q", got, vectorText)
	}
	secret, err := DecodeKey(vectorText)
	if err != nil || secret != vectorSecret() {
		t.Errorf("DecodeKey = %x, %v", secret, err)
	}

	k := vectorKey(t)
	if got := k.Fingerprint(); got != vectorFingerprint {
		t.Errorf("fingerprint %s, want %s", got, vectorFingerprint)
	}

	// The key does not reveal the derived values, so compare what they produce.
	block := bytes.Repeat([]byte{0x5a}, aes.BlockSize)
	got, want := make([]byte, aes.BlockSize), make([]byte, aes.BlockSize)
	k.ciphers().outer.Encrypt(got, block)
	aesBlock(t, vectorOuterKey).Encrypt(want, block)
	if !bytes.Equal(got, want) {
		t.Error("K_outer differs")
	}
	inner, err := cipher.NewGCM(aesBlock(t, vectorInnerKey))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.ciphers().inner.Seal(nil, block[:12], block, nil), inner.Seal(nil, block[:12], block, nil)) {
		t.Error("K_inner differs")
	}
	nonce := make([]byte, NonceLen)
	if !bytes.Equal(k.ciphers().sealed.Seal(nil, nonce, block, nil), sealCipher(t).Seal(nil, nonce, block, nil)) {
		t.Error("K_seal differs")
	}
}

func TestVectorMasked(t *testing.T) {
	k := vectorKey(t)
	for _, v := range []struct{ name, plain, masked string }{
		{"data", vectorDataPlain, vectorDataMasked},
		{"relayed", vectorRelayedPlain, vectorRelayedMasked},
	} {
		t.Run(v.name, func(t *testing.T) {
			plain, masked := fromHex(t, v.plain), fromHex(t, v.masked)
			b := bytes.Clone(plain)
			if !k.Mask(b) || !bytes.Equal(b, masked) {
				t.Errorf("Mask gives %x, want %x", b, masked)
			}
			b = bytes.Clone(masked)
			if !k.Unmask(b) || !bytes.Equal(b, plain) {
				t.Errorf("Unmask gives %x, want %x", b, plain)
			}
		})
	}
}

func TestVectorSealed(t *testing.T) {
	k := vectorKey(t)
	for _, v := range []struct {
		name            string
		nonce, datagram string
		dest            string
		kind            Kind
		packet          string
		padding         int
	}{
		{"packet", vectorPacketNonce, vectorPacketDatagram, "203.0.113.10:23817", KindPacket, vectorPacket, vectorPacketPadding},
		{"decoy", vectorDecoyNonce, vectorDecoyDatagram, "[2001:db8::10]:23817", KindDecoy, "", vectorDecoyPadding},
	} {
		t.Run(v.name, func(t *testing.T) {
			want := fromHex(t, v.datagram)
			e := Envelope{v.kind, vectorTime, DestHash(netip.MustParseAddrPort(v.dest)), fromHex(t, v.packet)}
			got, err := k.Seal(nil, [NonceLen]byte(fromHex(t, v.nonce)), e, v.padding)
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("Seal gives %x, %v, want %x", got, err, want)
			}
			opened, ok := k.Open(nil, want)
			if !ok || !equalEnvelope(opened, e) {
				t.Errorf("Open gives %+v, %v, want %+v", opened, ok, e)
			}
		})
	}
}

func TestVectorDestination(t *testing.T) {
	for _, v := range []struct {
		addr string
		want uint32
	}{
		{"203.0.113.10:23817", 0xfe69ae0c},
		{"[::ffff:203.0.113.10]:23817", 0xfe69ae0c},
		{"[64:ff9b::cb00:710a]:23817", 0xfe69ae0c},
		{"203.0.113.10:1", 0xfa0a4320},
		{"[2001:db8::10]:23817", 0x9c8b8a6f},
	} {
		if got := DestHash(netip.MustParseAddrPort(v.addr)); got != v.want {
			t.Errorf("%s: %08x, want %08x", v.addr, got, v.want)
		}
	}
}

func equalEnvelope(a, b Envelope) bool {
	return a.Kind == b.Kind && a.Time == b.Time && a.Dest == b.Dest && bytes.Equal(a.Packet, b.Packet)
}
