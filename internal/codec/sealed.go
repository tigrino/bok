package codec

import (
	"encoding/binary"
	"errors"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// NonceLen is the length of the nonce at the start of a sealed datagram.
	NonceLen = chacha20poly1305.NonceSizeX
	// Overhead is the difference between a sealed datagram without padding and the
	// packet in it: nonce 24, envelope 12, tag 16.
	Overhead = NonceLen + envelopeLen + tagLen
	// MaxPacket is the length of the largest packet that Seal accepts.
	MaxPacket = maxUDPPayload - Overhead

	envelopeLen   = 12
	tagLen        = chacha20poly1305.Overhead
	maxUDPPayload = math.MaxUint16 - 20 - 8 // over IPv4
)

// Kind tells what a sealed datagram contains.
type Kind byte

const (
	// KindPacket marks a datagram with a Nebula packet.
	KindPacket Kind = 1
	// KindDecoy marks a datagram that the receiver drops.
	KindDecoy Kind = 2
)

// Envelope is the content of a sealed datagram.
type Envelope struct {
	Kind   Kind
	Time   uint32 // Unix time in seconds
	Dest   uint32 // DestHash of the address the datagram is sent to
	Packet []byte // Nebula packet, at least HeaderLen bytes. Empty for decoys
}

// ErrTooLarge is returned by Seal if the result would not fit into a UDP datagram.
var ErrTooLarge = errors.New("packet too large to seal")

// Seal builds a datagram from the envelope and the given number of padding bytes. It
// writes the datagram to dst[:0] and returns it, and allocates if the capacity of dst is
// too small. dst and e.Packet must not overlap. The nonce must be random and never used
// again. A negative padding counts as 0.
//
// Seal does not check the envelope. Open rejects a packet shorter than HeaderLen and a
// decoy that is not empty.
func (k *Key) Seal(dst []byte, nonce [NonceLen]byte, e Envelope, padding int) ([]byte, error) {
	padding = max(padding, 0)
	// Written so that no value of padding can overflow.
	if len(e.Packet) > MaxPacket || padding > MaxPacket-len(e.Packet) {
		return nil, ErrTooLarge
	}
	size := Overhead + len(e.Packet) + padding
	if cap(dst) < size {
		dst = make([]byte, size)
	}
	dst = dst[:size]

	copy(dst, nonce[:])
	plain := dst[NonceLen : size-tagLen]
	plain[0] = byte(e.Kind)
	plain[1] = 0
	binary.BigEndian.PutUint16(plain[2:], uint16(len(e.Packet)))
	binary.BigEndian.PutUint32(plain[4:], e.Time)
	binary.BigEndian.PutUint32(plain[8:], e.Dest)
	copy(plain[envelopeLen:], e.Packet)
	clear(plain[envelopeLen+len(e.Packet):])

	k.ciphers().sealed.Seal(plain[:0], dst[:NonceLen], plain, nil)
	return dst, nil
}

// Open decrypts a datagram into dst[:0] and returns its content. A capacity of
// len(datagram)-40 is enough, with less it allocates. The packet in the result points
// into the decrypted data and has no spare capacity. dst must not overlap the datagram,
// which is never changed.
//
// Open returns false if the datagram was not sealed with this key or is malformed. The
// content of dst is then undefined.
func (k *Key) Open(dst, datagram []byte) (Envelope, bool) {
	if len(datagram) < Overhead {
		return Envelope{}, false
	}
	plain, err := k.ciphers().sealed.Open(dst[:0], datagram[:NonceLen], datagram[NonceLen:], nil)
	if err != nil {
		return Envelope{}, false
	}

	kind, reserved := Kind(plain[0]), plain[1]
	length := int(binary.BigEndian.Uint16(plain[2:]))
	if reserved != 0 || length > len(plain)-envelopeLen {
		return Envelope{}, false
	}
	switch kind {
	case KindPacket:
		if length < HeaderLen {
			return Envelope{}, false
		}
	case KindDecoy:
		if length != 0 {
			return Envelope{}, false
		}
	default:
		return Envelope{}, false
	}

	end := envelopeLen + length
	return Envelope{
		Kind:   kind,
		Time:   binary.BigEndian.Uint32(plain[4:]),
		Dest:   binary.BigEndian.Uint32(plain[8:]),
		Packet: plain[envelopeLen:end:end],
	}, true
}

// MaxPadding returns the largest padding for a packet, so that the datagram is not
// longer than maxDatagram. It is 0 if the packet alone is already too long.
func MaxPadding(packetLen, maxDatagram, paddingMax int) int {
	return max(0, min(paddingMax, maxDatagram-Overhead-packetLen))
}
