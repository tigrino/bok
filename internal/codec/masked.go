package codec

import (
	"encoding/binary"
	"sync"
)

// HeaderLen is the length of a Nebula header.
const HeaderLen = 16

// Values of the first 32 bits of a Nebula header: version, type, subtype, reserved.
const (
	wordData    = 0x11000000
	wordRelayed = 0x11010000
)

// Nebula appends a tag of 16 bytes to every encrypted packet, and a relayed packet
// contains a complete one, so shorter packets cannot be valid.
const (
	minData    = HeaderLen + 16
	minRelayed = 2*HeaderLen + 2*16
)

const (
	gcmNonceLen = 12
	gcmTagLen   = 16
)

// scratchPool holds *[]byte, because storing the slices themselves would allocate.
var scratchPool = sync.Pool{
	New: func() any {
		b := make([]byte, 2048)
		return &b
	},
}

// Mask encrypts tunnel data in place and returns true. It leaves any other packet
// unchanged and returns false. Such packets have to be sealed.
func (k *Key) Mask(packet []byte) bool {
	if len(packet) < minData {
		return false
	}
	header := packet[:HeaderLen]
	switch binary.BigEndian.Uint32(header) {
	case wordData:
		k.ciphers().outer.Encrypt(header, header)
		return true
	case wordRelayed:
		if len(packet) < minRelayed || binary.BigEndian.Uint32(packet[HeaderLen:]) != wordData {
			return false
		}
		k.ciphers().outer.Encrypt(header, header)
		scratch := scratchPool.Get().(*[]byte)
		copy(packet[HeaderLen:], k.xorBody(scratch, header, packet[HeaderLen:]))
		scratchPool.Put(scratch)
		return true
	}
	return false
}

// Unmask reverses Mask in place and returns true. If the datagram was not masked with
// this key, it returns false and the content is as before.
func (k *Key) Unmask(datagram []byte) bool {
	if len(datagram) < minData {
		return false
	}
	header := datagram[:HeaderLen]
	masked := [HeaderLen]byte(header)
	k.ciphers().outer.Decrypt(header, header)
	switch binary.BigEndian.Uint32(header) {
	case wordData:
		return true
	case wordRelayed:
		if len(datagram) >= minRelayed && k.unmaskBody(&masked, datagram[HeaderLen:]) {
			return true
		}
	}
	copy(header, masked[:])
	return false
}

func (k *Key) unmaskBody(masked *[HeaderLen]byte, body []byte) bool {
	scratch := scratchPool.Get().(*[]byte)
	defer scratchPool.Put(scratch)
	plain := k.xorBody(scratch, masked[:], body)
	if binary.BigEndian.Uint32(plain) != wordData {
		return false
	}
	copy(body, plain)
	return true
}

// xorBody returns the body XORed with the AES-256-CTR stream that belongs to the masked
// header. The result is valid until scratch is used again.
//
// cipher.NewCTR allocates for every packet. GCM encrypts with the same stream, starting
// at counter 2, and does not allocate. Its tag is discarded.
func (k *Key) xorBody(scratch *[]byte, maskedHeader, body []byte) []byte {
	need := gcmNonceLen + len(body) + gcmTagLen
	if len(*scratch) < need {
		*scratch = make([]byte, need)
	}
	// The nonce is passed to an interface method, and a local array would escape.
	nonce := (*scratch)[:gcmNonceLen]
	copy(nonce, maskedHeader)
	out := (*scratch)[gcmNonceLen:gcmNonceLen]
	return k.ciphers().inner.Seal(out, nonce, body, nil)[:len(body)]
}
