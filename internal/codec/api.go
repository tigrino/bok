package codec

import (
	"errors"
	"net/netip"
)

const (
	KeyLen    = 32 // bytes of a network key
	NonceLen  = 24
	Overhead  = 52    // nonce 24 + envelope 12 + tag 16
	HeaderLen = 16    // Nebula header
	MaxPacket = 65455 // largest packet that Seal accepts: 65507 - Overhead
)

type Kind byte

const (
	KindPacket Kind = 1
	KindDecoy  Kind = 2
)

// Envelope is the content of a sealed datagram.
type Envelope struct {
	Kind   Kind
	Time   uint32 // Unix time in seconds
	Dest   uint32 // DestHash of the address the datagram is sent to
	Packet []byte // Nebula packet, empty for decoys
}

type Key struct { /* unexported */
}

var (
	ErrKeyFormat = errors.New("not a bok1 key")
	ErrTooLarge  = errors.New("packet too large to seal")
)

func EncodeKey(secret [KeyLen]byte) string                   { panic("stub") }
func DecodeKey(text string) (secret [KeyLen]byte, err error) { panic("stub") }
func Derive(secret [KeyLen]byte) (*Key, error)               { panic("stub") }

func (k *Key) Fingerprint() string         { panic("stub") }
func (k *Key) Mask(packet []byte) bool     { panic("stub") }
func (k *Key) Unmask(datagram []byte) bool { panic("stub") }
func (k *Key) Seal(dst []byte, nonce [NonceLen]byte, e Envelope, padding int) ([]byte, error) {
	panic("stub")
}
func (k *Key) Open(dst, datagram []byte) (Envelope, bool) { panic("stub") }

func MaxPadding(packetLen, maxDatagram, paddingMax int) int { panic("stub") }
func CanonicalAddr(a netip.Addr) netip.Addr                 { panic("stub") }
func DestHash(ap netip.AddrPort) uint32                     { panic("stub") }
