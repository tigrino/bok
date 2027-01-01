package transport

import "encoding/binary"

// First byte of a Nebula packet: version 1 in the upper half, the type in the lower.
const (
	typeHandshake = 0x10
	typeMessage   = 0x11
	typeRecvError = 0x12

	subtypeRelay = 1 // of typeMessage, in the second byte
)

const (
	minMasked = 32 // Nebula header and tag, the smallest tunnel data packet

	// sealOverhead is what a sealed datagram contains besides its plaintext, the
	// nonce and the tag. Unlike codec.Overhead it does not include the envelope.
	sealOverhead = 40

	// sealBufferLen is enough for all sealed packets on networks with a normal MTU.
	sealBufferLen = 2048
)

// packetIndex returns the tunnel index in the header. Like the next function, it needs
// a packet of at least codec.HeaderLen bytes.
func packetIndex(packet []byte) uint32 { return binary.BigEndian.Uint32(packet[4:8]) }

// isFirstHandshake reports whether the packet opens a new handshake.
func isFirstHandshake(packet []byte) bool {
	return packet[0] == typeHandshake && binary.BigEndian.Uint64(packet[8:16]) == 1
}

// isRelayed reports whether the packet is one between two other ends, in the tunnel to a relay.
func isRelayed(packet []byte) bool { return packet[0] == typeMessage && packet[1] == subtypeRelay }
