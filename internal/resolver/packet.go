//go:build linux

package resolver

import (
	"encoding/binary"
	"net/netip"

	"github.com/slackhq/nebula/iputil"
)

const (
	portDNS = 53
	portDoT = 853 // DNS over TLS, and over QUIC

	headerLen4   = 20
	headerLen6   = 40
	headerLenUDP = 8
	hopLimit     = 64
)

// ipHeader is what the resolver has to know about a packet.
type ipHeader struct {
	from, to netip.Addr
	protocol uint8
	fragment bool
	// first is false for a fragment that does not contain the header of the next protocol.
	first   bool
	payload int // where the next protocol begins, not beyond the end of the packet
	end     int // of the packet by its header, or 0 if the header contradicts the length
}

// parseHeader returns ok false if the header cannot be read.
func parseHeader(b []byte) (h ipHeader, ok bool) {
	if len(b) < 1 {
		return h, false
	}
	switch b[0] >> 4 {
	case 4:
		if len(b) < headerLen4 {
			return h, false
		}
		h.from, h.to = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		h.payload = int(b[0]&0x0f) * 4
		if h.payload < headerLen4 || h.payload > len(b) {
			return h, false
		}
		h.protocol = b[9]
		position := binary.BigEndian.Uint16(b[6:])
		h.fragment, h.first = position&0x3fff != 0, position&0x1fff == 0 // more fragments, or an offset
		h.end = int(binary.BigEndian.Uint16(b[2:]))
	case 6:
		if len(b) < headerLen6 {
			return h, false
		}
		h.from, h.to = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		protocol, offset, later, fragment, err := iputil.IPv6FindUpperProtocol(b)
		if err != nil {
			return h, false
		}
		h.protocol, h.payload, h.fragment, h.first = protocol, offset, fragment, !later
		h.end = headerLen6 + int(binary.BigEndian.Uint16(b[4:]))
	default:
		return h, false
	}
	if h.end < h.payload || h.end > len(b) {
		h.end = 0
	}
	return h, true
}

// ports returns 0 for both if the packet has none.
func (h *ipHeader) ports(b []byte) (from, to uint16) {
	isTransport := h.protocol == iputil.IPProtocolTCP || h.protocol == iputil.IPProtocolUDP
	if !isTransport || !h.first || len(b)-h.payload < 4 {
		return 0, 0
	}
	return binary.BigEndian.Uint16(b[h.payload:]), binary.BigEndian.Uint16(b[h.payload+2:])
}

// datagram returns the content of a UDP packet. ok is false if it is not complete. The checksum is
// not looked at, because the kernel may have left it unfinished.
func (h *ipHeader) datagram(b []byte) (content []byte, ok bool) {
	if h.end-h.payload < headerLenUDP {
		return nil, false
	}
	b = b[h.payload:h.end]
	length := int(binary.BigEndian.Uint16(b[4:]))
	if length < headerLenUDP || length > len(b) {
		return nil, false
	}
	return b[headerLenUDP:length], true
}

// flow is the way of a query. Its answer goes back the same way.
type flow struct{ client, server netip.AddrPort }

// packetTo returns an IP packet from the server to the client. It is never divided into fragments,
// because nothing between here and the program would do that either.
func (f flow) packetTo(content []byte) []byte {
	from, to := f.server.Addr(), f.client.Addr()
	length := headerLenUDP + len(content)
	header := headerLen6
	if from.Is4() {
		header = headerLen4
	}
	p := make([]byte, header+length)
	var sum uint32
	if from.Is4() {
		p[0] = 4<<4 | headerLen4/4
		binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		p[8], p[9] = hopLimit, iputil.IPProtocolUDP
		copy(p[12:], from.AsSlice())
		copy(p[16:], to.AsSlice())
		binary.BigEndian.PutUint16(p[10:], ^fold(add(0, p[:header])))
		sum = add(0, p[12:20])
	} else {
		p[0] = 6 << 4
		binary.BigEndian.PutUint16(p[4:], uint16(length))
		p[6], p[7] = iputil.IPProtocolUDP, hopLimit
		copy(p[8:], from.AsSlice())
		copy(p[24:], to.AsSlice())
		sum = add(0, p[8:40])
	}
	udp := p[header:]
	binary.BigEndian.PutUint16(udp, f.server.Port())
	binary.BigEndian.PutUint16(udp[2:], f.client.Port())
	binary.BigEndian.PutUint16(udp[4:], uint16(length))
	copy(udp[headerLenUDP:], content)
	checksum := ^fold(add(sum+iputil.IPProtocolUDP+uint32(length), udp))
	if checksum == 0 {
		checksum = 0xffff // 0 means that there is none
	}
	binary.BigEndian.PutUint16(udp[6:], checksum)
	return p
}

// add continues the sum of the Internet checksum. At most 64 KiB fit into its 32 bits.
func add(sum uint32, b []byte) uint32 {
	for ; len(b) >= 2; b = b[2:] {
		sum += uint32(b[0])<<8 | uint32(b[1])
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return sum
}

func fold(sum uint32) uint16 {
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return uint16(sum)
}
