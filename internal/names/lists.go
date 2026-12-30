package names

import (
	"encoding/base64"
	"encoding/binary"
	"net/netip"
	"strings"
)

// Lists are the lists of a phone, by the VPN address of the lighthouse.
type Lists map[netip.Addr]*List

const (
	listsWord      = "boknames1:"
	maxLighthouses = 16
)

// Strict refuses non-zero unused bits, so that every content has exactly one text.
var listsEncoding = base64.RawURLEncoding.Strict()

// maxListsText is the length of the text for MaxStored bytes.
var maxListsText = len(listsWord) + listsEncoding.EncodedLen(MaxStored)

// Marshal returns the text that the app stores, with the lists in the order of the addresses. A
// list that does not fit any more is left out.
func (l Lists) Marshal(order []netip.Addr) string {
	content := []byte{0}
	written := make(map[netip.Addr]bool)
	for _, addr := range order {
		addr = addr.Unmap()
		list := l[addr]
		if list == nil || written[addr] || len(written) == maxLighthouses {
			continue
		}
		address := addr.AsSlice()
		if len(content)+1+len(address)+4+len(list.data) > MaxStored {
			continue
		}
		content = append(content, byte(len(address)))
		content = append(content, address...)
		content = binary.BigEndian.AppendUint32(content, uint32(len(list.data)))
		content = append(content, list.data...)
		written[addr] = true
	}
	content[0] = byte(len(written))
	return listsWord + listsEncoding.EncodeToString(content)
}

// ParseLists reads the text of Marshal. An empty one contains no lists. Errors never contain a
// part of the text.
func ParseLists(text string) (Lists, error) {
	lists := make(Lists)
	if text == "" {
		return lists, nil
	}
	if len(text) > maxListsText {
		return nil, errTooLarge
	}
	data, ok := strings.CutPrefix(text, listsWord)
	// The decoder would ignore line breaks.
	if !ok || strings.ContainsAny(data, "\r\n") {
		return nil, errDamaged
	}
	content, err := listsEncoding.DecodeString(data)
	if err != nil || len(content) < 1 || content[0] > maxLighthouses {
		return nil, errDamaged
	}
	number, rest := content[0], content[1:]
	for range number {
		var addr netip.Addr
		if addr, rest, ok = nextAddr(rest); !ok || lists[addr] != nil {
			return nil, errDamaged
		}
		if len(rest) < 4 {
			return nil, errDamaged
		}
		// An int can have 32 bits, so the number is compared before it becomes one.
		length := binary.BigEndian.Uint32(rest)
		rest = rest[4:]
		if length > MaxList || length > uint32(len(rest)) {
			return nil, errDamaged
		}
		if lists[addr], _, err = ParseList(rest[:length]); err != nil {
			return nil, err
		}
		rest = rest[length:]
	}
	if len(rest) > 0 {
		return nil, errDamaged
	}
	return lists, nil
}

// nextAddr splits an address with its length off. An IPv4 address has only the short form.
func nextAddr(data []byte) (addr netip.Addr, rest []byte, ok bool) {
	if len(data) < 1 {
		return addr, nil, false
	}
	length := int(data[0])
	if length != 4 && length != 16 || length > len(data)-1 {
		return addr, nil, false
	}
	addr, ok = netip.AddrFromSlice(data[1 : 1+length])
	return addr, data[1+length:], ok && !addr.Is4In6()
}
