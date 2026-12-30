package names

import (
	"bytes"
	"encoding/binary"
)

// The messages have a header of this form:
//
//	 0  version
//	 1  kind
//	 2  number of the request, 8 bytes
//	10  offset, 4 bytes
//	14  hash of a list
//	46  length of the present list, 4 bytes, in a reply
//	50  part of the list, in a reply
const (
	messageVersion = 1
	kindRequest    = 1
	kindReply      = 2

	atNumber     = 2
	atOffset     = 10
	atHash       = 14
	atLength     = 46
	headerLength = 50
)

// Answer is the service of a lighthouse. It returns nil for everything that is no request. A
// reply is never longer than its request, and nothing is remembered, so nobody can use a
// lighthouse against others.
func Answer(l *List, request []byte) []byte {
	if l == nil || len(request) < headerLength || request[0] != messageVersion || request[1] != kindRequest {
		return nil
	}
	offset := binary.BigEndian.Uint32(request[atOffset:])
	length := uint32(len(l.data)) // at most MaxList
	var rest []byte
	switch {
	case !bytes.Equal(request[atHash:atLength], l.hash[:]):
		offset, rest = 0, l.data
	case offset > 0 && offset < length:
		rest = l.data[offset:]
	}
	part := rest[:min(len(rest), len(request)-headerLength)]

	reply := make([]byte, 0, headerLength+len(part))
	reply = append(reply, messageVersion, kindReply)
	reply = append(reply, request[atNumber:atOffset]...)
	reply = binary.BigEndian.AppendUint32(reply, offset)
	reply = append(reply, l.hash[:]...)
	reply = binary.BigEndian.AppendUint32(reply, length)
	return append(reply, part...)
}
