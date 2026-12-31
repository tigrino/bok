package names

import (
	"bytes"
	"crypto/sha256"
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
//
// Updates of phones use the same exchange with a package in place of the list. Their requests have
// more fields, see Question.
const (
	messageVersion = 1
	kindRequest    = 1
	kindReply      = 2
	kindQuestion   = 3 // for an update
	kindAnswer     = 4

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
	return answer(kindReply, l.data, l.hash, request)
}

// answer returns the part of data that a request with a whole header asks for.
func answer(kind byte, data []byte, hash [sha256.Size]byte, request []byte) []byte {
	offset := binary.BigEndian.Uint32(request[atOffset:])
	length := uint32(len(data)) // at most MaxList
	var rest []byte
	switch {
	case !bytes.Equal(request[atHash:atLength], hash[:]):
		offset, rest = 0, data
	case offset > 0 && offset < length:
		rest = data[offset:]
	}
	part := rest[:min(len(rest), len(request)-headerLength)]

	reply := make([]byte, 0, headerLength+len(part))
	reply = append(reply, messageVersion, kind)
	reply = append(reply, request[atNumber:atOffset]...)
	reply = binary.BigEndian.AppendUint32(reply, offset)
	reply = append(reply, hash[:]...)
	reply = binary.BigEndian.AppendUint32(reply, length)
	return append(reply, part...)
}
