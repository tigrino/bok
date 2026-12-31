package names

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
)

// RequestLen is the usual length of a request. The part of the list in a reply has as much room as
// the request leaves behind its header.
const RequestLen = 1100

// maxBeginnings is how often the list may change during a transfer, counting the first one.
const maxBeginnings = 3

// Fetch is one attempt to get the list of one lighthouse. It is used by one goroutine.
type Fetch struct {
	have   *List
	random io.Reader

	request    []byte
	finished   bool
	beginnings int
	hash       [32]byte // of the list that is being received, valid after the first beginning
	received   []byte
}

// FetchState says what a reply means.
type FetchState int

const (
	FetchIgnored   FetchState = iota // not the reply to the present request
	FetchMore                        // send Request
	FetchUnchanged                   // finished, the list is still valid
	FetchDone                        // finished, there is a new list
	FetchFailed                      // finished, the lighthouse sent nonsense
)

// NewFetch begins an attempt. have is the present list of this lighthouse, or nil. random must be
// unpredictable, because its numbers tell the reply to a request from others.
func NewFetch(have *List, requestLen int, random io.Reader) *Fetch {
	// With less than one byte of room, a transfer would never end.
	f := &Fetch{have: have, random: random, request: make([]byte, max(requestLen, headerLength+1))}
	f.request[0], f.request[1] = messageVersion, kindRequest
	var hash [32]byte
	if have != nil {
		hash = have.hash
	}
	f.ask(hash)
	return f
}

// ask changes the request to the next part of a list.
func (f *Fetch) ask(hash [32]byte) {
	io.ReadFull(f.random, f.request[atNumber:atOffset]) // the random numbers of the system never fail
	binary.BigEndian.PutUint32(f.request[atOffset:], uint32(len(f.received)))
	copy(f.request[atHash:atLength], hash[:])
}

// Request returns the message to be sent now. It stays the same until Reply accepts one. The
// caller must not change it, or keep it beyond the next call of Reply.
func (f *Fetch) Request() []byte { return f.request }

// Reply looks at a message from the lighthouse. l is the new list if state is FetchDone.
func (f *Fetch) Reply(message []byte) (state FetchState, l *List) {
	if !f.IsAnsweredBy(message) {
		return FetchIgnored, nil
	}
	state, l = f.read(message)
	f.finished = state != FetchMore
	return state, l
}

// IsAnsweredBy reports whether a message is the reply to the present request.
func (f *Fetch) IsAnsweredBy(message []byte) bool {
	return !f.finished && IsReply(message) && bytes.Equal(message[atNumber:atOffset], f.request[atNumber:atOffset])
}

// IsReply reports whether a message is a reply at all.
func IsReply(message []byte) bool {
	return len(message) >= headerLength && message[0] == messageVersion && message[1] == kindReply
}

func (f *Fetch) read(message []byte) (FetchState, *List) {
	offset := binary.BigEndian.Uint32(message[atOffset:])
	hash := [32]byte(message[atHash:atLength])
	length := binary.BigEndian.Uint32(message[atLength:])
	part := message[headerLength:]

	if f.beginnings == 0 && f.have != nil && hash == f.have.hash {
		return FetchUnchanged, nil
	}
	// The numbers are compared before one of them becomes an int, which can have 32 bits.
	if length > MaxList {
		return FetchFailed, nil
	}
	if f.beginnings == 0 || hash != f.hash {
		if offset != 0 || f.beginnings == maxBeginnings {
			return FetchFailed, nil
		}
		f.beginnings++
		f.hash, f.received = hash, nil
	}
	if offset != uint32(len(f.received)) || offset > length {
		return FetchFailed, nil
	}
	// A shorter part than possible would draw out the transfer.
	if uint32(len(part)) != min(length-offset, uint32(len(f.request)-headerLength)) {
		return FetchFailed, nil
	}
	f.received = append(f.received, part...)
	if uint32(len(f.received)) < length {
		f.ask(hash)
		return FetchMore, nil
	}
	if sha256.Sum256(f.received) != hash {
		return FetchFailed, nil
	}
	l, _, err := ParseList(f.received)
	if err != nil {
		return FetchFailed, nil
	}
	return FetchDone, l
}
