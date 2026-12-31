package names

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
)

// RequestLen is the greatest length of a request. The part of the list in a reply has as much room
// as the request leaves behind its header.
const RequestLen = 1100

// lengths are the limits for the length of a request. It is random, because datagrams of the same size
// directly after each start would tell an observer that a phone uses Bok. The least one leaves room
// for one byte of a list: without any, a changed list looks as if it had no beginning.
type lengths struct{ low, high int }

var (
	firstLengths = lengths{300, RequestLen}
	// checkLengths are for the first request if there is a list already. It has probably not changed,
	// and then the reply is short.
	checkLengths = lengths{headerLength + 1, 350}
	nextLengths  = lengths{600, RequestLen}
)

// maxBeginnings is how often the list may change during a transfer, counting the first one.
const maxBeginnings = 3

// Fetch is one attempt to get the list of one lighthouse. It is used by one goroutine.
type Fetch struct {
	have   *List
	random io.Reader

	room       []byte // for the longest request
	request    []byte // the beginning of room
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

// NewFetch begins an attempt. have is the present list of this lighthouse, or nil. No request is longer
// than maxLen. random must be unpredictable, because its numbers tell the reply to a request from
// others.
func NewFetch(have *List, maxLen int, random io.Reader) *Fetch {
	// With less than one byte of room for the list, a transfer would never end.
	f := &Fetch{have: have, random: random, room: make([]byte, max(maxLen, headerLength+1))}
	f.room[0], f.room[1] = messageVersion, kindRequest
	if have != nil {
		f.ask(have.hash, checkLengths)
	} else {
		f.ask([32]byte{}, firstLengths)
	}
	return f
}

// ask changes the request to the next part of a list.
func (f *Fetch) ask(hash [32]byte, l lengths) {
	high := min(l.high, len(f.room))
	low := l.low
	if low > high {
		low = max(high/2, headerLength+1)
	}
	var random [4]byte
	io.ReadFull(f.random, random[:]) // the random numbers of the system never fail
	f.request = f.room[:low+int(binary.BigEndian.Uint32(random[:])%uint32(high-low+1))]
	io.ReadFull(f.random, f.request[atNumber:atOffset])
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
		f.ask(hash, nextLengths)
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
