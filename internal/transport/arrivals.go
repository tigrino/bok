package transport

import (
	"sync/atomic"

	"github.com/slackhq/nebula/header"
)

// arrivals notes for which tunnels packets arrive, as long as somebody wants to know it. Nebula does not
// tell. Without that, a packet costs one atomic read.
type arrivals struct {
	// The map is never changed, only replaced.
	watched atomic.Pointer[map[uint32]*atomic.Bool]
}

// Watch replaces the tunnels whose arrivals are noted. The numbers are the local indexes of Nebula. For a
// tunnel that was watched before, nothing is forgotten. It must not be called concurrently.
func (t *Transport) Watch(indexes []uint32) {
	if len(indexes) == 0 {
		t.arrivals.watched.Store(nil)
		return
	}
	old := t.arrivals.watched.Load()
	next := make(map[uint32]*atomic.Bool, len(indexes))
	for _, index := range indexes {
		next[index] = new(atomic.Bool)
		if old != nil && (*old)[index] != nil {
			next[index] = (*old)[index]
		}
	}
	t.arrivals.watched.Store(&next)
}

// Heard reports whether a packet has arrived for a watched tunnel since the last call. It is a hint, because
// the packet has passed the checks of Bok, but not yet those of Nebula.
func (t *Transport) Heard(index uint32) bool {
	watched := t.arrivals.watched.Load()
	if watched == nil || (*watched)[index] == nil {
		return false
	}
	return (*watched)[index].Swap(false)
}

// note gets every packet before Nebula does. It needs a complete header.
func (a *arrivals) note(packet []byte) {
	watched := a.watched.Load()
	if watched == nil {
		return
	}
	if isRelayed(packet) {
		// The packet inside has a header of its own, which names the tunnel between the two ends.
		if packet = packet[header.Len:]; len(packet) < header.Len {
			return
		}
	}
	if packet[0] == typeHandshake || packet[0] == typeRecvError {
		return // they name no tunnel of this node, or one that is not ready
	}
	if heard := (*watched)[packetIndex(packet)]; heard != nil && !heard.Load() {
		heard.Store(true)
	}
}
