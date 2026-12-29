package transport

import (
	"net/netip"
	"sync"
	"time"
)

const (
	burstMax   = 4096
	burstQuiet = 30 * time.Second
)

// burstTable remembers when the last handshake was sent to an address. Nebula repeats
// a handshake several times, and only the first one of such a burst gets junk.
type burstTable struct {
	mu   sync.Mutex
	last map[netip.AddrPort]time.Duration // uptime
}

// begin records a handshake and reports whether it is the first one of a burst.
func (b *burstTable) begin(addr netip.AddrPort, up time.Duration) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	last, known := b.last[addr]
	if !known && len(b.last) >= burstMax {
		b.makeRoom(up)
	}
	if b.last == nil {
		b.last = make(map[netip.AddrPort]time.Duration)
	}
	b.last[addr] = up
	return !known || up-last > burstQuiet
}

// makeRoom deletes all entries that no longer have an effect, or the oldest one if
// there are none. Losing an entry only adds decoys.
func (b *burstTable) makeRoom(up time.Duration) {
	var oldest netip.AddrPort
	oldestTime := time.Duration(-1)
	for addr, last := range b.last {
		if up-last > burstQuiet {
			delete(b.last, addr)
		} else if oldestTime < 0 || last < oldestTime {
			oldest, oldestTime = addr, last
		}
	}
	if len(b.last) >= burstMax {
		delete(b.last, oldest)
	}
}
