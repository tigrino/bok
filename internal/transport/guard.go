package transport

import (
	"net/netip"
	"sync"
	"time"

	"github.com/rcrowley/go-metrics"
)

const (
	// timeTolerance is the largest accepted difference between the clocks of two
	// nodes in seconds. It is a compromise between the time in which a copy can be
	// replayed to another node and the number of devices with a bad clock.
	timeTolerance = 120

	// clockStepMin separates changes of the clock from its normal adjustment.
	clockStepMin = 2 * time.Second
)

// note names a recv_error that may leave the node: only to the source of the packet
// that is being processed, and only for its index.
type note struct {
	addr  netip.AddrPort
	index uint32
}

// guard holds the state against replayed packets. It is shared by all sockets.
type guard struct {
	startUptime time.Duration // uptime when the Transport was created, never changed

	mu     sync.Mutex
	base   time.Time // wall clock at uptime 0, changes only if the clock is set
	nonces nonceCache
	gauge  metrics.Gauge // follows the size of nonces
	notes  map[note]int  // number of packets being processed
}

func newGuard(now time.Time, up time.Duration, gauge metrics.Gauge) *guard {
	gauge.Update(0)
	return &guard{
		startUptime: up,
		base:        now.Add(-up),
		gauge:       gauge,
		notes:       make(map[note]int),
	}
}

// clockStep returns by how much the wall clock was changed since the last call, or 0
// if the difference is too small to matter.
func (g *guard) clockStep(now time.Time, up time.Duration) time.Duration {
	base := now.Add(-up)
	g.mu.Lock()
	step := base.Sub(g.base)
	g.base = base
	g.mu.Unlock()
	if step > clockStepMin || step < -clockStepMin {
		return step
	}
	return 0
}

type timeResult int

const (
	timeOK timeResult = iota
	timeWrong
	timeBeforeStart
)

// checkTime checks the time stamp of a packet. A packet from before the start of the
// node may be a copy that the empty replay cache cannot recognise.
func (g *guard) checkTime(stamp uint32, now time.Time, up time.Duration) timeResult {
	ts := int64(stamp)
	if diff := now.Unix() - ts; diff > timeTolerance || diff < -timeTolerance {
		return timeWrong
	}
	// The start is calculated from the current time, so that a clock which was wrong
	// at the start and has been corrected since does no harm.
	if start := now.Add(-(up - g.startUptime)); ts <= start.Unix() {
		return timeBeforeStart
	}
	return timeOK
}

// addNonce remembers a nonce. fresh is false if it was already there. evicted is the
// number of nonces that had to be forgotten early to make room.
func (g *guard) addNonce(n nonceKey, up time.Duration) (fresh bool, evicted int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	fresh, evicted = g.nonces.add(n, up)
	g.gauge.Update(int64(g.nonces.count))
	return fresh, evicted
}

// allowError and endError enclose the processing of a packet. Two sockets can process
// packets with the same address and index at the same time, hence the count.
func (g *guard) allowError(n note) {
	g.mu.Lock()
	g.notes[n]++
	g.mu.Unlock()
}

func (g *guard) endError(n note) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.notes[n]--; g.notes[n] == 0 {
		delete(g.notes, n)
	}
}

// errorAllowed reports whether this recv_error may be sent now.
func (g *guard) errorAllowed(n note) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.notes[n] > 0
}
