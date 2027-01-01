package node

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/slackhq/nebula"

	"github.com/tigrino/bok/internal/transport"
)

const (
	// maxAtOnce is how many handshakes begin in one look.
	maxAtOnce = 8
	// repeatTime is how often a handshake is asked for until there is a tunnel. Nebula does nothing as long
	// as one is in progress, and it does not tell when it has given up.
	repeatTime = 500 * time.Millisecond
	// punchTime is how long it takes until the peer has opened its router for this node: punchy.delay, one
	// second, and the way through the lighthouse. A relay answers sooner and wins until then.
	punchTime = 2 * time.Second
	// watchTime is how long a peer is watched from the first use on. Nebula needs two rounds of
	// timers.connection_alive_interval, 10 seconds, until both nodes have agreed on a tunnel.
	watchTime = 30 * time.Second
	// The tunnels are looked at after busyLook as long as one of them is in use, and for busyTime after a
	// change. Later an unused tunnel costs almost nothing, and its first use is noticed after idleLook.
	busyLook = 100 * time.Millisecond
	busyTime = 10 * time.Second
	idleLook = time.Second
	// sameChange is how long after an attempt another call is taken for one about the same change.
	sameChange = 3 * time.Second
)

// silences are how long a tunnel may send without hearing anything until it gets its first, second, third and
// fourth handshake after a change of the network. Normally there is one. The others are for a lost message
// about the end of the old tunnel, and for peers that take long to answer.
var silences = []time.Duration{500 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second}

// tunnels is what the renewer needs of nebula.Control. Handshakes in progress are missing, because Nebula
// reads them without a lock.
type tunnels interface {
	ListHostmapHosts(pending bool) []nebula.ControlHostInfo
	ListHostmapIndexes(pending bool) []nebula.ControlHostInfo
	GetHostInfoByVpnAddr(addr netip.Addr, pending bool) *nebula.ControlHostInfo
	CreateTunnel(addr netip.Addr)
	TestTunnelsInUse()
	CloseTunnelThrough(index, other uint32)
}

// arrivals is what it needs of the transport.
type arrivals interface {
	Watch(indexes []uint32)
	Heard(index uint32) bool
}

// renewer finds the tunnels that no longer work after a change of the network, and begins a new handshake
// for them (DESIGN 18). Nebula notices them only after 15 seconds. A tunnel that nobody uses, or that still
// works, gets none. One goroutine does the work, and only as long as there is something to watch.
type renewer struct {
	log      *slog.Logger
	uptime   func() time.Duration
	tunnels  tunnels
	arrivals arrivals
	kick     chan struct{}

	mu        sync.Mutex
	changed   time.Duration   // last change of the network
	before    map[uint32]bool // the tunnels that existed then
	watched   []*watchedPeer
	isRunning bool
}

func newRenewer(log *slog.Logger, t tunnels, a arrivals) *renewer {
	return &renewer{log: log, uptime: transport.SystemClock().Uptime, tunnels: t, arrivals: a, kick: make(chan struct{}, 1)}
}

// watchedPeer is a peer that had a tunnel when the network changed.
type watchedPeer struct {
	addr    netip.Addr
	index   uint32   // local index of the tunnel through which Nebula sends
	indexes []uint32 // this one, and those before it since the change. Both ends may send through different ones
	counter uint64   // packets sent through it until the last look

	used       bool
	firstUse   time.Duration
	answered   bool          // something has arrived since the tunnel is in use
	unanswered int           // looks with new packets since the last arrival
	since      time.Duration // the first of them

	// A tunnel that was silent for too long. Handshakes follow until there is a new one.
	isSilent bool
	asked    time.Duration // the last time
	renewals int           // how often there was silence

	// A tunnel through a relay gets one more handshake, because there may be a direct way.
	wantsDirect bool
	triedDirect bool
	directFrom  time.Duration // the time of this handshake
}

// rebind begins to watch all tunnels. It is called when the network has changed, or may have changed. It
// reports whether run has to be started.
func (r *renewer) rebind() (start bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.uptime()
	r.changed = now
	r.before = make(map[uint32]bool)
	for _, h := range r.tunnels.ListHostmapIndexes(false) {
		r.before[h.LocalIndex] = true
	}
	earlier := r.watched
	r.watched = nil
	for _, h := range r.tunnels.ListHostmapHosts(false) {
		// A tunnel is in the list once for each address of the peer. One that carries the tunnels of other
		// peers is left alone: they would be interrupted, and a relay has an address that works everywhere.
		isKnown := slices.ContainsFunc(r.watched, func(p *watchedPeer) bool { return p.index == h.LocalIndex })
		if isKnown || len(h.VpnAddrs) == 0 || len(h.CurrentRelaysThroughMe) > 0 {
			continue
		}
		p := &watchedPeer{addr: h.VpnAddrs[0], index: h.LocalIndex, indexes: []uint32{h.LocalIndex}, counter: h.MessageCounter}
		if !h.CurrentRemote.IsValid() {
			p.wantsDirect, p.triedDirect, p.directFrom = true, true, now // coming home, the peer is often in the same LAN
		}
		if i := slices.IndexFunc(earlier, func(e *watchedPeer) bool { return e.addr == p.addr }); i >= 0 {
			p.continueFrom(earlier[i], now)
		}
		r.watched = append(r.watched, p)
	}
	r.listen()
	// The answers show which tunnels work, also if this node has nothing to send now.
	r.tunnels.TestTunnelsInUse()
	select {
	case r.kick <- struct{}{}:
	default:
	}
	start = !r.isRunning && len(r.watched) > 0
	r.isRunning = r.isRunning || start
	return start
}

// continueFrom takes over what has begun after an earlier call, which can be about the same change.
func (p *watchedPeer) continueFrom(e *watchedPeer, now time.Duration) {
	if e.isSilent && e.index == p.index {
		p.isSilent, p.asked, p.used, p.firstUse = true, e.asked, true, now
	}
	if e.triedDirect && now-e.directFrom < sameChange {
		p.wantsDirect, p.triedDirect, p.directFrom = e.wantsDirect, true, e.directFrom
	}
}

// listen tells the transport which tunnels are watched. It needs mu.
func (r *renewer) listen() {
	var indexes []uint32
	for _, p := range r.watched {
		indexes = append(indexes, p.indexes...)
	}
	r.arrivals.Watch(indexes)
}

// run works until nothing is left to watch or the node ends.
func (r *renewer) run(ctx context.Context) {
	timer := time.NewTimer(busyLook)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.kick:
			timer.Reset(busyLook)
		case <-timer.C:
			next, ok := r.look()
			if !ok {
				return
			}
			timer.Reset(next)
		}
	}
}

// look examines all watched tunnels once. It returns the time until the next look, or false if nothing is
// left to watch.
func (r *renewer) look() (next time.Duration, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.uptime()
	next = idleLook
	if now-r.changed < busyTime {
		next = busyLook
	}
	r.closeSilent()
	count, isMoved := len(r.watched), false
	r.watched = slices.DeleteFunc(r.watched, func(p *watchedPeer) bool {
		h := r.tunnels.GetHostInfoByVpnAddr(p.addr, false)
		if h == nil {
			return true // the next packet begins a handshake anyway
		}
		if h.LocalIndex != p.index {
			isMoved = p.follow(h, now) || isMoved
		}
		if h.CurrentRemote.IsValid() {
			p.wantsDirect = false
		}
		p.note(h.MessageCounter, r.heard(p), now)
		if p.used && now-p.firstUse > watchTime {
			return true
		}
		if p.used {
			next = busyLook
		}
		return false
	})
	if isMoved || len(r.watched) != count {
		r.listen()
	}
	r.renew(now)
	r.isRunning = len(r.watched) > 0
	return next, r.isRunning
}

// closeSilent closes each silent tunnel for which there is a new one. Otherwise one of the nodes could go back
// to it, because something has arrived through it just before the change. Nebula may have done so already, so
// the one in use says nothing. It needs mu.
func (r *renewer) closeSilent() {
	if !slices.ContainsFunc(r.watched, func(p *watchedPeer) bool { return p.isSilent }) {
		return
	}
	for _, h := range r.tunnels.ListHostmapIndexes(false) {
		for _, p := range r.watched {
			if p.isSilent && !r.before[h.LocalIndex] && !slices.Contains(p.indexes, h.LocalIndex) && slices.Contains(h.VpnAddrs, p.addr) {
				r.tunnels.CloseTunnelThrough(p.index, h.LocalIndex)
				break
			}
		}
	}
}

// renew begins handshakes. It needs mu.
func (r *renewer) renew(now time.Duration) {
	begun := 0
	for _, p := range r.watched {
		if p.isSilent {
			if now-p.asked >= repeatTime {
				p.asked = now
				r.tunnels.CreateTunnel(p.addr)
			}
			continue
		}
		if begun == maxAtOnce {
			continue
		}
		if reason := p.needsHandshake(now); reason != "" {
			begun++
			p.asked = now
			r.log.Info("The network has changed, beginning a new handshake", "vpnAddr", p.addr, "reason", reason)
			r.tunnels.CreateTunnel(p.addr)
		}
	}
}

// heard reports whether something has arrived from the peer since the last look.
func (r *renewer) heard(p *watchedPeer) (heard bool) {
	for _, index := range p.indexes {
		if !r.arrivals.Heard(index) {
			continue
		}
		heard = true
		if index == p.index {
			p.isSilent = false // it was only slow
		}
	}
	return heard
}

// follow notes that Nebula sends through another tunnel now. It reports whether this one is new.
func (p *watchedPeer) follow(h *nebula.ControlHostInfo, now time.Duration) bool {
	p.index, p.counter = h.LocalIndex, h.MessageCounter
	p.answered, p.unanswered, p.isSilent = false, 0, false
	if slices.Contains(p.indexes, p.index) {
		return false
	}
	p.indexes = append(p.indexes, p.index)
	if !h.CurrentRemote.IsValid() && !p.triedDirect {
		p.wantsDirect, p.triedDirect, p.directFrom = true, true, now+punchTime
	}
	return true
}

// note takes over what has happened since the last look.
func (p *watchedPeer) note(counter uint64, heard bool, now time.Duration) {
	sent := counter != p.counter
	p.counter = counter
	if (sent || heard) && !p.used {
		p.used, p.firstUse = true, now
	}
	switch {
	case heard:
		p.answered, p.unanswered = true, 0
	case sent:
		if p.unanswered == 0 {
			p.since = now
		}
		p.unanswered++
	}
}

// needsHandshake returns the reason for a handshake, or "". It counts it.
func (p *watchedPeer) needsHandshake(now time.Duration) string {
	if !p.used {
		return ""
	}
	// The last packet of a conversation has no answer. In a tunnel that has worked since the change, it needs
	// a second one.
	enough := 1
	if p.answered {
		enough = 2
	}
	if p.unanswered >= enough && p.renewals < len(silences) && now-p.since >= silences[p.renewals] {
		p.renewals++
		p.isSilent = true
		return "silence"
	}
	if p.wantsDirect && now >= p.directFrom {
		p.wantsDirect, p.directFrom = false, now
		return "relayed"
	}
	return ""
}
