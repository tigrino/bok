package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/slackhq/nebula/config"

	"github.com/tigrino/bok/internal/names"
	"github.com/tigrino/bok/internal/transport"
)

const (
	maxAsked = 16 // lighthouses

	// roundPause is the shortest time between two rounds.
	roundPause = 30 * time.Second
	// earlyPause applies instead as long as no request gets as far as a lighthouse. A phone that
	// starts without a network would otherwise have no names for half a minute after it is there. It
	// has to be longer than silentEnd, so that the round before has ended.
	earlyPause = 8 * time.Second
	// After a round with much data, the pause is roundPause for each pauseBytes, at most longPause.
	// Otherwise a lighthouse could keep a phone busy with a different list in every round.
	pauseBytes = 16 << 10
	longPause  = 5 * time.Minute
	// roundWait is how long a lookup waits at most, counted from the beginning of the round.
	roundWait = 2 * time.Second
	// listAge is how old the last reply may be before the use of a name begins a round.
	listAge = time.Hour

	attemptEnd = 120 * time.Second
	silentEnd  = 7 * time.Second // without an accepted reply
	// lateEnd is how late an attempt may be ended. If it is later, the phone has slept, and nothing
	// follows from the silence.
	lateEnd = 2 * time.Second
)

// ownPauses are the times between the beginnings of rounds without a cause, the last one again and
// again. They end with the first accepted reply. Without them, a phone without lookups that starts
// before it has a network would never get a list.
var ownPauses = []time.Duration{earlyPause, 30 * time.Second, 2 * time.Minute, 10 * time.Minute}

// repeats are the times at which a request without an accepted reply is sent again.
var repeats = []time.Duration{time.Second, 3 * time.Second}

// FetchState describes the last attempt to get the list of a lighthouse. The values are part of
// the interface of the library.
type FetchState string

const (
	FetchNone    FetchState = "none"
	FetchAsking  FetchState = "asking"
	FetchCurrent FetchState = "current"
	FetchSilent  FetchState = "silent"
	FetchFailed  FetchState = "failed"
)

// Lighthouse is a lighthouse that a phone asks for its list.
type Lighthouse struct {
	Addr         netip.Addr
	State        FetchState
	Certificates int // in its list, 0 without one
}

// nameFetcher gets the lists of the lighthouses for a phone and makes the table from them
// (DESIGN 15.9). One goroutine does all the work. The methods for lookups only hold mu for a
// moment, because they run in the goroutine that reads the packets of the phone.
type nameFetcher struct {
	log    *slog.Logger
	uptime func() time.Duration
	random io.Reader
	send   func(to netip.Addr, message []byte) // can wait while the node stops
	// hasTunnel reports whether there is a tunnel to a lighthouse now.
	hasTunnel func(addr netip.Addr) bool

	settings   func() *names.Settings
	makeTable  func(names.Lists) *names.Table
	requestLen func() int
	onLists    func() // may be nil

	table   atomic.Pointer[names.Table] // nil while the names are switched off
	changed atomic.Uint64               // new lists since the start
	replies chan reply
	kick    chan struct{} // there may be something to do

	building sync.Mutex // taken before mu, so that an older table never replaces a newer one

	mu         sync.Mutex // protects everything below
	lists      names.Lists
	asked      []*attempt // in the order of lighthouse.hosts
	enabled    bool
	ended      bool // no more rounds
	roundBegan time.Duration
	ownRounds  int  // how many of ownPauses are over, -1 for one round more with the first of them
	reached    bool // a request of the last round was sent through a tunnel
	received   int  // bytes in the replies of the last round
	hasReply   bool
	lastReply  time.Duration
	waiters    chan struct{} // nil if nobody waits
}

// attempt is one lighthouse and the last attempt to get its list.
type attempt struct {
	addr     netip.Addr
	state    FetchState
	answered bool // has sent an accepted reply since the start
	old      bool // was silent although it got a request, so it has version 1.0.0 and does not count

	fetch   *names.Fetch // nil if the attempt has not sent anything yet. Only the goroutine uses it
	began   time.Duration
	since   time.Duration // of the present request
	sent    int           // how often the present request was sent
	through bool          // a request was sent while there was a tunnel
}

// isOver reports whether the time of an attempt is over.
func (a *attempt) isOver(now time.Duration) bool {
	return a.fetch != nil && (now-a.began >= attemptEnd || now-a.since >= silentEnd)
}

type reply struct {
	from    []netip.Addr
	message []byte
}

type request struct {
	attempt *attempt
	to      netip.Addr
	message []byte
}

func newNameFetcher(log *slog.Logger, lists names.Lists) *nameFetcher {
	f := &nameFetcher{
		log:     log,
		lists:   maps.Clone(lists),
		replies: make(chan reply, 16),
		kick:    make(chan struct{}, 1),
	}
	if f.lists == nil {
		f.lists = make(names.Lists)
	}
	return f
}

// AskedLighthouses returns the addresses that a phone asks for lists: those in lighthouse.hosts
// without its own ones.
func AskedLighthouses(c *config.C, own []netip.Prefix) []netip.Addr {
	var asked []netip.Addr
	for _, host := range c.GetStringSlice("lighthouse.hosts", nil) {
		addr, err := netip.ParseAddr(host)
		addr = addr.Unmap()
		isOwn := slices.ContainsFunc(own, func(n netip.Prefix) bool { return n.Addr() == addr })
		if err == nil && !isOwn && !slices.Contains(asked, addr) && len(asked) < maxAsked {
			asked = append(asked, addr)
		}
	}
	return asked
}

// configure applies new settings and lighthouses, at the start and at the end of a reload. The
// lists of other lighthouses are dropped.
func (f *nameFetcher) configure(asked []netip.Addr) {
	f.building.Lock()
	defer f.building.Unlock()
	enabled := f.settings().Enabled

	f.mu.Lock()
	var attempts []*attempt
	for _, addr := range asked {
		i := slices.IndexFunc(f.asked, func(a *attempt) bool { return a.addr == addr })
		if i < 0 || !enabled {
			attempts = append(attempts, &attempt{addr: addr, state: FetchNone})
			continue
		}
		attempts = append(attempts, f.asked[i])
	}
	f.asked = attempts
	maps.DeleteFunc(f.lists, func(addr netip.Addr, _ *names.List) bool { return !slices.Contains(asked, addr) })
	// Also if there is a lighthouse that was never asked.
	begins := enabled && slices.ContainsFunc(f.asked, func(a *attempt) bool { return a.state == FetchNone })
	f.enabled = enabled
	f.mu.Unlock()

	f.rebuild(enabled)
	f.mu.Lock()
	defer f.mu.Unlock()
	if begins {
		f.ownRounds = 0
		f.beginRound()
	}
	f.release() // the table is new
}

// rebuild needs building. It takes time, because it checks a signature for each certificate.
func (f *nameFetcher) rebuild(enabled bool) {
	if !enabled {
		f.table.Store(nil)
		return
	}
	f.table.Store(f.makeTable(f.copyLists()))
}

func (f *nameFetcher) copyLists() names.Lists {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.lists)
}

// lighthouses describes all attempts.
func (f *nameFetcher) lighthouses() []Lighthouse {
	f.mu.Lock()
	defer f.mu.Unlock()
	var all []Lighthouse
	for _, a := range f.asked {
		l := Lighthouse{Addr: a.addr, State: a.state}
		if list := f.lists[a.addr]; list != nil {
			l.Certificates = list.Len()
		}
		all = append(all, l)
	}
	return all
}

// beginRound asks every lighthouse that is not being asked yet. It needs mu.
func (f *nameFetcher) beginRound() {
	f.roundBegan = f.uptime()
	f.reached, f.received = false, 0
	for _, a := range f.asked {
		// If the phone has slept, the time of an attempt can be over without anybody having noticed.
		if a.state != FetchAsking || a.isOver(f.roundBegan) {
			a.state, a.fetch, a.through = FetchAsking, nil, false
		}
	}
	f.wake()
}

func (f *nameFetcher) wake() {
	select {
	case f.kick <- struct{}{}:
	default:
	}
}

// ownRound returns when a round begins without a cause. ok is false if there will be none: after the
// first accepted reply, or if all lighthouses have version 1.0.0. It needs mu.
func (f *nameFetcher) ownRound() (at time.Duration, ok bool) {
	if !f.enabled || f.hasReply || !slices.ContainsFunc(f.asked, func(a *attempt) bool { return !a.old }) {
		return 0, false
	}
	pause := ownPauses[min(max(f.ownRounds, 0), len(ownPauses)-1)]
	return f.roundBegan + max(pause, f.pause()), true
}

// rebind is called when the network of the phone has changed.
func (f *nameFetcher) rebind() {
	if !f.startOver() {
		f.refresh(false)
	}
}

// startOver begins a round as soon as the pause allows it, and then with all of ownPauses again. It
// returns false if no round without a cause would follow.
func (f *nameFetcher) startOver() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.ownRound(); !ok {
		return false
	}
	f.ownRounds = -1
	f.wake()
	return true
}

// refresh begins a round if it is time for one. missing is true if a name was asked for that is
// not known but could exist. The result is closed when it is worth to look again, and nil if there
// is nothing to wait for.
func (f *nameFetcher) refresh(missing bool) <-chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.enabled || f.ended {
		return nil
	}
	now := f.uptime()
	if now-f.roundBegan >= f.pause() && (missing || !f.hasReply || now-f.lastReply > listAge) {
		f.beginRound()
	}
	if !f.isWorthWaiting() || now-f.roundBegan >= roundWait {
		return nil
	}
	if f.waiters == nil {
		f.waiters = make(chan struct{})
	}
	return f.waiters
}

// pause returns the shortest time between the last round and the next one. A lighthouse that has got a
// request and does not answer has version 1.0.0, and there is no use in asking it more often. It needs
// mu.
func (f *nameFetcher) pause() time.Duration {
	if !f.hasReply && !f.reached {
		return earlyPause
	}
	parts := (f.received + pauseBytes - 1) / pauseBytes
	return min(time.Duration(max(parts, 1))*roundPause, longPause)
}

// isWorthWaiting reports whether a lighthouse is being asked that can answer. It needs mu.
func (f *nameFetcher) isWorthWaiting() bool {
	return slices.ContainsFunc(f.asked, func(a *attempt) bool { return a.state == FetchAsking && !a.old })
}

// release lets everybody look again who waits. It needs mu.
func (f *nameFetcher) release() {
	if f.waiters != nil {
		close(f.waiters)
		f.waiters = nil
	}
}

// handle takes a reply over from the goroutine that reads the socket. If too many are waiting, it
// is lost, and the request will be repeated. Messages from anybody else must not take their places.
func (f *nameFetcher) handle(from []netip.Addr, message []byte) {
	if !f.isAsking(from) {
		return
	}
	select {
	case f.replies <- reply{from, bytes.Clone(message)}:
	default:
	}
}

func (f *nameFetcher) isAsking(from []netip.Addr) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.asked, func(a *attempt) bool {
		return a.state == FetchAsking && slices.Contains(from, a.addr)
	})
}

// run does the work until the node ends.
func (f *nameFetcher) run(ctx context.Context) {
	defer f.end()
	defer func() {
		if p := recover(); p != nil {
			f.log.Error("Names are no longer renewed", "error", fmt.Sprint(p))
		}
	}()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for ctx.Err() == nil {
		requests, next := f.due()
		for _, r := range requests {
			// This takes a lock of Nebula, so it happens without mu.
			if f.hasTunnel(r.to) {
				f.noteTunnel(r.attempt)
			}
			f.send(r.to, r.message)
		}
		// Without an attempt in progress, there is only a timer for the next round without a cause.
		timer.Stop()
		if next > 0 {
			timer.Reset(next)
		}
		select {
		case <-ctx.Done():
		case <-f.kick:
		case r := <-f.replies:
			f.receive(r)
		case <-timer.C:
		}
	}
}

func (f *nameFetcher) end() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ended = true
	f.release()
}

func (f *nameFetcher) noteTunnel(a *attempt) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a.through, f.reached = true, true
}

// due ends the attempts whose time is over, begins a round if it is time for one without a cause, and
// returns the requests that have to be sent now. next is the time until the next call, 0 if there is
// nothing to do.
func (f *nameFetcher) due() (requests []request, next time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.uptime()
	for _, a := range f.asked {
		if a.state == FetchAsking && a.isOver(now) {
			f.giveUp(a, now)
		}
	}
	if begin, ok := f.ownRound(); ok && now >= begin {
		f.ownRounds++
		f.beginRound()
	}

	at := func(t time.Duration) {
		if d := max(t-now, time.Millisecond); next == 0 || d < next {
			next = d
		}
	}
	for _, a := range f.asked {
		if a.state != FetchAsking {
			continue
		}
		if a.fetch == nil {
			a.fetch = names.NewFetch(f.lists[a.addr], f.requestLen(), f.random)
			a.began, a.since, a.sent = now, now, 0
		}
		at(min(a.began+attemptEnd, a.since+silentEnd))
		if a.sent == 0 || a.sent <= len(repeats) && now-a.since >= repeats[a.sent-1] {
			a.sent++
			requests = append(requests, request{a, a.addr, a.fetch.Request()})
		}
		if a.sent <= len(repeats) {
			at(a.since + repeats[a.sent-1])
		}
	}
	if begin, ok := f.ownRound(); ok {
		at(begin)
	}
	if now-f.roundBegan >= roundWait || !f.isWorthWaiting() {
		f.release()
	} else {
		at(f.roundBegan + roundWait) // also if nobody waits yet
	}
	return requests, next
}

// giveUp ends an attempt whose time is over. It needs mu.
func (f *nameFetcher) giveUp(a *attempt, now time.Duration) {
	if now-a.since < silentEnd {
		f.finish(a, FetchFailed)
		return
	}
	if a.through && !a.answered && now-a.since < silentEnd+lateEnd {
		a.old = true
	}
	f.finish(a, FetchSilent)
}

// finish ends an attempt. It needs mu.
func (f *nameFetcher) finish(a *attempt, state FetchState) {
	a.state, a.fetch = state, nil
	if state != FetchCurrent {
		f.log.Debug("No list of names from a lighthouse", "lighthouse", a.addr, "state", string(state))
	}
}

// receive handles one reply. Reading a list takes time, so it happens without mu.
func (f *nameFetcher) receive(r reply) {
	f.mu.Lock()
	i := slices.IndexFunc(f.asked, func(a *attempt) bool {
		// A lighthouse can have two addresses here, so only the number tells which one is meant.
		return a.state == FetchAsking && a.fetch != nil && a.fetch.IsAnsweredBy(r.message) && slices.Contains(r.from, a.addr)
	})
	if i < 0 {
		f.mu.Unlock()
		return
	}
	a := f.asked[i]
	fetch := a.fetch
	f.mu.Unlock()

	state, list := fetch.Reply(r.message)
	if state == names.FetchIgnored {
		return
	}
	replaced := state == names.FetchDone && f.replaceList(a, list)
	f.record(a, state, len(r.message))
	// Whoever asks now sees the new state as well.
	if replaced && f.onLists != nil {
		f.onLists()
	}
}

// record notes what came of an accepted or a senseless reply.
func (f *nameFetcher) record(a *attempt, state names.FetchState, size int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.received += size
	now := f.uptime()
	if state == names.FetchFailed {
		f.finish(a, FetchFailed)
		f.reached = true
	} else {
		a.answered, a.old = true, false
		f.hasReply, f.lastReply = true, now
	}
	switch state {
	case names.FetchMore:
		a.since, a.sent = now, 0
	case names.FetchUnchanged, names.FetchDone:
		f.finish(a, FetchCurrent)
	}
	if state == names.FetchDone {
		f.release()
	}
}

// replaceList makes a new table with the list. It returns false if a reload has removed the
// lighthouse or switched off the names.
func (f *nameFetcher) replaceList(a *attempt, list *names.List) bool {
	f.building.Lock()
	defer f.building.Unlock()
	if !f.storeList(a, list) {
		return false
	}
	f.rebuild(true)
	f.changed.Add(1)
	f.log.Info("List of names changed", "hosts", list.Len(), "lighthouse", a.addr)
	if skipped := list.Skipped(); skipped > 0 {
		f.log.Warn("Certificates in the list of names cannot be read", "count", skipped, "lighthouse", a.addr)
	}
	return true
}

func (f *nameFetcher) storeList(a *attempt, list *names.List) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.enabled || !slices.Contains(f.asked, a) {
		return false
	}
	f.lists[a.addr] = list
	return true
}

// relayOverhead is what a request needs in a datagram besides itself: two headers and tags of
// Nebula for the way through a relay, and the envelope of a sealed datagram.
const relayOverhead = 64 + 52

// startFetching prepares the fetching for the node. The goroutine has to follow.
func (n *Node) startFetching() {
	f := newNameFetcher(n.log, n.options.Lists)
	f.uptime = transport.SystemClock().Uptime
	f.random = rand.Reader
	f.send = n.control.SendBok
	f.hasTunnel = func(addr netip.Addr) bool { return n.control.GetHostInfoByVpnAddr(addr, false) != nil }
	f.settings = n.names.Load
	f.requestLen = func() int { return min(names.RequestLen, int(n.maxDatagram.Load())-relayOverhead) }
	f.onLists = n.options.OnLists
	f.makeTable = func(lists names.Lists) *names.Table {
		var search []string
		if n.options.Search != nil {
			search = n.options.Search()
		}
		return names.NewTable(n.names.Load(), n.networks, search, n.control.CAPool(), lists)
	}
	f.configure(AskedLighthouses(n.options.Config, n.networks))
	n.fetcher = f
}

// Names returns the table for lookups. It is nil unless the node is a phone and the names are
// enabled.
func (n *Node) Names() *names.Table {
	// After a reload, the setting counts at once.
	if n.fetcher == nil || !n.names.Load().Enabled {
		return nil
	}
	return n.fetcher.table.Load()
}

// Lists returns the present lists of a phone.
func (n *Node) Lists() names.Lists {
	if n.fetcher == nil {
		return nil
	}
	return n.fetcher.copyLists()
}

// Refresh begins a round of requests to the lighthouses if it is time for one, see refresh.
func (n *Node) Refresh(missing bool) <-chan struct{} {
	if n.fetcher == nil {
		return nil
	}
	return n.fetcher.refresh(missing)
}

// Rebind tells a phone that the network has changed.
func (n *Node) Rebind() {
	if n.fetcher != nil {
		n.fetcher.rebind()
	}
}

// Lighthouses describes the last attempt to get the list of each lighthouse. changed is the number
// of new lists since the start.
func (n *Node) Lighthouses() (all []Lighthouse, changed uint64) {
	if n.fetcher == nil {
		return nil, 0
	}
	return n.fetcher.lighthouses(), n.fetcher.changed.Load()
}
