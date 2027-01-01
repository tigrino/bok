package node

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// watchFixture is a computer whose network exists only here.
type watchFixture struct {
	t *testing.T
	*networkWatcher
	log logBuffer

	mu      sync.Mutex
	sources map[string]string // address of a node -> own address
	lookups int
	changes int
	opened  int
	openErr error
	events  *fakeEvents
}

type fakeEvents struct {
	messages chan fakeEvent
	closed   chan struct{}
}

type fakeEvent struct {
	removed []netip.Addr
	err     error
}

func (e *fakeEvents) next() ([]netip.Addr, error) {
	select {
	case m := <-e.messages:
		return m.removed, m.err
	case <-e.closed:
		return nil, errors.New("closed")
	}
}

func (e *fakeEvents) close() { close(e.closed) }

const (
	homeLAN    = "192.168.77.70"
	farPeer    = "192.0.2.10"
	peerAtHome = "192.168.77.11"
)

// newWatchFixture must be called inside of synctest.Test.
func newWatchFixture(t *testing.T) *watchFixture {
	f := &watchFixture{t: t, sources: map[string]string{farPeer: homeLAN, peerAtHome: homeLAN}}
	f.networkWatcher = &networkWatcher{
		ways: ways{
			log: slog.New(slog.NewTextHandler(&f.log, nil)),
			source: func(to netip.Addr) netip.Addr {
				f.mu.Lock()
				defer f.mu.Unlock()
				f.lookups++
				source, _ := netip.ParseAddr(f.sources[to.String()])
				return source
			},
			remotes: func() (all []netip.Addr) {
				f.mu.Lock()
				defer f.mu.Unlock()
				for to := range f.sources {
					all = append(all, netip.MustParseAddr(to))
				}
				return all
			},
			changed: func() { f.mu.Lock(); f.changes++; f.mu.Unlock() },
		},
		open: func() (networkEvents, error) {
			f.opened++
			if f.openErr != nil {
				return nil, f.openErr
			}
			f.events = &fakeEvents{make(chan fakeEvent), make(chan struct{})}
			return f.events, nil
		},
	}
	return f
}

// route sets the own address for the way to all nodes. "" means no way.
func (f *watchFixture) route(source string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for to := range f.sources {
		f.sources[to] = source
	}
}

func (f *watchFixture) event(removed ...string) {
	var e fakeEvent
	for _, r := range removed {
		e.removed = append(e.removed, netip.MustParseAddr(r))
	}
	f.events.messages <- e
}

// want waits until everything is settled and compares the number of changes since the last call.
func (f *watchFixture) want(what string, changes int) {
	f.t.Helper()
	time.Sleep(settleMost + time.Second)
	synctest.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.changes != changes {
		f.t.Errorf("%s: %d changes, expected %d", what, f.changes, changes)
	}
	f.changes = 0
}

func inBubble(t *testing.T, test func(t *testing.T, f *watchFixture)) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer synctest.Wait()
		defer cancel()
		f := newWatchFixture(t)
		f.set(true)
		f.start(ctx)
		time.Sleep(time.Second)
		test(t, f)
	})
}

func TestWatchNetwork(t *testing.T) {
	inBubble(t, func(t *testing.T, f *watchFixture) {
		for range 30 {
			f.event("172.17.0.1", "fe80::1")
		}
		f.want("a container", 0)
		f.event()
		f.want("the same address again", 0)

		f.route("192.168.88.71")
		f.event(homeLAN)
		f.event()
		f.want("another network", 1)

		f.event("192.168.88.71")
		f.want("another network with the same address", 1)

		f.route("")
		f.event("192.168.88.71")
		f.want("no network", 0)
		time.Sleep(time.Hour)
		f.event()
		f.want("still no network", 0)
		f.route("192.168.88.71")
		f.event()
		f.want("the same network is back", 1)

		f.mu.Lock()
		f.sources[farPeer] = "10.1.2.3"
		f.mu.Unlock()
		f.event()
		f.want("another way to one node", 1)
		if log := f.log.take(); strings.Count(log, "\n") != 4 || strings.Count(log, `level=INFO msg="The network of this computer has changed"`) != 4 {
			t.Error(log)
		}
	})
}

// TestWatchSettles: a stream of messages is judged every two seconds, and the new network at most 0.5 s after
// the last message.
func TestWatchSettles(t *testing.T) {
	inBubble(t, func(t *testing.T, f *watchFixture) {
		f.mu.Lock()
		f.lookups = 0
		f.mu.Unlock()
		for range 1000 { // 100 seconds
			f.event()
			time.Sleep(100 * time.Millisecond)
		}
		f.want("many messages", 0)
		// Two nodes, and looks every two seconds.
		if f.lookups > 2*55 {
			t.Errorf("%d lookups", f.lookups)
		}
		f.route("192.168.88.71")
		f.event()
		time.Sleep(settleTime + time.Millisecond)
		synctest.Wait()
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.changes != 1 {
			t.Error("the change takes longer")
		}
	})
}

// TestWatchLearns: tunnels come and go without a message of the system.
func TestWatchLearns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer synctest.Wait()
		defer cancel()
		f := newWatchFixture(t)
		set := func(to, source string) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.sources[to] = source; source == "" {
				delete(f.sources, to)
			}
		}
		clear(f.sources)
		f.set(true)
		f.start(ctx)
		time.Sleep(time.Minute)
		set(farPeer, homeLAN)
		time.Sleep(firstLearn + time.Millisecond)
		set(farPeer, "192.168.88.71")
		f.event()
		f.want("the first tunnel is one second old", 1)

		set(peerAtHome, "10.1.2.3")
		f.event()
		f.want("a new tunnel that goes another way", 0)
		set(peerAtHome, "")
		time.Sleep(learnTime + time.Millisecond)
		set(peerAtHome, "10.1.2.4")
		f.event()
		f.want("the same after the tunnel has ended", 0)
	})
}

func TestWatchSwitch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		f := newWatchFixture(t)
		f.start(ctx)
		f.set(false)
		if f.opened != 0 {
			t.Error("it watches although it is switched off")
		}
		f.set(true)
		f.set(true)
		synctest.Wait()
		first := f.events
		f.set(false)
		<-first.closed
		f.set(true)
		if f.opened != 2 {
			t.Errorf("opened %d times", f.opened)
		}
		time.Sleep(time.Second)
		f.route("192.168.88.71")
		f.event()
		f.want("switched on again", 1)
		cancel()
		<-f.events.closed
		synctest.Wait()
		f.set(false)
		if log := f.log.take(); strings.Count(log, "\n") != 1 {
			t.Error(log)
		}
	})
}

// TestWatchFails: a failure is logged once, and nothing else happens.
func TestWatchFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newWatchFixture(t)
		f.openErr = errors.New("netlink: operation not permitted")
		f.set(true)
		f.start(t.Context())
		if log := f.log.take(); strings.Count(log, "\n") != 1 || !strings.Contains(log, `level=WARN msg="Changes of the network are not noticed" error="netlink: operation not permitted"`) {
			t.Error(log)
		}
	})
	inBubble(t, func(t *testing.T, f *watchFixture) {
		f.events.messages <- fakeEvent{err: errMissedEvents}
		f.want("lost messages", 0)
		f.route("192.168.88.71")
		f.events.messages <- fakeEvent{err: errMissedEvents}
		f.want("lost messages with a change", 1)
		if log := f.log.take(); strings.Count(log, "level=WARN") != 1 {
			t.Error(log)
		}
		f.events.messages <- fakeEvent{err: errors.New("boom")}
		<-f.events.closed
		synctest.Wait()
		if log := f.log.take(); strings.Count(log, "\n") != 1 || !strings.Contains(log, `msg="Changes of the network are not noticed any more" error=boom`) {
			t.Error(log)
		}
	})
}
