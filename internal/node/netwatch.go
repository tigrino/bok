package node

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/slackhq/nebula"
)

const (
	// A change of the network is many messages. They are judged when there was none for settleTime, or after
	// settleMost, so that a computer whose routes change all the time has little work.
	settleTime = 500 * time.Millisecond
	settleMost = 2 * time.Second
	// learnTime is how often new tunnels are noticed, and firstLearn as long as there is none.
	learnTime  = 10 * time.Second
	firstLearn = time.Second
)

// networkEvents are the messages of the system about addresses and routes.
type networkEvents interface {
	// next waits for a message and returns the addresses that were removed, often none. After
	// errMissedEvents it can be called again, after any other error it cannot.
	next() (removed []netip.Addr, err error)
	close()
}

// networkWatcher finds out whether the way from this computer to the other nodes has changed (DESIGN 18.7).
// A message of the system is only an occasion to look. What counts is the address from which the system would
// send to each node with which there is a tunnel. So a container, a bridge or another VPN changes nothing.
type networkWatcher struct {
	ways // what each run begins with
	open func() (networkEvents, error)

	mu     sync.Mutex
	node   context.Context    // nil until the node runs
	cancel context.CancelFunc // nil unless it is watching
	isOn   bool
}

// ways belongs to one goroutine.
type ways struct {
	log     *slog.Logger
	source  func(to netip.Addr) netip.Addr // invalid if there is no way
	remotes func() []netip.Addr            // of all tunnels that are not relayed
	changed func()
	known   map[netip.Addr]*way
}

// way is how the system reaches another node.
type way struct {
	source netip.Addr
	isLost bool // there was none, or its address was removed
}

// set switches the watching on or off, also before the node runs.
func (w *networkWatcher) set(isOn bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.isOn = isOn
	w.apply()
}

// start is called when the node runs. ctx ends with it.
func (w *networkWatcher) start(ctx context.Context) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.node = ctx
	w.apply()
}

// apply needs mu.
func (w *networkWatcher) apply() {
	switch {
	case w.node == nil || w.isOn == (w.cancel != nil):
	case !w.isOn:
		w.cancel()
		w.cancel = nil
	default:
		events, err := w.open()
		if err != nil {
			w.log.Warn("Changes of the network are not noticed", "error", err)
			return
		}
		ctx, cancel := context.WithCancel(w.node)
		w.cancel = cancel
		watched := w.ways
		go watched.run(ctx, events)
	}
}

// run works until ctx ends or the system sends no messages any more. It closes events.
func (w *ways) run(ctx context.Context, events networkEvents) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	context.AfterFunc(ctx, events.close) // ends next
	messages := make(chan []netip.Addr)
	go func() {
		defer close(messages)
		w.read(ctx, events, messages)
	}()

	w.known = make(map[netip.Addr]*way)
	w.learn()
	learn := time.NewTimer(firstLearn)
	defer learn.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-learn.C:
			w.learn()
		case removed, ok := <-messages:
			if !ok {
				return
			}
			w.remove(removed)
			if !w.settle(ctx, messages) {
				return
			}
			if w.check() {
				w.log.Info("The network of this computer has changed")
				w.changed()
			}
			w.learn()
		}
		if len(w.known) == 0 {
			learn.Reset(firstLearn)
		} else {
			learn.Reset(learnTime)
		}
	}
}

// read passes the messages on. They may come faster than they are needed.
func (w *ways) read(ctx context.Context, events networkEvents, messages chan<- []netip.Addr) {
	hasMissed := false
	for {
		removed, err := events.next()
		if ctx.Err() != nil {
			return
		}
		if err != nil && err != errMissedEvents {
			w.log.Warn("Changes of the network are not noticed any more", "error", err)
			return
		}
		if err != nil && !hasMissed {
			hasMissed = true
			w.log.Warn("The system sends more messages about the network than can be read, some are lost")
		}
		select {
		case messages <- removed:
		case <-ctx.Done():
			return
		}
	}
}

// settle takes further messages until there are none for a while. It returns false if the node ends.
func (w *ways) settle(ctx context.Context, messages <-chan []netip.Addr) bool {
	most := time.NewTimer(settleMost)
	defer most.Stop()
	quiet := time.NewTimer(settleTime)
	defer quiet.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-most.C:
			return true
		case <-quiet.C:
			return true
		case removed, ok := <-messages:
			if !ok {
				return true // what was noticed still counts
			}
			w.remove(removed)
			quiet.Reset(settleTime)
		}
	}
}

// learn notes the ways to new nodes, and forgets those to nodes without a tunnel. A way that is lost stays,
// so that its return is noticed even if all tunnels have ended meanwhile.
func (w *ways) learn() {
	present := make(map[netip.Addr]bool)
	for _, to := range w.remotes() {
		present[to] = true
		if w.known[to] == nil {
			if source := w.source(to); source.IsValid() {
				w.known[to] = &way{source: source}
			}
		}
	}
	for to, way := range w.known {
		if !present[to] && !way.isLost {
			delete(w.known, to)
		}
	}
}

// remove notes that addresses of this computer were removed. If one of them comes back soon, this can be
// another network with the same addresses, or the same one after an interruption.
func (w *ways) remove(addrs []netip.Addr) {
	for _, a := range addrs {
		for _, way := range w.known {
			if way.source == a {
				way.isLost = true
			}
		}
	}
}

// check reports whether there is another way to one of the nodes than before. Without any way it waits for
// the next one.
func (w *ways) check() (isChanged bool) {
	for to, way := range w.known {
		source := w.source(to)
		switch {
		case !source.IsValid():
			way.isLost = true
		case way.isLost || source != way.source:
			way.source, way.isLost = source, false
			isChanged = true
		}
	}
	return isChanged
}

// newNetworkWatcher returns nil if the node has no use for it. A lighthouse waits for the others, which know
// its address from their configuration.
func (n *Node) newNetworkWatcher(c *nebula.Control) *networkWatcher {
	if openNetworkEvents == nil || n.options.Config.GetBool("lighthouse.am_lighthouse", false) {
		return nil
	}
	mark := n.options.Config.GetInt("listen.so_mark", 0)
	return &networkWatcher{open: openNetworkEvents, ways: ways{
		log:    n.log,
		source: func(to netip.Addr) netip.Addr { return sourceFor(to, mark) },
		remotes: func() (addrs []netip.Addr) {
			for _, h := range c.ListHostmapHosts(false) {
				if h.CurrentRemote.IsValid() {
					addrs = append(addrs, h.CurrentRemote.Addr().Unmap())
				}
			}
			return addrs
		},
		changed: func() {
			c.RebindUDPServer()
			n.Rebind()
		},
	}}
}
