//go:build linux

package libbok

import (
	"log/slog"
	"net/netip"
	"sync"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/config"

	"github.com/tigrino/bok/internal/node"
)

type state string

const (
	stopped  state = "stopped"
	starting state = "starting"
	running  state = "running"
	stopping state = "stopping"
)

// run is one start of a node and everything until its end. Wait and Stop belong to the run
// that is current when they are called, and never act on a later one.
type run struct {
	logger *slog.Logger

	// Set during the start and constant when the state is running.
	log     *logWriter // nil without a log
	config  *config.C
	node    *node.Node
	control *nebula.Control
	device  deviceSettings // for which the app has created the tun device
	hosts   *nameRun       // nil unless it was started by StartNames
	updates *updateRun     // the same

	// next is what node reads at the start and in a reload. In a reload it is protected
	// by reloading.
	next *checked

	// reloading makes reloads exclusive, and is taken before anything is closed. A
	// callback of Nebula could otherwise use a closed descriptor. It is taken before
	// Library.mu.
	reloading sync.Mutex

	// These are protected by Library.mu.
	state       state
	abandoned   bool // Stop was called during the start
	restart     bool // Nebula has an option that only a new start applies
	changed     bool // the tun device no longer fits the configuration
	lighthouses map[netip.Addr]bool
	names       *nameSettings
	identity    identityOfRun
	// fetchUpdates is the permission in the settings. The user has to allow updates as well.
	fetchUpdates bool

	ending sync.Once
	done   chan struct{} // closed when everything is closed and the state is stopped
	reason string        // why the node has ended, constant once done is closed
}

// begin makes a new run the current one. It returns nil if there is one already.
func (l *Library) begin(hosts *nameRun) *run {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.current != nil {
		return nil
	}
	r := &run{state: starting, hosts: hosts, logger: slog.New(slog.DiscardHandler), done: make(chan struct{})}
	if hosts != nil {
		r.updates = newUpdateRun()
	}
	l.current, l.reason, l.log, l.lastNames = r, "", nil, nil
	return r
}

// watch waits for the end of a node that was started, whatever its cause is.
func (l *Library) watch(r *run) {
	// Nebula cancels this context before it closes anything.
	<-r.control.Context().Done()
	l.mu.Lock()
	r.state = stopping
	l.mu.Unlock()

	reason := ""
	if err := r.control.Wait(); err != nil {
		reason = clean(describe(err))
		r.logger.Error("Stopped because of a fatal error", "error", reason)
	} else {
		r.logger.Info("Goodbye")
	}
	l.finish(r, reason)
}

// shut stops a node in the state stopping. The rest is done by watch.
func (l *Library) shut(r *run) {
	defer catch(func(text string) {
		// Nebula did not get to the end, so watch would wait forever and with it Stop
		// and every later start.
		closeDevice(r.control)
		l.finish(r, text)
	})
	r.awaitReload()
	r.control.Stop()
}

// awaitReload waits for a reload in progress. No other can begin in the state stopping.
func (r *run) awaitReload() {
	r.reloading.Lock()
	defer r.reloading.Unlock()
}

func closeDevice(c *nebula.Control) {
	defer catch(func(string) {})
	c.Device().Close()
}

// finish closes what belongs to the library and ends the run. The state is stopped before
// anybody who waits for the end returns.
func (l *Library) finish(r *run, reason string) {
	r.ending.Do(func() {
		r.awaitReload()
		last := l.endNames(r)
		if r.log != nil {
			r.log.close()
		}
		clearNebulaMetrics()
		if r.updates != nil {
			r.updates.end()
		}

		l.mu.Lock()
		defer l.mu.Unlock()
		if r.abandoned {
			reason = "" // the caller of Start gets an error
		}
		r.reason = reason
		l.current, l.reason, l.lastNames = nil, reason, last
		close(r.done)
	})
}

// clearNebulaMetrics empties the registry of the process, to which every node of Nebula
// adds entries. Nothing in the library reads it.
func clearNebulaMetrics() {
	metrics.DefaultRegistry.UnregisterAll()
}

// Wait waits for the end of the current node and returns the reason if it was an error.
// Without a node, it returns the result of the last one at once.
func (l *Library) Wait() string {
	l.mu.Lock()
	r, reason := l.current, l.reason
	l.mu.Unlock()
	if r == nil {
		return reason
	}
	<-r.done
	return r.reason
}

// Stop stops the node and returns when everything is closed. A start in progress cannot be
// interrupted. It is undone as soon as Nebula has finished it.
func (l *Library) Stop() {
	l.mu.Lock()
	r := l.current
	if r == nil {
		l.mu.Unlock()
		return
	}
	before := r.state
	switch before {
	case starting:
		r.abandoned = true
	case running:
		r.state = stopping
	}
	l.mu.Unlock()

	if before == running {
		l.shut(r)
	}
	<-r.done
}

// Rebind tells the node that the network has changed.
func (l *Library) Rebind() {
	defer catch(func(string) {})
	if r := l.running(); r != nil {
		// Nebula ignores the call if the node has begun to stop meanwhile.
		r.control.RebindUDPServer()
		r.node.Rebind()
	}
}

// running returns nil in every other state.
func (l *Library) running() *run {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.current == nil || l.current.state != running {
		return nil
	}
	return l.current
}
