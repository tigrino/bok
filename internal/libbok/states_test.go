//go:build linux

package libbok

import (
	"errors"
	"math/rand/v2"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rcrowley/go-metrics"
)

// gate stops a node at a certain point until the test opens it.
type gate struct{ reached, open chan struct{} }

func newGate() gate { return gate{make(chan struct{}), make(chan struct{})} }

func (g gate) pass() error {
	close(g.reached)
	<-g.open
	return nil
}

func (g gate) await(t *testing.T) {
	t.Helper()
	select {
	case <-g.reached:
	case <-time.After(patience):
		t.Fatal("the node does not get to the gate")
	}
}

// async runs a call that is expected to block and returns the channel with its result.
func async(call func() string) <-chan string {
	result := make(chan string, 1)
	go func() { result <- call() }()
	return result
}

func blocked(t *testing.T, name string, result <-chan string) {
	t.Helper()
	select {
	case r := <-result:
		t.Errorf("%s returned %q, it should wait", name, r)
	case <-time.After(30 * time.Millisecond):
	}
}

func returns(t *testing.T, name string, result <-chan string, want string) {
	t.Helper()
	select {
	case got := <-result:
		if got != want {
			t.Errorf("%s returned %q, want %q", name, got, want)
		}
	case <-time.After(patience):
		t.Fatalf("%s does not return\n%s", name, stacks())
	}
}

func (n *testNode) stop() string { n.Stop(); return "" }

func (n *testNode) reload() string { return n.Reload(n.config, n.key, n.id.pki()) }

// refusedStart starts the node a second time, which must close the new descriptor only.
func (n *testNode) refusedStart(t *testing.T) {
	t.Helper()
	fd, other := newTun(t)
	defer other.Close()
	if got := n.Start(n.config, n.key, n.id.pki(), fd, -1); got != "a node is already running" {
		t.Errorf("start: %q", got)
	}
	occupy(t, fd)()
}

func TestWithoutNode(t *testing.T) {
	n := newTestNode(t, hooks{})
	n.Stop()
	n.Rebind()
	if got := n.Wait(); got != "" {
		t.Errorf("wait: %q", got)
	}
	if got := n.reload(); got != "no node is running" {
		t.Errorf("reload: %q", got)
	}
	want := `{"state":"stopped","reason":null,"restart_required":false,"log_dropped":0,"bok":null,"peers":[],"names":null}`
	if got := n.Status(); got != want {
		t.Errorf("status: %s", got)
	}
	n.mustStart()
}

func TestWhileStarting(t *testing.T) {
	g := newGate()
	n := newTestNode(t, hooks{create: g.pass})
	started := async(n.start)
	g.await(t)

	n.refusedStart(t)
	if got := n.reload(); got != "no node is running" {
		t.Errorf("reload: %q", got)
	}
	n.Rebind()
	if s := n.status(); s.State != starting || s.Bok != nil || len(s.Peers) != 0 {
		t.Errorf("status: %+v", s)
	}
	waiting := async(n.Wait)
	blocked(t, "wait", waiting)

	close(g.open)
	returns(t, "start", started, "")
	blocked(t, "wait", waiting)
	n.Stop()
	returns(t, "wait", waiting, "")
}

func TestWhileRunning(t *testing.T) {
	n := newTestNode(t, hooks{})
	n.mustStart()
	n.refusedStart(t)
	n.Rebind()
	if got := n.reload(); got != "" {
		t.Errorf("reload: %q", got)
	}
	s := n.status()
	if s.State != running || s.Reason != nil || s.Bok == nil || s.Peers == nil {
		t.Errorf("status: %+v", s)
	}
	waiting := async(n.Wait)
	blocked(t, "wait", waiting)
	n.Stop()
	if got := n.state(); got != stopped {
		t.Errorf("state after stop: %s", got)
	}
	returns(t, "wait", waiting, "")
	occupy(t, n.fd)()
}

// TestWhileStopping holds a node in this state by a reload that does not end.
func TestWhileStopping(t *testing.T) {
	n := newTestNode(t, hooks{})
	n.mustStart()
	r := n.running()
	r.reloading.Lock()

	stops := []<-chan string{async(n.stop), async(n.stop)}
	await(t, "state stopping", func() bool { return n.state() == stopping })
	stops = append(stops, async(n.stop))
	waiting := async(n.Wait)
	n.refusedStart(t)
	n.Rebind()
	if got := n.reload(); got != "no node is running" {
		t.Errorf("reload: %q", got)
	}
	if s := n.status(); s.State != stopping || s.Bok != nil || len(s.Peers) != 0 {
		t.Errorf("status: %+v", s)
	}
	blocked(t, "wait", waiting)
	for _, s := range stops {
		blocked(t, "stop", s)
	}
	if !isOpen(n.fd) {
		t.Error("the node was closed during the reload")
	}

	r.reloading.Unlock()
	for _, s := range stops {
		returns(t, "stop", s, "")
	}
	returns(t, "wait", waiting, "")
	occupy(t, n.fd)()
}

func TestStopDuringStart(t *testing.T) {
	for _, stage := range []string{"create", "activate"} {
		t.Run(stage, func(t *testing.T) {
			g := newGate()
			h := hooks{create: g.pass}
			if stage == "activate" {
				h = hooks{activate: g.pass}
			}
			n := newTestNode(t, h)
			started := async(n.start)
			g.await(t)
			waiting := async(n.Wait)
			stops := []<-chan string{async(n.stop), async(n.stop)}
			for _, s := range stops {
				blocked(t, "stop", s)
			}
			if got := n.state(); got != starting {
				t.Errorf("state: %s", got)
			}
			close(g.open)
			returns(t, "start", started, "stopped during the start")
			for _, s := range stops {
				returns(t, "stop", s, "")
			}
			returns(t, "wait", waiting, "")
			if got := n.Wait(); got != "" {
				t.Errorf("later wait: %q", got)
			}
			occupy(t, n.fd)()
		})
	}
}

// TestStopDuringFailingStart expects the error of the start and not that of the stop.
func TestStopDuringFailingStart(t *testing.T) {
	g := newGate()
	n := newTestNode(t, hooks{create: func() error { g.pass(); return errors.New("no device") }})
	started := async(n.start)
	g.await(t)
	stopped := async(n.stop)
	blocked(t, "stop", stopped)
	close(g.open)
	returns(t, "start", started, "Failed to get a tun/tap device: no device")
	returns(t, "stop", stopped, "")
}

func TestNodeEndsByItself(t *testing.T) {
	n := newTestNode(t, hooks{})
	n.mustStart()
	waiting := async(n.Wait)
	n.other.Close()
	reason := <-waiting
	if reason == "" {
		t.Fatal("no reason")
	}
	for range 2 {
		if got := n.Wait(); got != reason {
			t.Errorf("later wait: %q, want %q", got, reason)
		}
	}
	if s := n.status(); s.State != stopped || s.Reason == nil || *s.Reason != reason {
		t.Errorf("status: %+v", s)
	}
	verify := occupy(t, n.fd)
	n.Stop()
	n.Rebind()
	if got := n.Wait(); got != reason {
		t.Errorf("wait after stop: %q", got)
	}
	verify()
	if !strings.Contains(n.logText(), `msg="Stopped because of a fatal error"`) {
		t.Error("the reason is not in the log")
	}

	// The next start clears the reason, also if it fails.
	good := n.config
	n.config = ""
	if n.start() == "" {
		t.Fatal("started without a configuration")
	}
	if got := n.Wait(); got != "" {
		t.Errorf("wait after a failed start: %q", got)
	}
	n.config = good
	n.mustStart()
}

// TestWaitersOfEarlierRun: the next run has begun before the waiters of the first one wake up.
func TestWaitersOfEarlierRun(t *testing.T) {
	n := newTestNode(t, hooks{})
	for range 20 {
		n.mustStart()
		first := n.running()
		var waiters []<-chan string
		for range 4 {
			waiters = append(waiters, async(n.Wait))
		}
		// Each waiter must have found the first run.
		blocked(t, "wait", waiters[0])
		n.other.Close()
		await(t, "end of the first run", func() bool { return n.running() == nil })
		for n.start() != "" {
		}
		second := n.running()
		if second == nil || second == first {
			t.Fatal("the second run does not exist")
		}
		for _, w := range waiters {
			select {
			case reason := <-w:
				if reason == "" {
					t.Error("a waiter lost the reason")
				}
			case <-time.After(patience):
				t.Fatal("a waiter of the first run waits for the second")
			}
		}
		if n.running() != second {
			t.Fatal("the second run was stopped")
		}
		n.Stop()
	}
}

func TestPanics(t *testing.T) {
	boom := func() error { panic("boom") }
	for name, h := range map[string]hooks{"create": {create: boom}, "activate": {activate: boom}} {
		t.Run(name, func(t *testing.T) {
			n := newTestNode(t, h)
			for range 3 {
				if got := n.start(); got != "internal error: boom" {
					t.Fatalf("start: %q", got)
				}
				if got := n.state(); got != stopped {
					t.Fatalf("state: %s", got)
				}
				if got := n.Wait(); got != "" {
					t.Errorf("wait: %q", got)
				}
				n.Stop()
				if name == "activate" {
					occupy(t, n.fd)()
				}
			}
			n.newDevice = newLibrary(hooks{}).newDevice
			n.mustStart()
		})
	}
}

// TestPanicInStop: the state must not stay at stopping for ever.
func TestPanicInStop(t *testing.T) {
	first := true
	n := newTestNode(t, hooks{close: func() error {
		if first {
			first = false
			panic("boom")
		}
		return nil
	}})
	n.mustStart()
	within(t, "stop", n.Stop)
	if got := n.Wait(); got != "internal error: boom" {
		t.Errorf("wait: %q", got)
	}
	occupy(t, n.fd)()
	n.mustStart()
}

func TestRepeatedStarts(t *testing.T) {
	n := newTestNode(t, hooks{})
	n.mustStart()
	n.Stop()
	n.other.Close()
	goroutines, files := settled(t), len(openFiles(t))
	for range 20 {
		n.mustStart()
		n.Rebind()
		n.Stop()
		n.other.Close()
		if got := n.state(); got != stopped {
			t.Fatalf("state: %s", got)
		}
	}
	for range 20 {
		if got := n.Check(n.config, n.key, n.id.pki()); strings.Contains(got, `"error"`) {
			t.Fatal(got)
		}
	}
	n.config = "bok: 1"
	for range 20 {
		if n.start() == "" {
			t.Fatal("started with a broken configuration")
		}
		n.other.Close()
	}
	await(t, "goroutines to end", func() bool { return runtime.NumGoroutine() <= goroutines })
	if now := openFiles(t); len(now) != files {
		t.Errorf("%d descriptors, before %d: %s", len(now), files, now)
	}
	metrics.DefaultRegistry.UnregisterAll()
}

// TestDisorder calls everything from many threads. Whatever the order is, nothing may hang
// and at the end everything must be closed.
func TestDisorder(t *testing.T) {
	n := newTestNode(t, hooks{})
	n.mustStart()
	n.Stop()
	n.other.Close()
	goroutines, files := settled(t), len(openFiles(t))

	other := newNetworkKey()
	pki := n.id.pki()
	calls := []func(){
		func() {
			fd, peer := newTun(t)
			err := n.Start(n.config, n.key, pki, fd, int(n.log.Fd()))
			if err == "" && rand.IntN(3) > 0 {
				// The node ends by itself if nobody stops it before. At the end of the
				// test, the threads that stop nodes may already be gone.
				time.AfterFunc(time.Duration(rand.IntN(20))*time.Millisecond, func() { peer.Close() })
				n.Wait()
			}
			peer.Close()
		},
		n.Stop,
		n.Rebind,
		func() { n.Status() },
		func() { n.Reload(n.config, other, pki) },
		func() { n.Reload("bok: 1", n.key, pki) },
		func() { n.Check(n.config, n.key, pki) },
	}
	var all sync.WaitGroup
	end := time.Now().Add(3 * time.Second)
	for range 3 {
		for _, call := range calls {
			all.Go(func() {
				for time.Now().Before(end) {
					call()
					time.Sleep(time.Duration(rand.IntN(3000)) * time.Microsecond)
				}
			})
		}
	}
	within(t, "one of the calls", all.Wait)
	within(t, "stop", n.Stop)
	within(t, "wait", func() { n.Wait() })
	if got := n.state(); got != stopped {
		t.Errorf("state: %s", got)
	}
	await(t, "goroutines to end", func() bool { return runtime.NumGoroutine() <= goroutines })
	await(t, "descriptors to be closed", func() bool { return len(openFiles(t)) <= files })
}
