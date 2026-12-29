package transport

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rcrowley/go-metrics"

	"github.com/tigrino/bok/internal/codec"
)

// pausingRegistry lets a test run something else in the middle of Apply, which uses
// the registry between reading the old state and storing the new one, and again after
// that.
type pausingRegistry struct {
	metrics.Registry
	onRegister, onUnregister atomic.Pointer[func()]
}

func (r *pausingRegistry) GetOrRegister(name string, m any) any {
	if f := r.onRegister.Swap(nil); f != nil {
		(*f)()
	}
	return r.Registry.GetOrRegister(name, m)
}

func (r *pausingRegistry) Unregister(name string) {
	if f := r.onUnregister.Swap(nil); f != nil {
		(*f)()
	}
	r.Registry.Unregister(name)
}

// meanwhile returns a function that starts f and gives it the time to finish, which it
// only can if nothing makes it wait for its caller.
func meanwhile(f func()) (start *func(), done chan struct{}) {
	done = make(chan struct{})
	run := func() {
		go func() {
			defer close(done)
			f()
		}()
		select {
		case <-done:
		case <-time.After(100 * time.Millisecond):
		}
	}
	return &run, done
}

func newPausingTransport(s *Settings) (*Transport, *pausingRegistry) {
	d, _, _, _ := newDeps(0)
	r := &pausingRegistry{Registry: d.Metrics}
	d.Metrics = r
	return New(s, d), r
}

// The first socket appears while a reload is being applied. The reload has already
// read that the port is unknown and must not overwrite it with that.
func TestWrapDuringApply(t *testing.T) {
	s := testSettings([]*codec.Key{testKey(t, 0)}, netip.AddrPortFrom(ownRoutable.Addr(), 0))
	tr, registry := newPausingTransport(s)
	wrap, done := meanwhile(func() { tr.Wrap(newTestSocket()) })
	registry.onRegister.Store(wrap)
	tr.Apply(s)
	<-done
	if got := tr.Status().PublicAddrs[0].Addr; got != ownRoutable {
		t.Errorf("address %v, want %v", got, ownRoutable)
	}
}

// A second reload brings a key back while the first one is removing its counter.
func TestApplyDuringApply(t *testing.T) {
	k1, k2 := testKey(t, 0), testKey(t, 1)
	tr, registry := newPausingTransport(testSettings([]*codec.Key{k1}))
	again, done := meanwhile(func() { tr.Apply(testSettings([]*codec.Key{k2, k1})) })
	registry.onUnregister.Store(again)
	tr.Apply(testSettings([]*codec.Key{k2}))
	<-done
	st := tr.active.Load()
	for i, k := range []*codec.Key{k2, k1} {
		if got := registry.Get(keyCounterName(k)); got == nil || got != any(st.received[i]) {
			t.Errorf("key %d counts with %v, but %v is registered", i+1, st.received[i], got)
		}
	}
}
