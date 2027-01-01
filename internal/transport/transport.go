package transport

import (
	"log/slog"
	"sync"
	"sync/atomic"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/udp"
)

// Deps are the parts of the environment that a Transport uses. All are required.
type Deps struct {
	Log     *slog.Logger
	Metrics metrics.Registry
	Clock   Clock
	Random  Random
}

// Transport holds the state that all sockets of the process share. A packet may
// arrive on any of them, while Nebula sends its error messages through the first.
type Transport struct {
	log      *messages
	registry metrics.Registry
	clock    Clock
	random   Random
	counters *counters
	guard    *guard
	bursts   burstTable
	arrivals arrivals
	buffers  sync.Pool // *[]byte for sealed datagrams

	active atomic.Pointer[state]

	// setup makes Wrap and Apply exclusive, because a reload can arrive before the
	// first socket exists. It also protects port.
	setup sync.Mutex
	port  uint16 // of the sockets, 0 until the first one is known
}

// New returns a Transport that uses the given settings. Packets stamped before
// this call are rejected, because no earlier nonce is known.
func New(s *Settings, d Deps) *Transport {
	c := newCounters(d.Metrics)
	t := &Transport{
		log:      newMessages(d.Log),
		registry: d.Metrics,
		clock:    d.Clock,
		random:   d.Random,
		counters: c,
		guard:    newGuard(d.Clock.Now(), d.Clock.Uptime(), c.nonces),
	}
	t.buffers.New = func() any {
		b := make([]byte, 0, sealBufferLen)
		return &b
	}
	t.active.Store(newState(s, 0, d.Metrics))
	return t
}

// Wrap returns a socket that disguises everything sent through u and restores
// everything received from it. It has the type that udp.WrapListener needs.
func (t *Transport) Wrap(u udp.Conn) udp.Conn {
	t.learnPort(u)
	c := &conn{t: t, socket: u}
	if s, ok := u.(shutdowner); ok {
		return &shutdownConn{conn: c, shutdowner: s}
	}
	return c
}

// learnPort asks the first socket for its port. Nebula opens all others on the
// same one.
func (t *Transport) learnPort(u udp.Conn) {
	t.setup.Lock()
	defer t.setup.Unlock()
	if t.port != 0 {
		return
	}
	local, err := u.LocalAddr()
	if err != nil {
		t.log.noPort(err)
		return
	}
	t.port = local.Port()
	t.active.Store(newState(t.active.Load().settings, t.port, t.registry))
}

// Apply replaces the settings of all sockets at once. The replay cache, the table
// of recent handshakes and the counters stay as they are, except that the counters
// of removed keys disappear.
func (t *Transport) Apply(s *Settings) {
	t.setup.Lock()
	defer t.setup.Unlock()
	old := t.active.Load()
	next := newState(s, t.port, t.registry)
	t.active.Store(next)
	for _, k := range old.settings.Keys {
		if name := keyCounterName(k); !next.hasKey(name) {
			t.registry.Unregister(name)
		}
	}
}
