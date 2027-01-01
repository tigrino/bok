package transport

import (
	"net/netip"
	"slices"

	"github.com/rcrowley/go-metrics"

	"github.com/tigrino/bok/internal/codec"
)

// Junk describes the decoys that are sent before a handshake. SizeMin and SizeMax
// also apply to the decoys that replace punches.
type Junk struct{ CountMin, CountMax, SizeMin, SizeMax int }

// Settings are valid if they come from package config. They must not be changed
// after they were passed to New or Apply.
type Settings struct {
	Keys        []*codec.Key     // 1 to 4, the first one is used for sending
	PublicAddrs []netip.AddrPort // port 0 means the port of the socket
	MaxDatagram int
	PaddingMax  int
	Junk        Junk

	// WatchNetwork is for package node: whether the node notices changes of the network itself.
	WatchNetwork bool
}

// state is what sending and receiving need from the settings. It is never changed.
// A reload replaces it as a whole, so that no packet sees a mix of old and new.
type state struct {
	settings *Settings
	received []metrics.Counter // one per key, in the same order
	public   []AddrStatus

	// restricted is separate from the length of routable: if the port of the socket
	// is unknown, entries without a port are missing there, and an empty map must
	// not turn the check of the destination off.
	restricted bool
	routable   map[uint32]bool // by codec.DestHash of the allowed destinations
}

// newState registers the counters of new keys. A key that is already registered
// keeps its counter. port is 0 as long as the port of the socket is unknown.
func newState(s *Settings, port uint16, registry metrics.Registry) *state {
	st := &state{
		settings:   s,
		received:   make([]metrics.Counter, 0, len(s.Keys)),
		public:     make([]AddrStatus, 0, len(s.PublicAddrs)),
		restricted: len(s.PublicAddrs) > 0,
		routable:   make(map[uint32]bool, len(s.PublicAddrs)),
	}
	for _, k := range s.Keys {
		st.received = append(st.received, metrics.GetOrRegisterCounter(keyCounterName(k), registry))
	}
	for _, ap := range s.PublicAddrs {
		if ap.Port() == 0 {
			ap = netip.AddrPortFrom(ap.Addr(), port)
		}
		ap = netip.AddrPortFrom(codec.CanonicalAddr(ap.Addr()), ap.Port())
		a := AddrStatus{Addr: ap, Routable: Routable(ap.Addr())}
		st.public = append(st.public, a)
		if ap.Port() == 0 {
			continue
		}
		hash := codec.DestHash(ap)
		st.routable[hash] = st.routable[hash] || a.Routable
	}
	return st
}

// sendKey returns the key that disguises everything this node sends.
func (st *state) sendKey() *codec.Key { return st.settings.Keys[0] }

// hasKey reports whether a key with this counter name is in use.
func (st *state) hasKey(counterName string) bool {
	return slices.ContainsFunc(st.settings.Keys, func(k *codec.Key) bool {
		return keyCounterName(k) == counterName
	})
}
