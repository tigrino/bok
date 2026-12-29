package transport

import (
	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/udp"
	"github.com/tigrino/bok/internal/codec"
	"log/slog"
	"net/netip"
	"time"
)

type Junk struct{ CountMin, CountMax, SizeMin, SizeMax int }

// Settings are valid if they come from package config. They must not be changed
// after they were passed to New or Apply.
type Settings struct {
	Keys        []*codec.Key     // 1 to 4, the first one is used for sending
	PublicAddrs []netip.AddrPort // port 0 means the port of the socket
	MaxDatagram int
	PaddingMax  int
	Junk        Junk
}

type Clock interface {
	Now() time.Time        // wall clock only, no monotonic reading
	Uptime() time.Duration // monotonic, since an arbitrary fixed point before New
}

type Random interface {
	Nonce() [codec.NonceLen]byte
	IntN(n int) int // evenly distributed in [0, n), n > 0
}

func SystemClock() Clock   { panic("stub") }
func SystemRandom() Random { panic("stub") }

type Deps struct {
	Log     *slog.Logger
	Metrics metrics.Registry
	Clock   Clock
	Random  Random
}

type Transport struct { /* unexported */
}

func New(s *Settings, d Deps) *Transport      { panic("stub") }
func (t *Transport) Wrap(u udp.Conn) udp.Conn { panic("stub") }
func (t *Transport) Apply(s *Settings)        { panic("stub") }
func (t *Transport) Status() Status           { panic("stub") }

func Routable(a netip.Addr) bool { panic("stub") }

type KeyStatus struct {
	Fingerprint string `json:"fingerprint"`
	Sending     bool   `json:"sending"`
	Received    int64  `json:"received"`
}

type AddrStatus struct {
	Addr     netip.AddrPort `json:"addr"`
	Routable bool           `json:"routable"`
}

type Status struct {
	Keys        []KeyStatus      `json:"keys"`
	PublicAddrs []AddrStatus     `json:"public_addrs"`
	Counters    map[string]int64 `json:"counters"`
}
