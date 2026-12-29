package transport

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/ratelimit"
)

// messages writes the log lines of this package. Strangers and broken peers can cause
// most of them, so each line has its own limit of one per minute. No line contains a
// key, a nonce or the content of a packet.
type messages struct {
	log *slog.Logger

	foreignLimit, wrongTimeLimit, beforeStartLimit *ratelimit.Limiter
	destinationLimit, replayedLimit, heldLimit     *ratelimit.Limiter
	cacheFullLimit, clockStepLimit                 *ratelimit.Limiter
}

func newMessages(log *slog.Logger) *messages {
	return &messages{
		log:              log.With("subsystem", "bok"),
		foreignLimit:     oncePerMinute(),
		wrongTimeLimit:   oncePerMinute(),
		beforeStartLimit: oncePerMinute(),
		destinationLimit: oncePerMinute(),
		replayedLimit:    oncePerMinute(),
		heldLimit:        oncePerMinute(),
		cacheFullLimit:   oncePerMinute(),
		clockStepLimit:   oncePerMinute(),
	}
}

func oncePerMinute() *ratelimit.Limiter {
	l, _ := ratelimit.New(1, time.Minute) // fails only for periods of many years
	return l
}

// allowed returns the logger if a line may be written now. The arguments of the line
// must be built after this call, since building them allocates memory. A level that is
// turned off must not use up the limit or count as suppressed.
func (m *messages) allowed(limit *ratelimit.Limiter, level slog.Level) (*slog.Logger, bool) {
	if !m.log.Enabled(context.Background(), level) {
		return nil, false
	}
	return logging.RateLimited(m.log, limit)
}

func (m *messages) foreign(from netip.AddrPort, size int) {
	if l, ok := m.allowed(m.foreignLimit, slog.LevelDebug); ok {
		l.Debug("Dropped a packet that is not from this network", "udpAddr", from, "size", size)
	}
}

func (m *messages) wrongTime(from netip.AddrPort, seconds int64) {
	if l, ok := m.allowed(m.wrongTimeLimit, slog.LevelWarn); ok {
		l.Warn("Dropped a packet with a wrong time, check the clocks of both nodes",
			"udpAddr", from, "seconds", seconds)
	}
}

func (m *messages) beforeStart(from netip.AddrPort) {
	if l, ok := m.allowed(m.beforeStartLimit, slog.LevelInfo); ok {
		l.Info("Dropped a packet from before the start of this node", "udpAddr", from)
	}
}

func (m *messages) destination(from netip.AddrPort) {
	if l, ok := m.allowed(m.destinationLimit, slog.LevelWarn); ok {
		l.Warn("Dropped a packet sent to an address that is not in bok.public_addrs", "udpAddr", from)
	}
}

func (m *messages) replayed(from netip.AddrPort) {
	if l, ok := m.allowed(m.replayedLimit, slog.LevelInfo); ok {
		l.Info("Dropped a repeated packet", "udpAddr", from)
	}
}

func (m *messages) errorHeld(to netip.AddrPort) {
	if l, ok := m.allowed(m.heldLimit, slog.LevelDebug); ok {
		l.Debug("Held back a recv_error", "udpAddr", to)
	}
}

func (m *messages) cacheFull(dropped int) {
	if l, ok := m.allowed(m.cacheFullLimit, slog.LevelWarn); ok {
		l.Warn("Replay cache is full, dropped the oldest entries", "dropped", dropped)
	}
}

func (m *messages) clockStep(step time.Duration) {
	if l, ok := m.allowed(m.clockStepLimit, slog.LevelWarn); ok {
		l.Warn("The local clock was changed or the system was suspended",
			"seconds", int64(step.Round(time.Second)/time.Second))
	}
}

// noPort is written at the start only and needs no limit.
func (m *messages) noPort(err error) {
	m.log.Error("Cannot find out the port of the socket, entries of bok.public_addrs without a port match nothing",
		"error", err)
}
