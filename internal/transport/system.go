package transport

import (
	"crypto/rand"
	mathrand "math/rand/v2"
	"time"

	"github.com/tigrino/bok/internal/codec"
)

// Clock is the source of time. The two methods are separate, because a time.Time with
// a chosen monotonic part cannot be created, and tests of clock changes need one.
type Clock interface {
	// Now returns the wall clock without a monotonic reading. With one,
	// time.Time.Sub would use it and hide every change of the clock.
	Now() time.Time
	// Uptime is not affected by changes of the wall clock and never goes back. It counts
	// from any fixed point before New. Where the system allows it, it includes the time
	// during which the system sleeps, so that nonces expire together with their packets
	// and the calculated start of the node does not move.
	Uptime() time.Duration
}

// Random is the source of random numbers.
type Random interface {
	// Nonce must be unpredictable and never repeat.
	Nonce() [codec.NonceLen]byte
	// IntN returns an evenly distributed number in [0, n), n > 0.
	IntN(n int) int
}

// SystemClock returns the clock of the operating system. Its uptime starts at 0 now.
func SystemClock() Clock { return systemClock{newUptime()} }

type systemClock struct{ uptimer }

func (systemClock) Now() time.Time { return time.Now().Round(0) }

// uptimer is the part of the system clock that depends on the platform.
type uptimer interface{ Uptime() time.Duration }

// goUptime uses the monotonic clock of Go. On some systems it stops during sleep.
type goUptime struct{ start time.Time }

func newGoUptime() uptimer { return goUptime{start: time.Now()} }

func (u goUptime) Uptime() time.Duration { return time.Since(u.start) }

// SystemRandom returns the random numbers of the operating system for nonces, and
// faster ones for sizes and counts, which are visible on the wire anyway.
func SystemRandom() Random { return systemRandom{} }

type systemRandom struct{}

func (systemRandom) Nonce() (n [codec.NonceLen]byte) {
	rand.Read(n[:]) // never fails, the runtime ends the program instead
	return n
}

func (systemRandom) IntN(n int) int { return mathrand.IntN(n) }
