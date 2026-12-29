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
	// Uptime is monotonic and counts from any fixed point before New.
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
func SystemClock() Clock { return systemClock{start: time.Now()} }

type systemClock struct{ start time.Time }

func (systemClock) Now() time.Time          { return time.Now().Round(0) }
func (c systemClock) Uptime() time.Duration { return time.Since(c.start) }

// SystemRandom returns the random numbers of the operating system for nonces, and
// faster ones for sizes and counts, which are visible on the wire anyway.
func SystemRandom() Random { return systemRandom{} }

type systemRandom struct{}

func (systemRandom) Nonce() (n [codec.NonceLen]byte) {
	rand.Read(n[:]) // never fails, the runtime ends the program instead
	return n
}

func (systemRandom) IntN(n int) int { return mathrand.IntN(n) }
