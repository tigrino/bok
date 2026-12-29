package transport

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestSystemClock(t *testing.T) {
	c := SystemClock()
	// With a monotonic reading, == would be false.
	if now := c.Now(); now != now.Round(0) {
		t.Error("the time has a monotonic reading")
	}
	if d := time.Since(c.Now()); d < -time.Minute || d > time.Minute {
		t.Errorf("the clock differs by %v", d)
	}
}

func TestSystemUptime(t *testing.T) {
	c := SystemClock()
	if up := c.Uptime(); up < 0 || up > time.Minute {
		t.Errorf("uptime %v at the start", up)
	}
	before, started := c.Uptime(), time.Now()
	time.Sleep(20 * time.Millisecond)
	if up := c.Uptime() - before; up < 20*time.Millisecond || up > time.Since(started)+time.Minute {
		t.Errorf("uptime grew by %v in 20 ms", up)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			last := c.Uptime()
			for range 20000 {
				up := c.Uptime()
				if up < last {
					t.Errorf("uptime went back from %v to %v", last, up)
					return
				}
				last = up
			}
		})
	}
	wg.Wait()
}

func TestGoUptime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := newGoUptime()
		if up := u.Uptime(); up != 0 {
			t.Errorf("uptime %v at the start", up)
		}
		time.Sleep(time.Hour)
		if up := u.Uptime(); up != time.Hour {
			t.Errorf("uptime %v after an hour", up)
		}
	})
}

func TestSystemRandom(t *testing.T) {
	r := SystemRandom()
	if a, b := r.Nonce(), r.Nonce(); a == b {
		t.Error("two equal nonces")
	}
	var seen [6]int
	for range 6000 {
		seen[r.IntN(6)]++
	}
	for n, count := range seen {
		if count < 800 || count > 1200 { // seven standard deviations
			t.Errorf("%d was drawn %d times in 6000", n, count)
		}
	}
	if r.IntN(1) != 0 {
		t.Error("IntN(1) is not 0")
	}
}
