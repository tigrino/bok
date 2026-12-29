package transport

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/rcrowley/go-metrics"
)

func numbered(i int) (n nonceKey) {
	binary.BigEndian.PutUint64(n[:], uint64(i))
	return n
}

func TestNonceExpiry(t *testing.T) {
	gauge := metrics.NewGauge()
	g := newGuard(startTime, 0, gauge)
	add := func(i int, up time.Duration) bool {
		t.Helper()
		fresh, evicted := g.addNonce(numbered(i), up)
		if evicted != 0 {
			t.Errorf("%d entries evicted", evicted)
		}
		return fresh
	}
	// The group from 50 to 60 seconds is deleted when its end is more than 241 s ago.
	if !add(1, 50*time.Second) || !add(2, 59*time.Second) {
		t.Fatal("a new nonce is reported as known")
	}
	if add(1, 301*time.Second) || add(2, 301*time.Second) {
		t.Error("a nonce expired too early")
	}
	if gauge.Value() != 2 {
		t.Errorf("gauge %d", gauge.Value())
	}
	if !add(1, 301*time.Second+1) {
		t.Error("a nonce did not expire")
	}
	if gauge.Value() != 1 {
		t.Errorf("gauge %d", gauge.Value())
	}
	if !add(3, 100*time.Hour) || gauge.Value() != 1 || len(g.nonces.groups) != 1 {
		t.Error("old groups are left after a long pause")
	}
}

func TestNonceGroupsAreFew(t *testing.T) {
	var c nonceCache
	most := 0
	for i := range 2000 {
		if fresh, _ := c.add(numbered(i), time.Duration(i)*time.Second/2); !fresh {
			t.Fatal("a new nonce is reported as known")
		}
		most = max(most, len(c.groups))
	}
	if most != 26 {
		t.Errorf("up to %d groups", most)
	}
}

// Two sockets can read the clock in one order and reach the cache in the other.
func TestNonceUptimeOutOfOrder(t *testing.T) {
	var c nonceCache
	c.add(numbered(1), 20*time.Second)
	c.add(numbered(2), 19*time.Second)
	if len(c.groups) != 1 || c.groups[0].number != 2 {
		t.Errorf("groups %v", c.groups)
	}
	if fresh, _ := c.add(numbered(2), 20*time.Second); fresh {
		t.Error("the nonce was lost")
	}
}

func TestFullNonceCache(t *testing.T) {
	gauge := metrics.NewGauge()
	g := newGuard(startTime, 0, gauge)
	const old = 1000
	for i := range nonceMax {
		up := time.Second
		if i >= old {
			up = 11 * time.Second
		}
		if fresh, evicted := g.addNonce(numbered(i), up); !fresh || evicted != 0 {
			t.Fatalf("entry %d: %v, %d evicted", i, fresh, evicted)
		}
	}
	// A known nonce needs no room.
	if fresh, evicted := g.addNonce(numbered(0), 12*time.Second); fresh || evicted != 0 {
		t.Errorf("known nonce: %v, %d evicted", fresh, evicted)
	}
	if fresh, evicted := g.addNonce(numbered(nonceMax), 12*time.Second); !fresh || evicted != old {
		t.Errorf("new nonce: %v, %d evicted", fresh, evicted)
	}
	if got := gauge.Value(); got != nonceMax-old+1 {
		t.Errorf("gauge %d", got)
	}
	if fresh, _ := g.addNonce(numbered(old), 12*time.Second); fresh {
		t.Error("a nonce of the newer group was lost")
	}
	// Now the current group is the only one and has to go.
	for i := range old {
		g.addNonce(numbered(nonceMax+1+i), 13*time.Second)
	}
	if got := gauge.Value(); got != 1 {
		t.Errorf("gauge %d after the only group was full", got)
	}
}

func TestClockStepValues(t *testing.T) {
	g := newGuard(startTime, time.Hour, metrics.NewGauge())
	now, up := startTime, time.Hour
	for _, c := range []struct{ wall, up, want time.Duration }{
		{10 * time.Second, 10 * time.Second, 0},
		{12 * time.Second, 10 * time.Second, 0},
		{8 * time.Second, 10 * time.Second, 0},
		{12*time.Second + 1, 10 * time.Second, 2*time.Second + 1},
		{10 * time.Second, 10 * time.Second, 0}, // the new value is the base
		{-time.Hour, 0, -time.Hour},
		{time.Hour, 0, time.Hour},
	} {
		now, up = now.Add(c.wall), up+c.up
		if got := g.clockStep(now, up); got != c.want {
			t.Errorf("%+v: step %v", c, got)
		}
	}
}
