package transport

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func bootTime(t *testing.T) time.Duration {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		t.Skipf("no CLOCK_BOOTTIME: %v", err)
	}
	return time.Duration(ts.Nano())
}

func TestUptimeIsBootTime(t *testing.T) {
	before := bootTime(t)
	c := SystemClock()
	after := bootTime(t)

	k, ok := c.(systemClock).uptimer.(kernelUptime)
	if !ok {
		t.Fatalf("the uptime comes from %T", c.(systemClock).uptimer)
	}
	// Until the system sleeps for the first time, CLOCK_MONOTONIC has the same value.
	if k.clock != unix.CLOCK_BOOTTIME {
		t.Errorf("clock number %d", k.clock)
	}
	if k.start < before || k.start > after {
		t.Errorf("start %v is not between %v and %v", k.start, before, after)
	}

	time.Sleep(10 * time.Millisecond)
	low := bootTime(t) - after
	up := c.Uptime()
	high := bootTime(t) - before
	if up < low || up > high {
		t.Errorf("uptime %v is not between %v and %v", up, low, high)
	}
	if n := testing.AllocsPerRun(1000, func() { c.Uptime() }); n != 0 {
		t.Errorf("reading the uptime allocates %v times", n)
	}
}

func TestUnknownKernelClock(t *testing.T) {
	u := newKernelUptime(1 << 20)
	if _, ok := u.(goUptime); !ok {
		t.Fatalf("the uptime comes from %T, want Go's clock", u)
	}
	if up := u.Uptime(); up < 0 || up > time.Minute {
		t.Errorf("uptime %v at the start", up)
	}
}
