package transport

import (
	"time"

	"golang.org/x/sys/unix"
)

// newUptime counts the time during which the system sleeps, which Go's own clock does
// not on Linux. This file is also used for Android, where a device sleeps most of the
// time.
func newUptime() uptimer { return newKernelUptime(unix.CLOCK_BOOTTIME) }

// kernelUptime measures the uptime with a clock of the kernel.
type kernelUptime struct {
	clock int32
	start time.Duration
}

// newKernelUptime falls back to Go's clock if the kernel does not offer the given one.
// This is decided once, because a change between two clocks would look like a jump.
func newKernelUptime(clock int32) uptimer {
	var ts unix.Timespec
	if err := unix.ClockGettime(clock, &ts); err != nil {
		return newGoUptime()
	}
	return kernelUptime{clock: clock, start: time.Duration(ts.Nano())}
}

func (k kernelUptime) Uptime() time.Duration {
	var ts unix.Timespec
	// The only errors are an unknown clock and an invalid address, and the first call
	// has ruled both out.
	_ = unix.ClockGettime(k.clock, &ts)
	return time.Duration(ts.Nano()) - k.start
}
