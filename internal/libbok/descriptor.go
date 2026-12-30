//go:build linux

package libbok

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"golang.org/x/sys/unix"
)

// descriptor is the tun descriptor from the call of Start until Nebula takes it over, or the
// socket for DNS queries until the resolver does. It is used by one goroutine only.
type descriptor struct {
	fd  int // -1 if there is nothing to close
	err error
}

// takeDescriptor makes the descriptor non-blocking. Go cannot interrupt a read from a
// blocking one, and the node could not be stopped.
func takeDescriptor(fd int) *descriptor {
	// Asked separately, because a valid descriptor can refuse the change of its mode and
	// must be closed then.
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil {
		return &descriptor{-1, fmt.Errorf("tun descriptor: %w", err)}
	}
	d := &descriptor{fd: fd}
	if err := unix.SetNonblock(fd, true); err != nil {
		d.err = fmt.Errorf("tun descriptor: %w", err)
	}
	return d
}

// takeNames takes over the socket for DNS queries. The number -1 means that there is none.
func takeNames(fd int, tun *descriptor) *descriptor {
	if fd == -1 {
		return &descriptor{fd: -1}
	}
	// With the number of the tun descriptor, both owners would close it.
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil || fd == tun.fd {
		return &descriptor{-1, fmt.Errorf("names descriptor: %w", unix.EBADF)}
	}
	d := &descriptor{fd: fd}
	domain, domainErr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DOMAIN)
	kind, kindErr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if domainErr != nil || kindErr != nil || domain != unix.AF_UNIX || kind != unix.SOCK_SEQPACKET {
		d.err = errors.New("names descriptor: not a socket for packets")
		return d
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		d.err = fmt.Errorf("names descriptor: %w", err)
	}
	return d
}

func (d *descriptor) close() {
	if d.fd >= 0 {
		unix.Close(d.fd)
		d.fd = -1
	}
}

// factory hands the descriptor over to Nebula, which closes it from then on, also if it
// cannot create the device.
func (d *descriptor) factory(newDevice func(fd *int) overlay.DeviceFactory) overlay.DeviceFactory {
	return func(c *config.C, l *slog.Logger, networks []netip.Prefix, routines int) (overlay.Device, error) {
		fd := d.fd
		d.fd = -1
		return newDevice(&fd)(c, l, networks, routines)
	}
}
