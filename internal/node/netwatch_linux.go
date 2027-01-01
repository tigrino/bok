//go:build linux && !android

package node

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// errMissedEvents means that the system had more messages than fit into the buffer of the socket.
var errMissedEvents = errors.New("messages were lost")

// networkGroups are the kinds of messages that can mean another way to a node.
var networkGroups = []int{
	unix.RTNLGRP_IPV4_IFADDR, unix.RTNLGRP_IPV6_IFADDR,
	unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE,
	unix.RTNLGRP_IPV4_RULE, unix.RTNLGRP_IPV6_RULE,
}

var openNetworkEvents = func() (networkEvents, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("netlink: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("netlink: %w", err)
	}
	for _, group := range networkGroups {
		err := unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_ADD_MEMBERSHIP, group)
		// A kernel without IPv6 or without rules has no such group.
		if err != nil && group != unix.RTNLGRP_IPV6_IFADDR && group != unix.RTNLGRP_IPV6_ROUTE && group != unix.RTNLGRP_IPV4_RULE && group != unix.RTNLGRP_IPV6_RULE {
			unix.Close(fd)
			return nil, fmt.Errorf("netlink: %w", err)
		}
	}
	// As a file, so that close ends a read in progress.
	return &netlinkEvents{file: os.NewFile(uintptr(fd), "netlink"), buffer: make([]byte, 64<<10)}, nil
}

type netlinkEvents struct {
	file   *os.File
	buffer []byte // more than any message of these groups
}

func (e *netlinkEvents) close() { e.file.Close() }

func (e *netlinkEvents) next() (removed []netip.Addr, err error) {
	n, err := e.file.Read(e.buffer)
	if errors.Is(err, unix.ENOBUFS) {
		return nil, errMissedEvents
	}
	if err != nil {
		return nil, err
	}
	return removedAddrs(e.buffer[:n]), nil
}

// removedAddrs returns the addresses in messages that an address was removed. Everything that it does not
// understand is still an occasion to look.
func removedAddrs(data []byte) (removed []netip.Addr) {
	messages, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return nil
	}
	for _, m := range messages {
		if m.Header.Type != unix.RTM_DELADDR || len(m.Data) < unix.SizeofIfAddrmsg {
			continue
		}
		attributes, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			continue
		}
		for _, a := range attributes {
			// With a peer, IFA_ADDRESS is that of the other end, which is no address of this computer.
			if a.Attr.Type == unix.IFA_LOCAL || a.Attr.Type == unix.IFA_ADDRESS {
				if addr, ok := netip.AddrFromSlice(a.Value); ok {
					removed = append(removed, addr)
				}
			}
		}
	}
	return removed
}

// sourceFor returns the address from which the system would send a packet, or an invalid one if it has no way
// there. mark is listen.so_mark, which can lead to other routes. Nothing is sent.
func sourceFor(to netip.Addr, mark int) netip.Addr {
	family, sockaddr := unix.AF_INET6, unix.Sockaddr(&unix.SockaddrInet6{Port: 9, Addr: to.As16()})
	if to.Is4() {
		family, sockaddr = unix.AF_INET, &unix.SockaddrInet4{Port: 9, Addr: to.As4()}
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return netip.Addr{}
	}
	defer unix.Close(fd)
	if mark > 0 {
		// Without the right to do this, Nebula has no mark either.
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, mark)
	}
	if unix.Connect(fd, sockaddr) != nil {
		return netip.Addr{}
	}
	local, err := unix.Getsockname(fd)
	if err != nil {
		return netip.Addr{}
	}
	switch a := local.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrFrom4(a.Addr)
	case *unix.SockaddrInet6:
		return netip.AddrFrom16(a.Addr)
	}
	return netip.Addr{}
}
