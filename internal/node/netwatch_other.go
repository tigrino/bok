//go:build !linux || android

package node

import (
	"errors"
	"net/netip"
)

var errMissedEvents = errors.New("messages were lost")

// openNetworkEvents is nil, because changes are not watched here. On Android the app reports them, on macOS
// Nebula notices them itself.
var openNetworkEvents func() (networkEvents, error)

func sourceFor(netip.Addr, int) netip.Addr { return netip.Addr{} }
