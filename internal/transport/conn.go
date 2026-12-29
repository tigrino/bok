package transport

import (
	"net/netip"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/udp"
)

// shutdowner is the optional method that Nebula looks for on a socket. Its presence
// decides in which order Nebula closes the sockets.
type shutdowner interface{ Shutdown() error }

// conn is the disguised socket that Nebula sees.
//
// The real socket is deliberately not embedded. If a later version of Nebula adds a
// method that sends packets, the build must fail instead of sending them undisguised.
type conn struct {
	t      *Transport
	socket udp.Conn
}

// shutdownConn is used for sockets that have the method Shutdown.
type shutdownConn struct {
	*conn
	shutdowner
}

var (
	_ udp.Conn = (*conn)(nil)
	_ udp.Conn = (*shutdownConn)(nil)
)

// Unwrap returns the platform socket, which Nebula's socket statistics need.
func (c *conn) Unwrap() udp.Conn { return c.socket }

func (c *conn) Rebind() error                              { return c.socket.Rebind() }
func (c *conn) LocalAddr() (netip.AddrPort, error)         { return c.socket.LocalAddr() }
func (c *conn) IPv4Only() bool                             { return c.socket.IPv4Only() }
func (c *conn) SupportsMultipleReaders() bool              { return c.socket.SupportsMultipleReaders() }
func (c *conn) Close() error                               { return c.socket.Close() }
func (c *conn) ReloadConfig(f *config.C, r *config.Reload) { c.socket.ReloadConfig(f, r) }
