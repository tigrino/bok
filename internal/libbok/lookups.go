//go:build linux

package libbok

import (
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"

	"github.com/tigrino/bok/internal/names"
	"github.com/tigrino/bok/internal/node"
	"github.com/tigrino/bok/internal/resolver"
)

// nameRun is what a run has in addition if it was started by StartNames. It is set during the start
// and then constant.
type nameRun struct {
	stored   string             // the lists from the last start
	resolver *resolver.Resolver // nil if the app has passed no socket
	started  *namesResult       // for which the app has created the tun device, nil if switched off
}

// prepare adds the names to the options of the node. app is the socket for DNS queries.
func (h *nameRun) prepare(r *run, o *node.Options, app *descriptor) error {
	log := r.logger.With("subsystem", "bok")
	// A text that cannot be used must never prevent a start.
	lists, err := names.ParseLists(h.stored)
	if err != nil {
		log.Warn("The stored names cannot be used", "error", err)
	}
	o.Lists, h.stored = lists, ""
	o.Fetch = true
	o.LoadNames = func(*config.C) (*names.Settings, error) { return r.next.names.Settings, nil }
	o.Search = func() []string { return r.next.names.search[1:] }

	n := r.next
	h.started = n.names.result()
	if app.fd < 0 {
		return nil
	}
	var servers []netip.Addr
	if n.names.Enabled {
		servers = n.names.servers
	}
	fd := app.fd
	app.fd = -1
	// The first packet comes after the node was started, so r.node is there.
	h.resolver, err = resolver.New(resolver.Options{
		Servers: servers,
		Table:   func() *names.Table { return r.node.Names() },
		Refresh: func(missing bool) <-chan struct{} { return r.node.Refresh(missing) },
		Socket:  fd,
		Log:     log,
	})
	if err != nil {
		return err
	}
	h.setMatch(n)
	o.OnLists = h.resolver.ListChanged
	newDevice := o.Device
	o.Device = func(c *config.C, l *slog.Logger, networks []netip.Prefix, routines int) (overlay.Device, error) {
		d, err := newDevice(c, l, networks, routines)
		if err != nil {
			return nil, err
		}
		return h.resolver.Wrap(d), nil
	}
	return nil
}

func (h *nameRun) setMatch(n *checked) {
	if dns := n.device.DNS; dns != nil {
		h.resolver.SetMatch(true, dns.MatchDomains)
	} else {
		h.resolver.SetMatch(false, nil)
	}
}

// apply takes over what a reload has changed. It returns true if the tun device does not fit any
// more.
func (h *nameRun) apply(n *checked) bool {
	if h.resolver != nil {
		h.setMatch(n)
	}
	return !h.started.sameDevice(n.names.result())
}

// sameDevice compares what the app has to know for the tun device. nil means switched off.
func (r *namesResult) sameDevice(other *namesResult) bool {
	if r == nil || other == nil {
		return r == other
	}
	return slices.Equal(r.Zones, other.Zones) && slices.Equal(r.Servers, other.Servers) &&
		slices.Equal(r.SearchDomains, other.SearchDomains)
}

// namesOfNode returns nil if there is no node with names.
func (l *Library) namesOfNode() *knownNames {
	l.mu.Lock()
	r, last := l.current, l.lastNames
	var s *nameSettings
	if r != nil && r.hosts != nil && (r.state == running || r.state == stopping) && !r.abandoned {
		s = r.names
	}
	l.mu.Unlock()
	switch {
	case r == nil:
		return last
	case s == nil:
		return nil
	}
	tunnels := make(map[netip.Addr]bool)
	for _, h := range r.control.ListHostmapHosts(false) {
		for _, addr := range h.VpnAddrs {
			tunnels[addr] = true
		}
	}
	return s.ofNode(r.node, func(addrs []netip.Addr) bool {
		return slices.ContainsFunc(addrs, func(a netip.Addr) bool { return tunnels[a] })
	})
}

// ofNode returns the present state of a node. connected is nil if it has ended.
func (s *nameSettings) ofNode(n *node.Node, connected func([]netip.Addr) bool) *knownNames {
	table := n.Names()
	if table == nil {
		return s.withoutHosts()
	}
	asked, _ := n.Lighthouses()
	return s.withHosts(table.Hosts(time.Now()), connected, asked, n.Lists())
}

// endNames ends the lookups and returns the last state for Names, or nil if the start has failed.
func (l *Library) endNames(r *run) (last *knownNames) {
	defer catch(func(string) { last = nil }) // the run must end in any case
	if r.hosts == nil {
		return nil
	}
	if r.hosts.resolver != nil {
		r.hosts.resolver.Close()
	}
	l.mu.Lock()
	ran, s := r.state == stopping && !r.abandoned, r.names
	l.mu.Unlock()
	if !ran || s == nil {
		return nil
	}
	return s.ofNode(r.node, nil)
}
