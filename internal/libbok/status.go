//go:build linux

package libbok

import (
	"net/netip"
	"slices"
	"time"

	"github.com/slackhq/nebula"

	"github.com/tigrino/bok/internal/node"
)

type status struct {
	State           state        `json:"state"`
	Reason          *string      `json:"reason"`
	RestartRequired bool         `json:"restart_required"`
	LogDropped      uint64       `json:"log_dropped"`
	Bok             *node.Status `json:"bok"`
	Peers           []peer       `json:"peers"`
	Names           *namesStatus `json:"names"`
}

// namesStatus tells the app when to call Names.
type namesStatus struct {
	Hosts   int    `json:"hosts"`   // with a name
	Changed uint64 `json:"changed"` // new lists since the start
}

// peer is a tunnel, or a handshake in progress if Pending is true.
type peer struct {
	Name       *string         `json:"name"`
	VPNAddrs   []netip.Addr    `json:"vpn_addrs"`
	Remote     *netip.AddrPort `json:"remote"`
	Relays     []netip.Addr    `json:"relays"`
	Pending    bool            `json:"pending"`
	Lighthouse bool            `json:"lighthouse"`
}

// Status returns the state of the node as JSON.
func (l *Library) Status() (result string) {
	defer catch(func(text string) { result = failure(codeInternal, text) })
	s := status{State: stopped, Peers: []peer{}}

	l.mu.Lock()
	r := l.current
	var lighthouses map[netip.Addr]bool // never changed, only replaced
	if r != nil {
		s.State, s.RestartRequired, lighthouses = r.state, r.restart || r.changed, r.lighthouses
	} else if l.reason != "" {
		reason := l.reason
		s.Reason = &reason
	}
	if l.log != nil {
		s.LogDropped = l.log.dropped.Load()
	}
	l.mu.Unlock()

	if s.State == running {
		bok := r.node.Status()
		s.Bok = &bok
		s.Peers = append(peers(r.control, lighthouses, false), peers(r.control, lighthouses, true)...)
		s.Names = statusOfNames(r.node)
	}
	return toJSON(s)
}

// statusOfNames returns nil if the node does not fetch names.
func statusOfNames(n *node.Node) *namesStatus {
	table := n.Names()
	if table == nil {
		return nil
	}
	s := &namesStatus{}
	_, s.Changed = n.Lighthouses()
	for _, e := range table.Hosts(time.Now()) {
		if len(e.Names) > 0 {
			s.Hosts++
		}
	}
	return s
}

// peers returns the tunnels, or the handshakes in progress, in the order of their first
// VPN address.
func peers(c *nebula.Control, lighthouses map[netip.Addr]bool, pending bool) []peer {
	result := []peer{}
	seen := make(map[uint32]bool)
	for _, h := range c.ListHostmapHosts(pending) {
		// A tunnel is in the list once for each of its addresses. A handshake is there
		// only once, and has the index 0 at first.
		if !pending && seen[h.LocalIndex] {
			continue
		}
		seen[h.LocalIndex] = true
		p := peer{
			VPNAddrs:   append([]netip.Addr{}, h.VpnAddrs...), // never nil, for JSON
			Relays:     append([]netip.Addr{}, h.CurrentRelaysToMe...),
			Pending:    pending,
			Lighthouse: slices.ContainsFunc(h.VpnAddrs, func(a netip.Addr) bool { return lighthouses[a] }),
		}
		if h.Cert != nil && !pending {
			name := clean(h.Cert.Name())
			p.Name = &name
		}
		if h.CurrentRemote.IsValid() {
			p.Remote = &h.CurrentRemote
		}
		result = append(result, p)
	}
	slices.SortFunc(result, func(a, b peer) int {
		return slices.CompareFunc(a.VPNAddrs, b.VPNAddrs, netip.Addr.Compare)
	})
	return result
}
