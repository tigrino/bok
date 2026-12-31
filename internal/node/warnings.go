package node

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/slackhq/nebula/config"
	"github.com/tigrino/bok/internal/transport"
)

// Warnings describes settings that work but weaken the disguise or the node.
func Warnings(c *config.C, s *transport.Settings) []string {
	var warnings []string
	if len(s.PublicAddrs) == 0 && (c.GetBool("lighthouse.am_lighthouse", false) || c.GetBool("relay.am_relay", false)) {
		warnings = append(warnings, "bok.public_addrs is not set on a lighthouse or relay, handshakes copied from other nodes will be answered")
	}
	if ListenPort(c) == 4242 {
		warnings = append(warnings, "listen.port 4242 is known as the port of Nebula, use another one")
	}
	for _, option := range []string{"listen.send_recv_error", "listen.accept_recv_error"} {
		if !isAlways(c, option) {
			warnings = append(warnings, option+` is not "always", recovery after a crash takes longer`)
		}
	}
	if hasStaticNames(c) {
		warnings = append(warnings, "static_host_map contains host names, their DNS queries are not disguised")
	}
	if warning := sizeWarning(c); warning != "" {
		warnings = append(warnings, warning)
	}
	return warnings
}

func (n *Node) logWarnings(s *transport.Settings) {
	for _, w := range Warnings(n.options.Config, s) {
		n.log.Warn(w)
	}
}

// hasStaticNames reads static_host_map as Nebula does, where a value can also be a single
// address without a list.
func hasStaticNames(c *config.C) bool {
	for _, value := range c.GetMap("static_host_map", nil) {
		list, ok := value.([]any)
		if !ok {
			list = []any{value}
		}
		for _, v := range list {
			host, _, err := net.SplitHostPort(fmt.Sprint(v))
			if err != nil {
				return true
			}
			if _, err := netip.ParseAddr(host); err != nil {
				return true
			}
		}
	}
	return false
}

// isAlways reads a recv_error option as Nebula does.
func isAlways(c *config.C, option string) bool {
	switch c.GetString(option, "always") {
	case "always":
		return true
	case "never", "private":
		return false
	}
	return c.GetBool(option, true)
}
