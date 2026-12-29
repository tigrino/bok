package main

import (
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"

	"github.com/slackhq/nebula/commands"
	"github.com/slackhq/nebula/config"
	"github.com/tigrino/bok/internal/transport"
)

// nodeStatus is the result of bok-status. Its fields are the JSON output.
type nodeStatus struct {
	Version string `json:"version"`
	transport.Status
}

func statusCommand(t *transport.Transport) *commands.Command {
	return &commands.Command{
		Name:             "bok-status",
		ShortDescription: "Prints the network keys, public addresses and counters of Bok",
		Help:             "Keys are shown as fingerprints. The first one is used for sending.",
		Run: func(any, []string) (commands.Result, error) {
			return commands.Value(nodeStatus{fullVersion(), t.Status()}), nil
		},
		Text: commands.Typed(printStatus),
	}
}

func printStatus(s nodeStatus, w io.Writer) error {
	out := fmt.Appendf(nil, "version: %s\n", s.Version)
	for _, k := range s.Keys {
		use := "receiving"
		if k.Sending {
			use = "sending"
		}
		out = fmt.Appendf(out, "key: %s %s, received %d\n", k.Fingerprint, use, k.Received)
	}
	for _, a := range s.PublicAddrs {
		not := "not "
		if a.Routable {
			not = ""
		}
		out = fmt.Appendf(out, "public_addr: %s, %sglobally routable\n", a.Addr, not)
	}
	if len(s.PublicAddrs) == 0 {
		out = fmt.Appendln(out, "public_addr: none")
	}
	for _, name := range slices.Sorted(maps.Keys(s.Counters)) {
		out = fmt.Appendf(out, "%s: %d\n", name, s.Counters[name])
	}
	_, err := w.Write(out)
	return err
}

// logSettings logs what peers must agree with. The addresses reveal an IPv6 address with
// a port but without brackets, which is valid and means something else.
func logSettings(l *slog.Logger, message string, c *config.C, t *transport.Transport) {
	s := t.Status()
	keys := make([]string, len(s.Keys))
	for i, k := range s.Keys {
		keys[i] = k.Fingerprint
	}
	addrs := make([]netip.AddrPort, len(s.PublicAddrs))
	for i, a := range s.PublicAddrs {
		addrs[i] = a.Addr
		// Before Nebula opens the socket, only the configuration knows its port.
		if a.Addr.Port() == 0 {
			addrs[i] = netip.AddrPortFrom(a.Addr.Addr(), uint16(listenPort(c)))
		}
	}
	l.Info(message, "keys", keys, "publicAddrs", addrs)
}

func logWarnings(l *slog.Logger, c *config.C, s *transport.Settings) {
	if len(s.PublicAddrs) == 0 && (c.GetBool("lighthouse.am_lighthouse", false) || c.GetBool("relay.am_relay", false)) {
		l.Warn("bok.public_addrs is not set on a lighthouse or relay, handshakes copied from other nodes will be answered")
	}
	if listenPort(c) == 4242 {
		l.Warn("listen.port 4242 is known as the port of Nebula, use another one")
	}
	for _, option := range []string{"listen.send_recv_error", "listen.accept_recv_error"} {
		if !isAlways(c, option) {
			l.Warn(option + ` is not "always", recovery after a crash takes longer`)
		}
	}
	if hasStaticNames(c) {
		l.Warn("static_host_map contains host names, their DNS queries are not disguised")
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
