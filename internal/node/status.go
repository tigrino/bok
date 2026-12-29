package node

import (
	"fmt"
	"io"
	"maps"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/slackhq/nebula/commands"
	"github.com/tigrino/bok/internal/transport"
)

// Status is the result of bok-status. Its fields are the JSON output.
type Status struct {
	Version string `json:"version"`
	transport.Status
}

// Version returns the version of Bok together with that of Nebula.
func Version(bok string) string {
	return fmt.Sprintf("%s (nebula %s)", bok, NebulaVersion())
}

// NebulaVersion returns the version of the Nebula module in this program.
func NebulaVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == "github.com/slackhq/nebula" {
				return strings.TrimPrefix(dep.Version, "v")
			}
		}
	}
	return "unknown"
}

// Status returns the keys, public addresses and counters of the node.
func (n *Node) Status() Status {
	return Status{n.options.Version, n.transport.Status()}
}

func (n *Node) statusCommand() *commands.Command {
	return &commands.Command{
		Name:             "bok-status",
		ShortDescription: "Prints the network keys, public addresses and counters of Bok",
		Help:             "Keys are shown as fingerprints. The first one is used for sending.",
		Run: func(any, []string) (commands.Result, error) {
			return commands.Value(n.Status()), nil
		},
		Text: commands.Typed(printStatus),
	}
}

func printStatus(s Status, w io.Writer) error {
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
func (n *Node) logSettings(message string) {
	s := n.transport.Status()
	keys := make([]string, len(s.Keys))
	for i, k := range s.Keys {
		keys[i] = k.Fingerprint
	}
	addrs := make([]netip.AddrPort, len(s.PublicAddrs))
	for i, a := range s.PublicAddrs {
		addrs[i] = a.Addr
		// Before Nebula opens the socket, only the configuration knows its port.
		if a.Addr.Port() == 0 {
			addrs[i] = netip.AddrPortFrom(a.Addr.Addr(), uint16(ListenPort(n.options.Config)))
		}
	}
	n.log.Info(message, "keys", keys, "publicAddrs", addrs)
}
