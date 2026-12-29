//go:build linux

package libbok

import (
	"strings"
	"testing"
)

func TestPortsOf(t *testing.T) {
	for _, test := range []struct {
		rule map[string]any
		want int
	}{
		{nil, 1},
		{map[string]any{"port": "any", "proto": "tcp"}, 1},
		{map[string]any{"port": "fragment", "proto": "tcp"}, 1},
		{map[string]any{"port": 80, "proto": "tcp"}, 1},
		{map[string]any{"port": "80-89", "proto": "tcp"}, 10},
		{map[string]any{"port": " 80 - 89 ", "proto": "any"}, 10},
		{map[string]any{"code": "80-89", "proto": "udp"}, 10},
		{map[string]any{"port": "1-65535", "proto": "udp"}, 65535},
		{map[string]any{"port": "0-65535", "proto": "udp"}, 1}, // means "any"
		{map[string]any{"port": "1-65535", "proto": "icmp"}, 1},
		{map[string]any{"port": "80-89", "proto": "tcp", "ca_name": "a"}, 10},
		{map[string]any{"port": "80-89", "proto": "tcp", "ca_name": "a", "ca_sha": "b"}, 20},
		// Nebula refuses these.
		{map[string]any{"port": "89-80", "proto": "tcp"}, 1},
		{map[string]any{"port": "1-65536", "proto": "tcp"}, 1},
		{map[string]any{"port": "1-2-3", "proto": "tcp"}, 1},
		{map[string]any{"port": "-1", "proto": "tcp"}, 1},
	} {
		if got := portsOf(test.rule); got != test.want {
			t.Errorf("%v: %d, want %d", test.rule, got, test.want)
		}
	}
}

func TestLimitOfPorts(t *testing.T) {
	const (
		all     = "{port: 1-65535, proto: tcp, host: any}"
		refused = `firewall: the port ranges of all rules contain more than 65536 ports, use "any"`
	)
	rules := func(inbound, outbound string) string {
		return with("firewall", "{inbound: ["+inbound+"], outbound: ["+outbound+"]}")
	}
	n := newTestNode(t, hooks{})
	// 65535 + 1 = 65536, in both directions together.
	atLimit := rules(all, "{port: 80, proto: udp, host: any}")
	n.config = atLimit
	n.mustStart()
	above := rules(all, "{port: 80-81, proto: udp, host: any}")
	if got := n.reloadWith(above, n.key); got != refused {
		t.Errorf("reload: %q", got)
	}
	checkFails(t, above, n.key, n.id.pki(), "config", refused)
	// Rules for single ports and "any" do not come near the limit.
	many := strings.Repeat("{port: 80, proto: tcp, host: any}, {port: any, proto: any, host: any}, ", 3000)
	checkOK(t, n.id, rules(many, many))
}
