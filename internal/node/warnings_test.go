package node

import (
	"log/slog"
	"net/netip"
	"slices"
	"testing"

	"github.com/slackhq/nebula/config"
	"github.com/tigrino/bok/internal/transport"
)

func TestWarnings(t *testing.T) {
	const (
		public = "bok.public_addrs is not set on a lighthouse or relay, handshakes copied from other nodes will be answered"
		port   = "listen.port 4242 is known as the port of Nebula, use another one"
		send   = `listen.send_recv_error is not "always", recovery after a crash takes longer`
		accept = `listen.accept_recv_error is not "always", recovery after a crash takes longer`
		names  = "static_host_map contains host names, their DNS queries are not disguised"
	)
	addrs := []netip.AddrPort{netip.MustParseAddrPort("203.0.113.10:4000")}
	for text, c := range map[string]struct {
		addrs []netip.AddrPort
		want  []string
	}{
		"a: 1":                             {nil, nil},
		"lighthouse: {am_lighthouse: yes}": {nil, []string{public}},
		"relay: {am_relay: true}":          {nil, []string{public}},
		"relay: {am_relay: true, x: 1}":    {addrs, nil},
		"listen: {port: 4242}":             {nil, []string{port}},
		"listen: {port: 69778}":            {nil, []string{port}}, // 4242 in 16 bits
		"listen: {send_recv_error: never, accept_recv_error: private}":                              {nil, []string{send, accept}},
		"listen: {send_recv_error: always, accept_recv_error: no}":                                  {nil, []string{accept}},
		"static_host_map: {10.20.30.2: [node:4000]}\nlisten: {port: 4242}\nrelay: {am_relay: true}": {nil, []string{public, port, names}},
	} {
		n := config.NewC(slog.New(slog.DiscardHandler))
		if err := n.LoadString(text); err != nil {
			t.Fatal(err)
		}
		if got := Warnings(n, &transport.Settings{PublicAddrs: c.addrs}); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", text, got, c.want)
		}
	}
}

// TestHasStaticNames contains values that Nebula refuses, too.
func TestHasStaticNames(t *testing.T) {
	for text, want := range map[string]bool{
		`a: 1`:                  false,
		`static_host_map:`:      false,
		`static_host_map: {}`:   false,
		`static_host_map: text`: false,
		`static_host_map: [node.example.com:4000]`:                                        false,
		`static_host_map: {10.20.30.2: []}`:                                               false,
		`static_host_map: {10.20.30.2: ["203.0.113.10:4000"]}`:                            false,
		`static_host_map: {10.20.30.2: "203.0.113.10:4000"}`:                              false,
		`static_host_map: {10.20.30.2: ["[2001:db8::10]:4000"]}`:                          false,
		`static_host_map: {10.20.30.2: ["[fe80::1%eth0]:4000"]}`:                          false,
		`static_host_map: {10.20.30.2: ["node.example.com:4000"]}`:                        true,
		`static_host_map: {10.20.30.2: "node.example.com:4000"}`:                          true,
		`static_host_map: {10.20.30.2: ["203.0.113.10:4000", "node.example.com:4000"]}`:   true,
		`static_host_map: {10.20.30.2: ["203.0.113.10:4000"], 10.20.30.3: ["node:4000"]}`: true,
		`static_host_map: {10.20.30.2: [node.example.com]}`:                               true,
		`static_host_map: {10.20.30.2: ["2001:db8::10"]}`:                                 true,
		`static_host_map: {10.20.30.2: [5]}`:                                              true,
		`static_host_map: {10.20.30.2: }`:                                                 true,
		`static_host_map: {10.20.30.2: [[a]]}`:                                            true,
	} {
		c := config.NewC(slog.New(slog.DiscardHandler))
		if err := c.LoadString(text); err != nil {
			t.Fatal(err)
		}
		if got := hasStaticNames(c); got != want {
			t.Errorf("%s: %v, want %v", text, got, want)
		}
	}
}
