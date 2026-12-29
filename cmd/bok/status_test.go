package main

import (
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/slackhq/nebula/config"
	"github.com/tigrino/bok/internal/transport"
)

// TestHasStaticNames contains values that Nebula refuses, too.
func TestHasStaticNames(t *testing.T) {
	for text, want := range map[string]bool{
		`a: 1`:                  false,
		`static_host_map:`:      false,
		`static_host_map: {}`:   false,
		`static_host_map: text`: false,
		`static_host_map: [node.example.com:4000]`:                                      false,
		`static_host_map: {10.99.0.2: []}`:                                              false,
		`static_host_map: {10.99.0.2: ["203.0.113.10:4000"]}`:                           false,
		`static_host_map: {10.99.0.2: "203.0.113.10:4000"}`:                             false,
		`static_host_map: {10.99.0.2: ["[2001:db8::10]:4000"]}`:                         false,
		`static_host_map: {10.99.0.2: ["[fe80::1%eth0]:4000"]}`:                         false,
		`static_host_map: {10.99.0.2: ["node.example.com:4000"]}`:                       true,
		`static_host_map: {10.99.0.2: "node.example.com:4000"}`:                         true,
		`static_host_map: {10.99.0.2: ["203.0.113.10:4000", "node.example.com:4000"]}`:  true,
		`static_host_map: {10.99.0.2: ["203.0.113.10:4000"], 10.99.0.3: ["node:4000"]}`: true,
		`static_host_map: {10.99.0.2: [node.example.com]}`:                              true,
		`static_host_map: {10.99.0.2: ["2001:db8::10"]}`:                                true,
		`static_host_map: {10.99.0.2: [5]}`:                                             true,
		`static_host_map: {10.99.0.2: }`:                                                true,
		`static_host_map: {10.99.0.2: [[a]]}`:                                           true,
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

func TestPrintStatus(t *testing.T) {
	s := nodeStatus{"1.0 (nebula 1.12.0)", transport.Status{
		Keys: []transport.KeyStatus{
			{Fingerprint: "cc00c3b29479", Sending: true, Received: 1234},
			{Fingerprint: "5f0e6d7c8b9a"},
		},
		PublicAddrs: []transport.AddrStatus{
			{Addr: netip.MustParseAddrPort("203.0.113.10:23817")},
			{Addr: netip.MustParseAddrPort("[2620:4f:8000::1]:23817"), Routable: true},
		},
		Counters: map[string]int64{"bok.tx.sealed": 3, "bok.drop.foreign": 17},
	}}
	const head = `version: 1.0 (nebula 1.12.0)
key: cc00c3b29479 sending, received 1234
key: 5f0e6d7c8b9a receiving, received 0
`
	const counters = "bok.drop.foreign: 17\nbok.tx.sealed: 3\n"

	var out strings.Builder
	if err := printStatus(s, &out); err != nil {
		t.Fatal(err)
	}
	want := head + `public_addr: 203.0.113.10:23817, not globally routable
public_addr: [2620:4f:8000::1]:23817, globally routable
` + counters
	if out.String() != want {
		t.Errorf("%s\nwant:\n%s", out.String(), want)
	}

	s.PublicAddrs = nil
	out.Reset()
	if err := printStatus(s, &out); err != nil {
		t.Fatal(err)
	}
	if want := head + "public_addr: none\n" + counters; out.String() != want {
		t.Errorf("%s\nwant:\n%s", out.String(), want)
	}
}
