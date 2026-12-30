//go:build linux

package libbok

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// raceDetector is true if the tests run with it. Nebula v1.12.0 copies the handshakes in
// progress without their locks, so Status is not called during one then.
var raceDetector = false

// TestPeers connects two nodes in this process. Their starts do not overlap, so the global
// variables of Nebula do no harm.
func TestPeers(t *testing.T) {
	ca := newAuthority(t, -hour, year)
	port := freePort(t)
	lighthouse, phone := newTestNode(t, hooks{}), newTestNode(t, hooks{})
	lighthouse.id = ca.sign(t, request{name: "light\u009bhouse", network: "10.20.30.1/24 10.20.30.3/24"})
	lighthouse.config = text(map[string]string{
		"listen":     fmt.Sprintf("{host: 127.0.0.1, port: %d}", port),
		"lighthouse": "{am_lighthouse: true}",
	})
	phone.id, phone.key = ca.sign(t, request{}), lighthouse.key
	phone.config = text(map[string]string{
		"static_host_map": fmt.Sprintf(`{"10.20.30.1": ["127.0.0.1:%d"]}`, port),
		"lighthouse":      "{hosts: [10.20.30.1], interval: 1}",
	})
	lighthouse.mustStart()
	phone.mustStart()

	for _, n := range []*testNode{lighthouse, phone} {
		await(t, "the tunnel", func() bool { return len(n.running().control.ListHostmapHosts(false)) > 0 })
	}
	if got := len(phone.status().Peers); got != 1 {
		t.Errorf("%d peers, a tunnel with two addresses is one", got)
	}
	p := phone.status().Peers[0]
	if p.Name == nil || *p.Name != "light\uFFFDhouse" || !slices.Equal(p.VPNAddrs, []string{"10.20.30.1", "10.20.30.3"}) || p.Remote == nil ||
		*p.Remote != fmt.Sprintf("127.0.0.1:%d", port) || p.Relays == nil || !p.Lighthouse {
		t.Errorf("peer: %+v", p)
	}
	p = lighthouse.status().Peers[0]
	if p.Name == nil || *p.Name != "phone" || p.Lighthouse {
		t.Errorf("peer: %+v", p)
	}

	// The next status follows a reload.
	if got := phone.reloadWith(text(nil), phone.key); got != "" {
		t.Errorf("reload: %q", got)
	}
	if s := phone.status(); len(s.Peers) == 0 || s.Peers[0].Lighthouse {
		t.Errorf("status: %+v", s)
	}
	if s := phone.status(); s.Bok.Version != "0.0.1 (nebula unknown)" && !strings.HasPrefix(s.Bok.Version, "0.0.1 (nebula 1.") {
		t.Errorf("version: %s", s.Bok.Version)
	}

	if raceDetector {
		return
	}
	// Handshakes with nodes that do not exist, in numerical order.
	c := phone.running().control
	for _, last := range []int{10, 9, 100, 2} {
		c.CreateTunnel(addr(t, fmt.Sprintf("10.20.30.%d", last)))
	}
	var pending []string
	for _, p := range phone.status().Peers[1:] {
		pending = append(pending, p.VPNAddrs...)
		if !p.Pending || p.Name != nil || p.Remote != nil || p.Lighthouse {
			t.Errorf("peer: %+v", p)
		}
	}
	if got := strings.Join(pending, " "); got != "10.20.30.2 10.20.30.9 10.20.30.10 10.20.30.100" {
		t.Errorf("pending: %s", got)
	}
}

// TestCountersBeginAtZero: each start has a registry of its own.
func TestCountersBeginAtZero(t *testing.T) {
	n := newTestNode(t, hooks{})
	for range 2 {
		n.mustStart()
		counters := n.running().node.Status().Counters
		if len(counters) == 0 {
			t.Error("no counters")
		}
		for name, value := range counters {
			if value != 0 {
				t.Errorf("%s: %d", name, value)
			}
		}
		n.Stop()
	}
}
