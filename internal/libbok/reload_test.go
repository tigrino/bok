//go:build linux

package libbok

import (
	"strings"
	"testing"
)

func (n *testNode) reloadWith(config, key string) string {
	return n.Reload(config, key, n.id.pki())
}

func TestReloadKeys(t *testing.T) {
	n := newTestNode(t, hooks{})
	n.mustStart()
	next := newNetworkKey()
	if got := n.reloadWith(n.config, next+"\n"+n.key); got != "" {
		t.Fatal(got)
	}
	s := n.status()
	if len(s.Bok.Keys) != 2 || s.Bok.Keys[0].Fingerprint != fingerprint(t, next) || !s.Bok.Keys[0].Sending ||
		s.Bok.Keys[1].Fingerprint != fingerprint(t, n.key) || s.RestartRequired {
		t.Errorf("status: %+v", s)
	}
	if !strings.Contains(n.logText(), "Disguise settings reloaded") {
		t.Error("the reload is not in the log")
	}
}

// TestRefusedReload: nothing may change, neither in Bok nor in Nebula.
func TestRefusedReload(t *testing.T) {
	n := newTestNode(t, hooks{})
	n.mustStart()
	settings, before := n.running().config.Settings, n.status()
	other := newIdentity(t)
	for _, test := range []struct{ config, keys, pki, want string }{
		{"", newNetworkKey(), n.id.pki(), "no bok section in config"},
		{with("bok", "{x: 1}"), newNetworkKey(), n.id.pki(), "config:1: bok.x: unknown option"},
		{with("lighthouse", "{interval: -1}"), newNetworkKey(), n.id.pki(), "lighthouse.interval: must be"},
		{with("firewall", "{inbound: 1}"), newNetworkKey(), n.id.pki(), ""},
		{with("tun", "{unsafe_routes: 1}"), newNetworkKey(), n.id.pki(), "Could not parse tun.unsafe_routes"},
		{with("listen", "{host: a.example}"), newNetworkKey(), n.id.pki(), "listen.host: must be an address"},
		{n.config, "x", n.id.pki(), "keys: line 1: not a bok1 key"},
		{n.config, newNetworkKey(), "x", "pki: not a JSON object"},
		{n.config, newNetworkKey(), identity{n.id.ca, n.id.cert, other.key}.pki(), "pki.key: "},
		{n.config, newNetworkKey(), "", "pki.ca: missing"},
	} {
		got := n.Reload(test.config, test.keys, test.pki)
		if got == "" || !strings.HasPrefix(got, test.want) {
			t.Errorf("reload: %q, want %q", got, test.want)
		}
	}
	after := n.status()
	if after.State != running || after.Bok.Keys[0] != before.Bok.Keys[0] || after.RestartRequired {
		t.Errorf("status: %+v", after)
	}
	if len(n.running().config.Settings) != len(settings) || n.running().config.Get("bok") == nil {
		t.Error("the configuration of Nebula has changed")
	}
}

func TestRestartRequired(t *testing.T) {
	n := newTestNode(t, hooks{})
	routes := `{unsafe_routes: [{route: 192.0.2.0/24, via: 10.20.30.1}, {route: 198.51.100.0/24, via: 10.20.30.1}]}`
	n.config = with("tun", routes)
	n.mustStart()
	step := func(config string, want bool) {
		t.Helper()
		if got := n.reloadWith(config, n.key); got != "" {
			t.Errorf("reload: %q", got)
		}
		if got := n.status().RestartRequired; got != want {
			t.Errorf("restart required: %v, want %v\n%s", got, want, config)
		}
	}
	tun := func(value string) string { return with("tun", value) }
	step(n.config, false)
	// The order of the routes and the ones that are not installed do not matter to the app.
	step(tun(`{unsafe_routes: [{route: 198.51.100.0/24, via: 10.20.30.1}, {route: 192.0.2.0/24, via: 10.20.30.3}, {route: 203.0.113.0/24, via: 10.20.30.1, install: false}]}`), false)
	step(tun(`{unsafe_routes: [{route: 198.51.100.0/24, via: 10.20.30.1}]}`), true)
	step(n.config, false)
	step(tun(strings.Replace(routes, "{", "{mtu: 1200, ", 1)), true)
	step(n.config, false)
	step(n.config+"dns: {enabled: true, nameservers: [10.20.30.1], match_domains: []}\n", true)
	step(n.config+"dns: {enabled: false}\n", false)
	step(n.config+"firewall_unrelated: 1\n", false)
	// An option of Nebula stays reported.
	step(text(map[string]string{"tun": routes, "handshakes": "{retries: 5}"}), true)
	step(n.config, true)
	n.Stop()
	n.mustStart()
	if n.status().RestartRequired {
		t.Error("still reported after a new start")
	}
}

// TestPartlyApplied uses an error that Nebula finds only in a running node.
func TestPartlyApplied(t *testing.T) {
	n := newTestNode(t, hooks{})
	n.mustStart()
	config := with("lighthouse", `{advertise_addrs: ["10.20.30.7:4000"]}`)
	if got := n.reloadWith(config, n.key); got != "the configuration was only partly applied, see the log" {
		t.Errorf("reload: %q", got)
	}
	if got := n.reload(); got != "" || n.state() != running {
		t.Errorf("reload: %q, state %s", got, n.state())
	}
}

// TestPanicInReload: the node goes on and can be stopped.
func TestPanicInReload(t *testing.T) {
	n := newTestNode(t, hooks{})
	n.mustStart()
	r := n.running()
	c := r.config
	r.config = nil
	if got := n.reload(); !strings.HasPrefix(got, "internal error: ") {
		t.Errorf("reload: %q", got)
	}
	r.config = c
	if got := n.reload(); got != "" || n.state() != running {
		t.Errorf("reload: %q, state %s", got, n.state())
	}
	within(t, "stop", n.Stop)
}

// TestReloadCertificate renews the certificate, also with other networks, for which the
// tun device has to be created again.
func TestReloadCertificate(t *testing.T) {
	ca := newAuthority(t, -hour, year)
	n := newTestNode(t, hooks{})
	n.id = ca.sign(t, request{})
	n.mustStart()
	n.id = ca.sign(t, request{name: "renewed"})
	if got := n.reload(); got != "" || n.status().RestartRequired {
		t.Errorf("reload: %q, %+v", got, n.status())
	}
	n.id = ca.sign(t, request{network: "10.20.30.8/24"})
	if got := n.reload(); got != "" || !n.status().RestartRequired {
		t.Errorf("reload: %q, %+v", got, n.status())
	}
}
