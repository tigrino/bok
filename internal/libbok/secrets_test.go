//go:build linux

package libbok

import (
	"fmt"
	"strings"
	"testing"

	"github.com/tigrino/bok/internal/codec"
)

// secrets returns what must not appear anywhere: a network key with and without its prefix
// and private keys of both kinds. The parts are what is searched for.
func secrets(t *testing.T) (planted, parts []string) {
	// Nebula reads some values as address and prefix, which are separated by the last
	// slash, and quotes the parts.
	split := func() string {
		return codec.EncodeKey([codec.KeyLen]byte(append(newNodeKeys(t).private[:28], 0xff, 0xff, 0xff, 0xff)))
	}
	key, bare := split(), strings.TrimPrefix(split(), "bok1:")
	node, ca := newIdentity(t).key, newAuthority(t, -hour, year)
	signing := fmt.Sprintf("-----BEGIN NEBULA ED25519 PRIVATE KEY-----\n%x\n-----END NEBULA ED25519 PRIVATE KEY-----\n", ca.key)
	planted = []string{key, bare, node, signing}
	parts = []string{key[5:25], bare[:20], strings.Split(node, "\n")[1][:20], strings.Split(signing, "\n")[1][:20]}
	return planted, parts
}

func quote(text string) string { return `"` + strings.ReplaceAll(text, "\n", `\n`) + `"` }

// TestSecrets puts keys into every option and argument, and searches every result and the
// log for them.
func TestSecrets(t *testing.T) {
	planted, parts := secrets(t)
	n := newTestNode(t, hooks{})
	parts = append(parts, n.key[5:25], strings.Split(n.id.key, "\n")[1][:20])
	search := func(where, text string) {
		t.Helper()
		text = strings.ToLower(text) // as Nebula quotes some values
		for i, part := range parts {
			if strings.Contains(text, strings.ToLower(part)) {
				t.Errorf("secret %d in the result of %s: %.1000s", i, where, text)
			}
		}
	}
	tries := 0
	try := func(where, config, keys, pki string) {
		t.Helper()
		search("check "+where, n.Check(config, keys, pki))
		// The order of the options repeats for each of the four secrets, so each option
		// gets to a start with some of them.
		if tries++; tries%3 != 0 {
			return
		}
		fd, other := newTun(t)
		defer other.Close()
		search("start "+where, n.Start(config, keys, pki, fd, int(n.log.Fd())))
		search("status "+where, n.Status())
		n.Stop()
		search("wait "+where, n.Wait())
	}

	pki := n.id.pki()
	options := []string{
		"%[1]s", "%[1]s: 1\n", "x: %[1]s\n", "x: [%[1]s\n", "bok: %[1]s\n", "bok: {%[1]s: 1}\n",
		"bok: {}\npki: %[1]s\n", "bok: {}\n%[1]s: 1\n%[1]s: 2\n", "bok: {}\nx: &a {%[1]s: 1, %[1]s: 2}\n", "bok: {}\nx: *%[1]s\n",
	}
	for _, option := range []string{
		"bok.key_file", "bok.public_addrs", "bok.max_datagram", "bok.junk", "listen.host", "listen.port", "listen.send_recv_error",
		"tun.mtu", "tun.unsafe_routes", "tun.routes", "tun.dev", "lighthouse.hosts", "lighthouse.advertise_addrs", "lighthouse.interval",
		"lighthouse.remote_allow_list", "lighthouse.local_allow_list", "lighthouse.calculated_remotes", "static_map.network", "static_map.cadence",
		"logging.level", "logging.format", "pki.blocklist", "pki.initiating_version", "pki.ca", "relay.relays",
		"firewall.inbound", "firewall.outbound", "firewall.conntrack", "preferred_ranges.x", "punchy.delay", "handshakes.retries",
		"dns.enabled", "sshd.enabled", "stats.type", "static_host_map.x",
	} {
		section, name, _ := strings.Cut(option, ".")
		for _, value := range []string{"%[1]s", "[%[1]s]", "[{%[1]s: %[1]s, route: %[1]s, port: %[1]s}]", "{%[1]s: %[1]s}"} {
			options = append(options, with(section, "{"+name+": "+value+"}"))
		}
	}
	options = append(options, with("cipher", "%[1]s"), with("static_host_map", "{%[1]s: [%[1]s]}"), with("preferred_ranges", "[%[1]s]"),
		with("dns", "{enabled: true, nameservers: [%[1]s], search_domains: [%[1]s]}"),
		with("dns", "{enabled: true, nameservers: [10.20.30.1], search_domains: [%[1]s]}"),
		with("tun", "{unsafe_routes: [{route: 192.0.2.0/24, via: %[1]s}]}"))
	for i, secret := range planted {
		for _, option := range options {
			config := fmt.Sprintf(option, quote(secret))
			try(fmt.Sprintf("%d in %q", i, option), config, n.key, pki)
		}
		try("keys", n.config, secret+"x", pki)
		for _, wrong := range []string{secret, toJSON(secret), toJSON(map[string]string{secret: ""}), toJSON(map[string]string{"cert": secret})} {
			try("pki", n.config, n.key, wrong)
		}
		for _, id := range []identity{{secret, n.id.cert, n.id.key}, {n.id.ca, secret, n.id.key}, {n.id.ca, n.id.cert, secret}} {
			try("pki", n.config, n.key, id.pki())
		}
	}

	// The same in a reload, with all log lines of Nebula.
	n.config = with("logging", "{level: trace}")
	n.mustStart()
	for _, secret := range planted {
		for _, option := range options {
			search("reload", n.Reload(fmt.Sprintf(option, quote(secret)), n.key, pki))
			search("status", n.Status())
		}
	}
	n.Stop()
	for line := range strings.Lines(n.logText()) {
		search("log", line)
	}
}

func TestCertificateNameIsCleaned(t *testing.T) {
	ca := newAuthority(t, -hour, year)
	id := ca.sign(t, request{name: "bok1:" + strings.Repeat("A", 43) + "="})
	if got := checkOK(t, id, text(nil)).Certificate.Name; got != "bok1:(hidden)" {
		t.Errorf("name: %s", got)
	}
}
