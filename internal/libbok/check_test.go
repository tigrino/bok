//go:build linux

package libbok

import (
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

type checkResult struct {
	Certificate struct {
		Name        string
		NotBefore   time.Time `json:"not_before"`
		NotAfter    time.Time `json:"not_after"`
		Fingerprint string
	}
	Networks     []string
	UnsafeRoutes []struct{ Route string } `json:"unsafe_routes"`
	MTU          int
	DNS          *struct {
		Servers       []string
		SearchDomains []string `json:"search_domains"`
		MatchDomains  []string `json:"match_domains"`
	}
	Names *struct {
		Zones, Servers []string
		SearchDomains  []string `json:"search_domains"`
		Hosts          []struct{ Names, Addrs []string }
	}
	Warnings []string

	Code, Error string
}

// noLighthouse is the warning for a configuration such as base.
const noLighthouse = "bok_names: no lighthouse has an address in the VPN, lookups are off"

func checkOK(t *testing.T, id identity, config string) checkResult {
	t.Helper()
	got := parse[checkResult](t, newLibrary(hooks{}).Check(config, newNetworkKey(), id.pki()))
	if got.Error != "" {
		t.Errorf("%s: %s\n%s", got.Code, got.Error, config)
	}
	return got
}

func TestCheckResult(t *testing.T) {
	id := newIdentity(t)
	got := checkOK(t, id, text(nil))
	if got.Certificate.Name != "phone" || !got.Certificate.NotAfter.After(time.Now()) || !got.Certificate.NotBefore.Before(time.Now()) {
		t.Errorf("certificate: %+v", got.Certificate)
	}
	if !slices.Equal(got.Networks, []string{"10.20.30.7/24"}) || got.MTU != 1300 || got.DNS != nil {
		t.Errorf("%+v", got)
	}
	// Lists are never null.
	if got.UnsafeRoutes == nil || len(got.UnsafeRoutes) != 0 || !slices.Equal(got.Warnings, []string{noLighthouse}) {
		t.Errorf("%+v", got)
	}
	if got := checkOK(t, id, with("bok_names", "{enabled: false}")); got.Warnings == nil || len(got.Warnings) != 0 || got.Names != nil {
		t.Errorf("%+v", got)
	}

	for value, want := range map[string]int{"576": 576, "8937": 8937, "8938": 8937, "text": 1300} {
		if got := checkOK(t, id, with("tun", "{mtu: "+value+"}")); got.MTU != want {
			t.Errorf("mtu %s: %d", value, got.MTU)
		}
	}
	got = checkOK(t, id, with("tun", `{unsafe_routes: [
		{route: 192.0.2.0/24, via: 10.20.30.1},
		{route: 198.51.100.7/24, via: 10.20.30.1, install: true},
		{route: 203.0.113.0/24, via: 10.20.30.1, install: false},
		{route: "2001:db8::/32", via: [{gateway: 10.20.30.1}, {gateway: 10.20.30.2, weight: 3}], install: "1"}]}`))
	var routes []string
	for _, r := range got.UnsafeRoutes {
		routes = append(routes, r.Route)
	}
	if want := []string{"192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"}; !slices.Equal(routes, want) {
		t.Errorf("routes %s, want %s", routes, want)
	}
}

func TestCheckDNS(t *testing.T) {
	id := newIdentity(t)
	for config, want := range map[string][3][]string{
		`{enabled: true, nameservers: [10.20.30.1], search_domains: [example.com]}`:                        {{"10.20.30.1"}, {"example.com"}, {"example.com"}},
		`{enabled: yes, nameservers: [10.20.30.1], search_domains: [example.com], match_domains: []}`:      {{"10.20.30.1"}, {"example.com"}, {}},
		`{enabled: true, nameservers: [10.20.30.1, "2001:db8::1"], match_domains: [a.example, b.example]}`: {{"10.20.30.1", "2001:db8::1"}, {}, {"a.example", "b.example"}},
	} {
		got := checkOK(t, id, with("dns", config)).DNS
		if got == nil || !reflect.DeepEqual([3][]string{got.Servers, got.SearchDomains, got.MatchDomains}, want) {
			t.Errorf("%s: %+v", config, got)
		}
	}
	for _, config := range []string{"{}", "null", "{enabled: false, nameservers: [x]}", "text"} {
		if got := checkOK(t, id, with("dns", config)); got.DNS != nil {
			t.Errorf("%s: %+v", config, got.DNS)
		}
	}
	// Only Check refuses a broken section. The library itself does nothing with it.
	broken := with("dns", "{enabled: true}")
	n := newTestNode(t, hooks{})
	if got := parse[failureResult](t, n.Check(broken, n.key, n.id.pki())); got.Code != "config" {
		t.Errorf("%+v", got)
	}
	n.config = broken
	n.mustStart()
}

func TestConfigErrors(t *testing.T) {
	id := newIdentity(t)
	for config, want := range map[string]string{
		"":                         "no bok section in config",
		"# nothing\n":              "no bok section in config",
		with("bok", ""):            "no bok section in config",
		"bok:\n  junk: 1\n":        "config:2: bok.junk: must be a mapping",
		with("bok", "{x: 1}"):      "config:1: bok.x: unknown option",
		"a: [":                     "config: yaml: ",
		"bok: {}\na: {b: 1, b: 2}": "config:2: b: repeats the name in line 2",
		"bok: {public_addrs: [203.0.113.10]}\na: {b: 1, b: 2}": "config:2: b: repeats the name in line 2",
		with("bok", "{public_addrs: [203.0.113.10]}"):          "config:1: bok.public_addrs: entry 1 has no port and listen.port is 0",

		with("listen", "{host: vpn.example.com}"):                       "listen.host: must be an address, not a name",
		with("listen", `{host: ""}`):                                    "listen.host: must be an address, not a name",
		with("lighthouse", `{advertise_addrs: ["192.0.2.1:1", "a:1"]}`): "lighthouse.advertise_addrs: entry 2 is not address:port",
		with("lighthouse", `{advertise_addrs: ["192.0.2.1"]}`):          "lighthouse.advertise_addrs: entry 1 is not address:port",
		with("lighthouse", `{advertise_addrs: ["192.0.2.1:70000"]}`):    "lighthouse.advertise_addrs: entry 1 is not address:port",
		// The section bok comes first.
		"bok: 1\nbok_names: 1\n":                             "config:1: bok: must be a mapping",
		"bok: {}\nbok_names: 1\n":                            "config:2: bok_names: must be a mapping",
		"bok: {}\nbok_names: {zones: 1}":                     "config:2: bok_names.zones: unknown option",
		"bok: {}\ntun: {mtu: 1}\nbok_names: {hosts: {a: x}}": "config:3: bok_names.hosts: not a usable address",

		with("tun", "{mtu: 575}"):                                                 "tun.mtu: must be at least 576",
		with("tun", "{mtu: -1}"):                                                  "tun.mtu: must be at least 576",
		with("counters", "{try_promote: 0}"):                                      "counters.try_promote: must not be 0",
		with("lighthouse", "{interval: -1}"):                                      "lighthouse.interval: must be between 0 and 9223372036",
		with("logging", "{level: loud}"):                                          `not a valid logging level: "loud"`,
		with("logging", "{format: xml}"):                                          "unknown log format `xml`",
		with("tun", "{unsafe_routes: 1}"):                                         "Could not parse tun.unsafe_routes: tun.unsafe_routes is not an array",
		with("tun", "{unsafe_routes: [{route: 10.20.30.0/25, via: 10.20.30.1}]}"): "Could not parse tun.unsafe_routes: entry 1.route",
		with("tun", "{routes: [{mtu: 1300, route: 192.0.2.0/24}]}"):               "Could not parse tun.routes: entry 1.route",
	} {
		checkFails(t, config, newNetworkKey(), id.pki(), "config", want)
	}
	// These are found by Nebula in test mode. Start gets the same errors from Nebula.
	for config, want := range map[string]string{
		with("cipher", "rot13"):                  `unknown cipher {"cipher":"rot13"}`,
		with("pki", "{blocklist: [x]}"):          "Failed to load ca from config: pki.blocklist entries",
		with("firewall", "{inbound: 1}"):         "",
		with("lighthouse", "{hosts: [1.2.3.4]}"): "",
	} {
		checkFails(t, config, newNetworkKey(), id.pki(), "config", want)
	}
}

func TestKeyErrors(t *testing.T) {
	id, key := newIdentity(t), newNetworkKey()
	for keys, want := range map[string]string{
		"":                     "keys: no key",
		"# x\n\n":              "keys: no key",
		"# x\nbok2:x\n":        "keys: line 2: not a bok1 key",
		key + "\n" + key + "x": "keys: line 2: not a bok1 key",
		key + "\n" + key:       "keys: line 2: repeats the key in line 1",
		newNetworkKey() + "\n" + newNetworkKey() + "\n" + newNetworkKey() + "\n" + newNetworkKey() + "\n" + key: "keys: more than four keys",
		strings.Repeat("\n", 65537): "keys: larger than 64 KiB",
	} {
		checkFails(t, text(nil), keys, id.pki(), "keys", want)
	}
}

// TestFirstError covers the order of the checks.
func TestFirstError(t *testing.T) {
	bad := identity{"x", "x", "x"}.pki()
	checkFails(t, "bok: 1", "", "x", "internal", "pki: ")
	checkFails(t, "bok: 1", "", bad, "config", "config:1: ")
	checkFails(t, with("tun", "{mtu: 1}"), "", bad, "config", "tun.mtu")
	checkFails(t, text(nil), "", bad, "keys", "keys: ")
	checkFails(t, with("tun", "{routes: 1}"), newNetworkKey(), bad, "ca", "pki.ca")
	checkFails(t, with("tun", "{routes: 1}"), newNetworkKey(), identity{newIdentity(t).ca, "x", "x"}.pki(), "cert", "pki.cert")
}

// TestGatewayWeights uses a sum that is 0 in 32 bits. Nebula panics there on such systems,
// which must happen before it owns the real descriptor.
func TestGatewayWeights(t *testing.T) {
	n := newTestNode(t, hooks{})
	n.config = with("tun", `{unsafe_routes: [{route: 192.0.2.0/24, via: [
		{gateway: 10.20.30.1, weight: 2147483647}, {gateway: 10.20.30.2, weight: 2147483647}, {gateway: 10.20.30.3, weight: 2}]}]}`)
	if strconv.IntSize == 64 {
		n.mustStart()
		return
	}
	checkFails(t, n.config, n.key, n.id.pki(), "internal", "internal error: ")
}

// dangerous contains everything that the library must ignore, with values that Nebula or
// CheckValues would refuse if they saw them.
const dangerous = `
sshd: {enabled: true, listen: "127.0.0.1:0", host_key: /nonexistent, authorized_users: 1}
stats: {type: prometheus, listen: "127.0.0.1:0", path: "{", interval: 1s}
local_api: {control: {enabled: true, socket: /nonexistent/control}}
dns: {enabled: true, nameservers: [x]}
`

// TestWatchNetwork: the option is checked, but the library never watches the network itself.
func TestWatchNetwork(t *testing.T) {
	id := newIdentity(t)
	for value, want := range map[string]string{"true": "", "false": "", "1": "config:1: bok.watch_network: must be true or false"} {
		got := parse[checkResult](t, newLibrary(hooks{}).Check("bok: {watch_network: "+value+"}\n"+with("bok", ""), newNetworkKey(), id.pki()))
		if got.Error != want || want == "" && !slices.Equal(got.Warnings, []string{noLighthouse}) {
			t.Errorf("%s: %q, warnings %q", value, got.Error, got.Warnings)
		}
	}
	n, err := check(arguments{with("bok", "{watch_network: true}"), newNetworkKey(), id.pki()})
	if err != nil {
		t.Fatal(err)
	}
	if n.bok.WatchNetwork {
		t.Error("the library would watch the network")
	}
}

func TestIgnoredSections(t *testing.T) {
	n := newTestNode(t, hooks{})
	id := n.id
	config := text(map[string]string{
		"lighthouse": `{am_lighthouse: true, serve_dns: true, dns: {host: 127.0.0.1, port: 0}}`,
		"tun":        `{disabled: true, tx_queue: -1, routines: 1000}`,
		"listen":     `{host: "::1", port: 4242, routines: 1000, send_recv_error: never}`,
		"routines":   "1000",
		"bok":        "{key_file: [not a path]}",
	}) + strings.Split(dangerous, "dns:")[0]
	got := checkOK(t, id, config).Warnings
	slices.Sort(got)
	want := []string{
		"bok.key_file is ignored, the keys are passed separately",
		"bok.public_addrs is not set on a lighthouse or relay, handshakes copied from other nodes will be answered",
		noLighthouse,
		"lighthouse.serve_dns is ignored in the library",
		"listen.port 4242 is known as the port of Nebula, use another one",
		"listen.routines is ignored, the library uses one routine",
		`listen.send_recv_error is not "always", recovery after a crash takes longer`,
		"local_api is ignored in the library",
		"routines is ignored, the library uses one routine",
		"sshd is ignored in the library",
		"stats is ignored in the library",
		"tun.disabled is ignored in the library",
		"tun.routines is ignored, the library uses one routine",
	}
	if !slices.Equal(got, want) {
		t.Errorf("warnings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// Without a value that matters there is no warning.
	got = checkOK(t, id, text(map[string]string{
		"sshd": "null", "stats": "null", "local_api": "null", "routines": "1",
		"lighthouse": "{serve_dns: false, dns: {host: x}}", "tun": "{disabled: false, routines: 0}",
	})).Warnings
	if !slices.Equal(got, []string{noLighthouse}) {
		t.Errorf("warnings: %s", got)
	}
}

// listeners returns the listening sockets and named sockets of the process.
func listeners(t *testing.T) []string {
	t.Helper()
	var found []string
	inodes := strings.Join(openFiles(t), "\n")
	for _, table := range []string{"tcp", "tcp6"} {
		b, err := os.ReadFile("/proc/self/net/" + table)
		must(t, err)
		for _, line := range strings.Split(string(b), "\n")[1:] {
			if f := strings.Fields(line); len(f) > 9 && f[3] == "0A" && strings.Contains(inodes, "socket:["+f[9]+"]") {
				found = append(found, line)
			}
		}
	}
	return found
}

// TestIgnoredEverywhere also covers the start and the reload, and texts that would bring a
// section back if the settings were written as YAML and read again.
func TestIgnoredEverywhere(t *testing.T) {
	const merged = `"<<": {serve_dns: true, dns: {host: 127.0.0.1, port: 0}, interval: -1}`
	listen := fmt.Sprintf("{host: 127.0.0.1, port: %d}", freePort(t))
	config := text(map[string]string{
		"listen":     listen,
		"lighthouse": "{am_lighthouse: true, " + merged + "}",
		"tun":        `{"<<": {disabled: true, mtu: 1, tx_queue: -1}}`,
		`"<<"`:       "{" + strings.ReplaceAll(strings.TrimSpace(dangerous), "\n", ", ") + ", counters: {try_promote: 0}}",
	})
	for name, config := range map[string]string{
		"direct": text(map[string]string{
			"listen":     listen,
			"lighthouse": "{am_lighthouse: true, serve_dns: true, dns: {host: 127.0.0.1, port: 0}}",
		}) + dangerous,
		"merged": config,
	} {
		t.Run(name, func(t *testing.T) {
			n := newTestNode(t, hooks{})
			n.config = config
			n.mustStart()
			for _, step := range []string{"start", "reload"} {
				for _, section := range []string{"sshd", "stats", "local_api", "dns", "lighthouse.serve_dns", "lighthouse.dns", "tun.disabled", "routines", "counters"} {
					if n.running().config.IsSet(section) {
						t.Errorf("after the %s, Nebula sees %s", step, section)
					}
				}
				time.Sleep(50 * time.Millisecond)
				if l := listeners(t); len(l) != 0 {
					t.Errorf("after the %s: %s", step, l)
				}
				if got := n.reload(); got != "" {
					t.Fatalf("reload: %q", got)
				}
			}
			if s := n.status(); s.State != running {
				t.Errorf("status: %+v", s)
			}
		})
	}
}

// TestCheckComputerCalledBok1: an address like bok1:4000 looks like the beginning of a key.
func TestCheckComputerCalledBok1(t *testing.T) {
	checkOK(t, newIdentity(t), with("static_host_map", `{10.20.30.1: ["bok1:4000", "vpn-bok1:4000"]}`))
}

// TestHeader keeps the number of the interface in one step with the header.
func TestHeader(t *testing.T) {
	header, err := os.ReadFile("../../cmd/libbok/bok.h")
	must(t, err)
	number := regexp.MustCompile(`(?m)^#define BOK_INTERFACE (\d+)$`).FindSubmatch(header)
	want := `{"bok":"0.0.1","nebula":"`
	got := newLibrary(hooks{}).Version()
	if number == nil || !strings.HasPrefix(got, want) || !strings.HasSuffix(got, `,"interface":`+string(number[1])+`,"enroll":1,"invite":1,"names":1,"update":1}`) {
		t.Errorf("version %s, header %q", got, number)
	}
}
