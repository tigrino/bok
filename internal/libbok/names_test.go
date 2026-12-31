//go:build linux

package libbok

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/slackhq/nebula/cert"

	"github.com/tigrino/bok/internal/names"
)

type hostText struct {
	Names, Addrs                               []string
	Certificate, Fingerprint, Expires, Problem *string
	Connected                                  *bool
	Groups                                     []string
	GroupsCut                                  *bool `json:"groups_cut"`
}

type namesText struct {
	Node        string
	Zones       []string
	Hosts       []hostText
	Lighthouses []struct {
		Addr, State  string
		Certificates int
	}
	Stored *string

	Code, Error string
}

func (n namesText) short() string {
	or := func(s *string) string {
		if s == nil {
			return "null"
		}
		return *s
	}
	var lines []string
	for _, h := range n.Hosts {
		lines = append(lines, fmt.Sprintf("%s|%s|%s|%s", strings.Join(h.Names, ","), or(h.Certificate), strings.Join(h.Addrs, ","), or(h.Problem)))
	}
	for _, l := range n.Lighthouses {
		lines = append(lines, fmt.Sprintf("%s %s %d", l.Addr, l.State, l.Certificates))
	}
	return strings.Join(lines, "\n")
}

func certificate(t testing.TB, text string) cert.Certificate {
	t.Helper()
	c, _, err := cert.UnmarshalCertificateFromPEM([]byte(text))
	must(t, err)
	return c
}

func fingerprintOf(t testing.TB, text string) string {
	t.Helper()
	f, err := certificate(t, text).Fingerprint()
	must(t, err)
	return f
}

// listOf makes a list of PEM texts as a lighthouse would.
func listOf(t testing.TB, texts ...string) *names.List {
	t.Helper()
	var data []byte
	for _, text := range texts {
		c := certificate(t, text)
		b, err := c.Marshal()
		must(t, err)
		data = append(data, byte(c.Version()))
		data = binary.BigEndian.AppendUint16(data, uint16(len(b)))
		data = append(data, b...)
	}
	l, _, err := names.ParseList(data)
	must(t, err)
	return l
}

func TestCheckNames(t *testing.T) {
	const (
		unreachable = "bok_names: dns.nameservers cannot be reached through the VPN, lookups are off"
		everything  = "bok_names: all traffic goes through the VPN, but lookups of other names do not"
		outside     = "bok_names.hosts: printer.bok has an address outside of the VPN and its routes"
	)
	ca := newAuthority(t, -hour, year)
	id := ca.sign(t, request{network: "10.20.30.7/24 2001:db8:1::7/64"})
	hosts := `static_host_map: {10.20.30.1: ["192.0.2.1:1"], 10.20.30.2: ["192.0.2.1:1"], 10.20.30.7: ["192.0.2.1:1"], "2001:db8:1::1": ["192.0.2.1:1"]}`
	for name, c := range map[string]struct {
		config          string
		servers, search []string
		warnings        []string
	}{
		"nothing":               {"", nil, []string{"bok"}, []string{noLighthouse}},
		"the first lighthouse":  {"lighthouse: {hosts: [10.20.30.7, 10.20.30.2, 10.20.30.1]}\n" + hosts, []string{"10.20.30.2"}, []string{"bok"}, nil},
		"IPv6":                  {"lighthouse: {hosts: ['2001:db8:1::1', 10.20.30.1]}\n" + hosts, []string{"2001:db8:1::1"}, []string{"bok"}, nil},
		"dns is not enabled":    {"lighthouse: {hosts: [10.20.30.1]}\ndns: {enabled: false, nameservers: [10.20.30.9]}\n" + hosts, []string{"10.20.30.1"}, []string{"bok"}, nil},
		"dns":                   {"lighthouse: {hosts: [10.20.30.1]}\ndns: {enabled: true, nameservers: [10.20.30.9, 10.20.30.7, 198.51.100.1, 192.0.2.53], search_domains: [example.com]}\ntun: {unsafe_routes: [{route: 192.0.2.0/24, via: 10.20.30.5}]}\n" + hosts, []string{"10.20.30.9", "192.0.2.53"}, []string{"bok", "example.com"}, nil},
		"dns out of reach":      {"dns: {enabled: true, nameservers: [192.0.2.53], match_domains: []}\ntun: {unsafe_routes: [{route: 192.0.2.0/24, via: 10.20.30.5, install: false}]}", nil, []string{"bok"}, []string{unreachable}},
		"search domains":        {"dns: {enabled: true, nameservers: [10.20.30.1], search_domains: [example.com, bok, x.bok, Example.org]}", []string{"10.20.30.1"}, []string{"bok", "example.com", "Example.org"}, nil},
		"search above the zone": {"dns: {enabled: true, nameservers: [10.20.30.1], search_domains: [com, example.com, dev.example.com, a.dev.example.com, b.example.com]}\nbok_names: {zone: dev.example.com}", []string{"10.20.30.1"}, []string{"dev.example.com", "b.example.com"}, nil},
		"all traffic":           {"lighthouse: {hosts: [10.20.30.1]}\ntun: {unsafe_routes: [{route: 0.0.0.0/0, via: 10.20.30.1}]}\n" + hosts, []string{"10.20.30.1"}, []string{"bok"}, []string{everything}},
		"all traffic, IPv6":     {"lighthouse: {hosts: [10.20.30.1]}\ntun: {unsafe_routes: [{route: '::/0', via: 10.20.30.1}]}\n" + hosts, []string{"10.20.30.1"}, []string{"bok"}, []string{everything}},
		"all traffic with dns":  {"dns: {enabled: true, nameservers: [198.51.100.1], match_domains: []}\ntun: {unsafe_routes: [{route: 0.0.0.0/0, via: 10.20.30.1}]}", []string{"198.51.100.1"}, []string{"bok"}, nil},
		"zone on the Internet":  {"lighthouse: {hosts: [10.20.30.1]}\nbok_names: {zone: lab}\n" + hosts, []string{"10.20.30.1"}, []string{"lab"}, []string{"bok_names.zone: names in lab are never looked up on the Internet"}},
		"host out of reach":     {"lighthouse: {hosts: [10.20.30.1]}\nbok_names: {hosts: {printer: [10.20.30.9, 192.0.2.10], nas: 10.20.30.5}}\n" + hosts, []string{"10.20.30.1"}, []string{"bok"}, []string{outside}},
		"host behind a route":   {"lighthouse: {hosts: [10.20.30.1]}\nbok_names: {hosts: {printer: 192.0.2.10}}\ntun: {unsafe_routes: [{route: 192.0.2.10/32, via: 10.20.30.5}]}\n" + hosts, []string{"10.20.30.1"}, []string{"bok"}, nil},
		"nothing but a zone":    {"bok_names: {zone: lab}", nil, []string{"lab"}, []string{"bok_names.zone: names in lab are never looked up on the Internet", noLighthouse}},
		"lighthouse itself":     {"lighthouse: {hosts: [10.20.30.7]}\nstatic_host_map: {10.20.30.7: ['192.0.2.1:1']}", nil, []string{"bok"}, []string{noLighthouse}},
	} {
		got := checkOK(t, id, text(nil)+c.config+"\n")
		if got.Names == nil {
			t.Errorf("%s: %+v", name, got)
			continue
		}
		if !slices.Equal(got.Names.Servers, c.servers) || !slices.Equal(got.Names.SearchDomains, c.search) || got.Names.Servers == nil || got.Names.Hosts == nil ||
			!slices.Equal(got.Names.Zones, c.search[:1]) {
			t.Errorf("%s: %+v", name, *got.Names)
		}
		if warnings := slices.DeleteFunc(got.Warnings, func(w string) bool { return !strings.HasPrefix(w, "bok_names") }); !slices.Equal(warnings, c.warnings) {
			t.Errorf("%s: %q", name, warnings)
		}
		if got.Certificate.Fingerprint != fingerprintOf(t, id.cert) {
			t.Errorf("%s: fingerprint %s", name, got.Certificate.Fingerprint)
		}
	}

	got := checkOK(t, id, with("bok_names", "{zone: lab, hosts: {x.y.lab: 192.0.2.9, printer: ['2001:db8::10', 192.0.2.10], Lab: 192.0.2.1}}"))
	if hosts := fmt.Sprint(got.Names.Hosts); hosts != "[{[lab] [192.0.2.1]} {[printer.lab] [2001:db8::10 192.0.2.10]} {[x.y.lab] [192.0.2.9]}]" {
		t.Error(hosts)
	}
	got = checkOK(t, id, with("bok_names", "{enabled: false, zone: lab, hosts: {printer: 192.0.2.10}}"))
	if got.Names != nil || got.Certificate.Fingerprint == "" || len(got.Warnings) != 1 {
		t.Errorf("%+v", got)
	}
}

func TestNames(t *testing.T) {
	ca := newAuthority(t, -90*24*hour, year)
	const month = 30 * 24 * hour
	member := func(name, network string) string { return ca.sign(t, request{name: name, network: network}).cert }
	phone := ca.sign(t, request{})
	nas := member("nas.bok", "10.20.30.5/24")
	desk := member("desk.lab", "10.20.30.8/24")
	foreign := newAuthority(t, -hour, year).sign(t, request{name: "bank", network: "10.20.30.9/24", from: -hour / 2}).cert
	late := ca.sign(t, request{name: "late", network: "10.20.30.6/24", from: -month, to: -hour}).cert

	config := text(map[string]string{
		"lighthouse":      "{hosts: [10.20.30.1, 10.20.30.2, 10.20.30.7, 10.20.30.1]}",
		"static_host_map": `{10.20.30.1: ["192.0.2.1:1"], 10.20.30.2: ["192.0.2.2:1"]}`,
		"bok_names":       "{hosts: {printer: 192.0.2.10}}",
	})
	one, two, other := netip.MustParseAddr("10.20.30.1"), netip.MustParseAddr("10.20.30.2"), netip.MustParseAddr("10.20.30.99")
	lists := names.Lists{one: listOf(t, nas, desk, foreign), two: listOf(t, late, nas), other: listOf(t, member("x", "10.20.30.77/24"))}
	stored := lists.Marshal([]netip.Addr{other, two, one})
	pki := toJSON(map[string]string{"ca": phone.ca, "cert": phone.cert})
	l := newLibrary(hooks{})

	text1 := l.Names(config, pki, stored)
	got := parse[namesText](t, text1)
	const hosts = "printer.bok|null|192.0.2.10|null\nnas.bok|nas.bok|10.20.30.5|null\n|desk.lab|10.20.30.8|dots\n|late|10.20.30.6|expired\n"
	if got.short() != hosts+"10.20.30.1 none 3\n10.20.30.2 none 2" {
		t.Errorf("%s", got.short())
	}
	if got.Node != fingerprintOf(t, phone.cert) || !slices.Equal(got.Zones, []string{"bok"}) {
		t.Errorf("%+v", got)
	}
	delete(lists, other)
	if got.Stored == nil || *got.Stored != lists.Marshal([]netip.Addr{one, two}) {
		t.Error("the stored text is wrong")
	}
	if h := got.Hosts[1]; *h.Fingerprint != fingerprintOf(t, nas) || *h.Expires != utc(certificate(t, nas).NotAfter()) || h.Connected != nil {
		t.Errorf("%+v", h)
	}
	if h := got.Hosts[0]; h.Fingerprint != nil || h.Expires != nil || h.Connected != nil {
		t.Errorf("%+v", h)
	}
	if again := l.Names(config, phone.pki(), *got.Stored); again != text1 {
		t.Error("another result with the private key and the new text")
	}

	// Without a list, and with a text that cannot be used.
	for text, want := range map[string]string{"": "boknames1:AA", "boknames1:x": "null", "x": "null"} {
		got := parse[namesText](t, l.Names(config, pki, text))
		stored := "null"
		if got.Stored != nil {
			stored = *got.Stored
		}
		if stored != want || got.short() != "printer.bok|null|192.0.2.10|null\n10.20.30.1 none 0\n10.20.30.2 none 0" {
			t.Errorf("%q: %+v", text, got)
		}
	}
	// Switched off.
	off := strings.Replace(config, "bok_names: {", "bok_names: {enabled: false, zone: lab, ", 1)
	if got, want := l.Names(off, pki, stored), `{"node":"`+fingerprintOf(t, phone.cert)+`","zones":["lab"],"hosts":[],"lighthouses":[],"stored":null}`; got != want {
		t.Errorf("%s\nwant %s", got, want)
	}
	// The block list counts.
	blocked := with("pki", "{blocklist: ['"+fingerprintOf(t, nas)+"']}") + "lighthouse: {hosts: [10.20.30.1]}\n"
	if got := parse[namesText](t, l.Names(blocked, pki, stored)); got.short() != "|desk.lab|10.20.30.8|dots\n10.20.30.1 none 3" {
		t.Error(got.short())
	}
	// An expired certificate of the phone is no reason to show nothing.
	old := ca.sign(t, request{from: -2 * hour, to: -hour})
	if got := parse[namesText](t, l.Names(config, old.pki(), "")); got.Error != "" || got.Node != fingerprintOf(t, old.cert) {
		t.Errorf("%+v", got)
	}
}

func TestNamesErrors(t *testing.T) {
	ca := newAuthority(t, -hour, year)
	id := ca.sign(t, request{})
	l := newLibrary(hooks{})
	pki := func(ca, cert string) string { return toJSON(map[string]string{"ca": ca, "cert": cert}) }
	const none = `{"code":"no_names","error":"no node with names"}`
	if got := l.Names("", "", ""); got != none {
		t.Error(got)
	}
	for name, c := range map[string]struct{ config, pki, stored, code, want string }{
		"only a stored text": {"", "", "boknames1:AA", "config", "no bok section in config"},
		"only pki":           {"", id.pki(), "", "config", "no bok section in config"},
		"pki":                {text(nil), "x", "", "internal", "pki: not a JSON object"},
		"section":            {with("bok_names", "{zone: local}"), id.pki(), "", "config", "config:2: bok_names.zone: reserved"},
		"too large":          {strings.Repeat("#", maxConfig+1), id.pki(), "", "config", "config: larger than 1 MiB"},
		"value":              {with("tun", "{mtu: 1}"), id.pki(), "", "config", "tun.mtu: must be at least 576"},
		"no certificate":     {text(nil), "", "", "ca", "pki.ca: missing"},
		"no own certificate": {text(nil), pki(id.ca, ""), "", "cert", "pki.cert: missing"},
		"a file":             {text(nil), pki("/etc/bok/ca.crt", id.cert), "", "ca", "pki.ca: must be a PEM text"},
		"another CA":         {text(nil), pki(newAuthority(t, -hour, year).pem, id.cert), "", "cert", "pki.cert: could not find ca"},
		"another CA, old":    {text(nil), pki(newAuthority(t, -hour, year).pem, ca.sign(t, request{from: -hour / 2, to: -hour / 4}).cert), "", "cert", "pki.cert: could not find ca"},
		"blocked":            {with("pki", "{blocklist: ['"+fingerprintOf(t, id.cert)+"']}"), id.pki(), "", "cert", "pki.cert: certificate is in the block list"},
		"later":              {text(nil), ca.sign(t, request{from: hour / 2}).pki(), "", "cert_not_yet_valid", "pki.cert: the certificate is not valid before"},
	} {
		if got := parse[failureResult](t, l.Names(c.config, c.pki, c.stored)); got.Code != c.code || !strings.HasPrefix(got.Error, c.want) {
			t.Errorf("%s: %+v", name, got)
		}
	}

	// A node that was started with bok_start has nothing to do with names.
	n := newTestNode(t, hooks{})
	n.config = with("lighthouse", "{am_lighthouse: true}")
	n.config = strings.Replace(n.config, "port: 0", fmt.Sprintf("port: %d", freePort(t)), 1)
	n.mustStart()
	if got := n.Names("", "", ""); got != none {
		t.Error(got)
	}
	n.Stop()
	if got := n.Names("", "", ""); got != none {
		t.Error(got)
	}
	if log := n.logText(); strings.Contains(log, "names") || strings.Contains(log, "Names") {
		t.Errorf("log:\n%s", log)
	}
}

// TestNamesHidesKeys: a certificate can contain anything.
func TestNamesHidesKeys(t *testing.T) {
	ca := newAuthority(t, -hour, year)
	id, key := ca.sign(t, request{}), newNetworkKey()
	list := listOf(t, ca.sign(t, request{name: key, network: "10.20.30.5/24"}).cert, ca.sign(t, request{name: "a\x1b[2J\u202e", network: "10.20.30.6/24"}).cert)
	config := text(map[string]string{"lighthouse": "{hosts: [10.20.30.1]}"})
	one := netip.MustParseAddr("10.20.30.1")
	got := parse[namesText](t, newLibrary(hooks{}).Names(config, id.pki(), names.Lists{one: list}.Marshal([]netip.Addr{one})))
	if got.short() != "|a\ufffd[2J\ufffd|10.20.30.6|characters\n|bok1:(hidden)|10.20.30.5|characters\n10.20.30.1 none 2" {
		t.Errorf("%q", got.short())
	}
}
