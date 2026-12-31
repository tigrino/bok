//go:build linux

package libbok

import (
	"bytes"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/slackhq/nebula/cert"

	"github.com/tigrino/bok/internal/names"
)

// groupsOf returns the part of a certificate in a result that starts with the groups.
func groupsOf(t *testing.T, result string) string {
	t.Helper()
	_, rest, ok := strings.Cut(result, `"groups":`)
	text, _, end := strings.Cut(rest, "}")
	if !ok || !end {
		t.Fatalf("no groups in %s", result)
	}
	return text
}

func TestCheckGroups(t *testing.T) {
	ca := newAuthority(t, -hour, year)
	const secret = "bok1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	for want, groups := range map[string][]string{
		`[],"groups_cut":false`:                                 nil,
		`["phones","family"],"groups_cut":false`:                {"phones", "family"},
		"[\"a\ufffd[2Jb\",\"\ufffd\"],\"groups_cut\":true":      {"a\x1b[2Jb", "\u202e"},
		`["bok1:(hidden)"],"groups_cut":true`:                   {secret},
		`["` + strings.Repeat("ä", 64) + `"],"groups_cut":true`: {strings.Repeat("ä", 65)},
	} {
		result := newLibrary(hooks{}).Check(text(nil), newNetworkKey(), ca.sign(t, request{groups: groups}).pki())
		if got := groupsOf(t, result); got != want {
			t.Errorf("%q: %s", groups, got)
		}
	}
}

// TestCheckGroupsOfVersion2: with certificates of both versions, the groups are those of the
// certificate that the result describes.
func TestCheckGroupsOfVersion2(t *testing.T) {
	ca := newAuthority(t, -hour, year)
	keys := newNodeKeys(t)
	one := ca.sign(t, request{version: cert.Version1, keys: keys, groups: []string{"one"}})
	two := ca.sign(t, request{keys: keys, groups: []string{"two"}})
	for _, text1 := range []string{one.cert + two.cert, two.cert + one.cert} {
		id := two
		id.cert = text1
		result := newLibrary(hooks{}).Check(text(nil), newNetworkKey(), id.pki())
		if got := groupsOf(t, result); got != `["two"],"groups_cut":false` || !strings.Contains(result, fingerprintOf(t, two.cert)) {
			t.Error(result)
		}
	}
}

// TestCheckLargeCertificate: the warning about the size stands between those of the library and those
// about names.
func TestCheckLargeCertificate(t *testing.T) {
	groups := make([]string, 90)
	for i := range groups {
		groups[i] = strings.Repeat("g", 8) + string(rune('A'+i/26)) + string(rune('A'+i%26))
	}
	id := newAuthority(t, -hour, year).sign(t, request{groups: groups})
	got := checkOK(t, id, text(nil)).Warnings
	if len(got) != 2 || !strings.HasPrefix(got[0], `the certificate "phone" is large (groups: 90, networks: 1). `) || got[1] != noLighthouse {
		t.Errorf("%q", got)
	}
}

func TestNamesGroups(t *testing.T) {
	ca := newAuthority(t, -90*24*hour, year)
	sign := func(r request) string { return ca.sign(t, r).cert }
	const month = 30 * 24 * hour
	list := listOf(t,
		sign(request{name: "plain", network: "10.20.30.2/24"}),
		sign(request{name: "nas", network: "10.20.30.3/24", groups: []string{"servers", "a\nb"}}),
		sign(request{name: "late", network: "10.20.30.4/24", groups: []string{"late"}, from: -month, to: -hour}),
		sign(request{name: "cam", network: "10.20.30.5/24", groups: []string{"one"}}),
		sign(request{name: "cam", network: "10.20.30.6/24", groups: []string{"two"}}),
		sign(request{name: "new", network: "10.20.30.7/24", groups: []string{"earlier"}, from: -3 * hour}),
		sign(request{name: "new", network: "10.20.30.7/24", groups: []string{"renewed"}, from: -2 * hour}),
	)
	lighthouse := netip.MustParseAddr("10.20.30.1")
	phone := ca.sign(t, request{network: "10.20.30.99/24"})
	config := text(map[string]string{
		"lighthouse":      "{hosts: [10.20.30.1]}",
		"static_host_map": `{10.20.30.1: ["192.0.2.1:1"]}`,
		"bok_names":       "{hosts: {printer: 192.0.2.10}}",
	})
	stored := names.Lists{lighthouse: list}.Marshal([]netip.Addr{lighthouse})
	got := parse[namesText](t, newLibrary(hooks{}).Names(config, phone.pki(), stored))
	var lines []string
	for _, h := range got.Hosts {
		if h.Certificate == nil {
			if h.Groups != nil || h.GroupsCut != nil {
				t.Errorf("a fixed name with groups: %+v", h)
			}
			continue
		}
		if h.Groups == nil || h.GroupsCut == nil {
			t.Fatalf("%s without groups", *h.Certificate)
		}
		cut := ""
		if *h.GroupsCut {
			cut = " cut"
		}
		lines = append(lines, *h.Certificate+" "+strings.Join(h.Groups, ",")+cut)
	}
	slices.Sort(lines)
	if want := []string{"cam one", "cam two", "late late", "nas servers,a\ufffdb cut", "new renewed", "plain "}; !slices.Equal(lines, want) {
		t.Errorf("%q", lines)
	}
}

// TestNamesManyGroups: characters that JSON writes with six bytes, in as many groups as fit. The
// result stays complete and below the size in DESIGN 16.2.
func TestNamesManyGroups(t *testing.T) {
	ca := newAuthority(t, -hour, year)
	lighthouse := netip.MustParseAddr("10.20.30.1")
	phone := ca.sign(t, request{network: "10.20.30.99/24"})
	groups := make([]string, 300)
	for i := range groups {
		groups[i] = "<"
	}
	var members []string
	for i := range 60 {
		members = append(members, ca.sign(t, request{
			name: "n" + string(rune('a'+i/26)) + string(rune('a'+i%26)), network: netip.AddrFrom4([4]byte{10, 20, 30, byte(100 + i)}).String() + "/24", groups: groups,
		}).cert)
	}
	stored := names.Lists{lighthouse: listOf(t, members...)}.Marshal([]netip.Addr{lighthouse})
	config := text(map[string]string{"lighthouse": "{hosts: [10.20.30.1]}", "static_host_map": `{10.20.30.1: ["192.0.2.1:1"]}`})
	result := newLibrary(hooks{}).Names(config, phone.pki(), stored)
	got := parse[namesText](t, result)
	if len(got.Hosts) != 60 {
		t.Fatalf("%d hosts", len(got.Hosts))
	}
	for _, h := range got.Hosts {
		if len(h.Groups) != 256 || !*h.GroupsCut {
			t.Fatalf("%d groups, %v", len(h.Groups), *h.GroupsCut)
		}
	}
	if n := bytes.Count([]byte(result), []byte(`\u003c`)); n != 60*256 || len(result) > 1<<20 {
		t.Errorf("%d characters, %d bytes", n, len(result))
	}
}
