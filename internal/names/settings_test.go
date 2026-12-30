package names

import (
	"slices"
	"strings"
	"testing"
)

func TestCleanName(t *testing.T) {
	label := strings.Repeat("a", 63)
	longest := label + "." + label + "." + label + "." + label[:61]
	for name, want := range map[string]string{
		"nas": "nas", "NAS.Bok": "nas.bok", "a-b.c1": "a-b.c1", "1.a": "1.a", "xn--bcher-kva": "xn--bcher-kva",
		"3com": "3com", label: label, longest: longest,
		"": "", ".": "", "a.": "", ".a": "", "a..b": "", "-a": "", "a-": "", "a.-b": "", "1": "", "a.1": "", "10.20.30.1": "",
		"a_b": "", "a b": "", "b\u00fccher": "", "na\u212a": "", "a\x00": "", "a\n": "", label + "a": "", longest + "a": "",
	} {
		got, ok := CleanName(name)
		if got != want || ok != (want != "") {
			t.Errorf("%q: %q, %v", name, got, ok)
		}
	}
}

func TestCheckZone(t *testing.T) {
	for zone, want := range map[string][2]bool{ // warn, ok
		"bok": {false, true}, "internal": {false, true}, "home.arpa": {false, true}, "x.home.arpa": {false, true},
		"bok.example.com": {false, true}, "lab": {true, true}, "example.com": {true, true}, "a.bok": {true, true},
		"local": {}, "localhost": {}, "onion": {}, "invalid": {}, "arpa": {}, "a.local": {}, "in-addr.arpa": {}, "xhome.arpa": {},
		"a.b.localhost": {}, "mylocal": {true, true},
	} {
		warn, ok := CheckZone(zone)
		if ok != want[1] || warn != want[0] {
			t.Errorf("%s: warn %v, ok %v", zone, warn, ok)
		}
	}
}

func TestAnswered(t *testing.T) {
	long := strings.Repeat("a", 63)
	for _, zone := range []string{"bok", "bok.example.com"} {
		for name, want := range map[string]string{
			"nas":                  "nas." + zone,
			"NAS":                  "nas." + zone,
			"nas." + zone:          "nas." + zone,
			"Nas." + zone:          "nas." + zone,
			long:                   long + "." + zone,
			"1.":                   "!characters",
			"1":                    "!characters",
			"Living room":          "!characters",
			"b\u00fccher":          "!characters",
			"nas." + zone + ".":    "!characters",
			"wpad":                 "!reserved",
			"WPAD." + zone:         "!reserved",
			"isatap.example.org":   "!reserved",
			"localhost":            "!reserved",
			"desk.lab":             "!dots",
			"google.com":           "!dots",
			"google.com." + zone:   "!dots",
			"nasbok.example.org":   "!dots",
			"wpad.google." + zone:  "!reserved",
			"google.wpad." + zone:  "!dots",
			strings.ToUpper(zone):  map[bool]string{true: "bok.bok", false: "!dots"}[zone == "bok"],
			"":                     "!characters",
			"x" + zone + ".org.x1": "!dots",
		} {
			names, problem := Answered(name, zone)
			if problem != "" {
				names = append(names, "!"+problem)
			}
			if !slices.Equal(names, []string{want}) {
				t.Errorf("%q in %s: %q, want %q", name, zone, names, want)
			}
		}
	}
}

func TestOverlap(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"bok", "bok", true}, {"a.bok", "bok", true}, {"example.com", "dev.example.com", true}, {"abok", "bok", false}, {".bok", "bok", true}, {"", "bok", false}, {"example.com", "bok", false}} {
		if Overlap(c.a, c.b) != c.want || Overlap(c.b, c.a) != c.want {
			t.Errorf("%q, %q", c.a, c.b)
		}
	}
}
