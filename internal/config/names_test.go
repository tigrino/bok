package config

import (
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tigrino/bok/internal/names"
)

func parseNames(t *testing.T, text string) *names.Settings {
	t.Helper()
	s, err := ParseNames([]byte(text))
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	return s
}

// describe is a short form of the settings.
func describe(s *names.Settings) string {
	text := fmt.Sprint(s.Enabled, " ", s.Zone)
	for _, h := range s.Hosts {
		text += fmt.Sprint(" ", h.Name, h.Addrs)
	}
	return text
}

func TestNames(t *testing.T) {
	for text, want := range map[string]string{
		"":                                      "true bok",
		"bok: {}":                               "true bok",
		"bok_names: {}":                         "true bok",
		"bok_names: {enabled: false}":           "false bok",
		"bok_names: {enabled: True, zone: LAB}": "true lab",
		"bok_names: {zone: home.arpa, hosts: {}}": "true home.arpa",
		"bok_names: {zone: x.internal}":           "true x.internal",
		"bok_names:\n  hosts:\n    printer: 192.0.2.10\n    camera.bok: [10.20.30.91, '2001:db8::10']": "true bok camera.bok[10.20.30.91 2001:db8::10] printer.bok[192.0.2.10]",
		"bok_names: {hosts: {B: 192.0.2.1, a.C.Bok: 192.0.2.1, bok: 192.0.2.1}}":                       "true bok a.c.bok[192.0.2.1] b.bok[192.0.2.1] bok[192.0.2.1]",
		"bok_names: {hosts: {a: '::ffff:192.0.2.1'}}":                                                  "true bok a.bok[192.0.2.1]",
		"bok_names: {hosts: {a: [192.0.2.1]}, zone: bok.example.com}":                                  "true bok.example.com a.bok.example.com[192.0.2.1]",
		"x: &x 192.0.2.1\ny: &y {b: *x}\nbok_names: {hosts: {<<: *y, a: [*x]}}":                        "true bok a.bok[192.0.2.1] b.bok[192.0.2.1]",
		"x: &x {zone: lab}\nbok_names: *x":                                                             "true lab",
	} {
		if got := describe(parseNames(t, text)); got != want {
			t.Errorf("%s\n%s\nwant %s", text, got, want)
		}
	}
	if !reflect.DeepEqual(parseNames(t, "a: 1"), names.Default()) {
		t.Error("wrong defaults")
	}

	// The largest section.
	zone := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 61)
	text := "bok_names:\n  zone: " + zone + "\n  hosts:\n"
	for i := range 64 {
		text += fmt.Sprintf("    %s%02d: [192.0.2.1", strings.Repeat("x", 61), i)
		for n := range 7 {
			text += fmt.Sprintf(", 192.0.2.%d", n+2)
		}
		text += "]\n"
	}
	if s := parseNames(t, text); len(s.Hosts) != 64 || len(s.Hosts[0].Name) != 253 || len(s.Hosts[63].Addrs) != 8 {
		t.Errorf("%d hosts", len(s.Hosts))
	}
}

func TestNamesErrors(t *testing.T) {
	const (
		name    = "bok_names.hosts: not a DNS name"
		outside = "bok_names.hosts: the name is not in the zone"
		twice   = "bok_names.hosts: the name appears twice"
		number  = "bok_names.hosts: must have 1 to 8 addresses"
		address = "bok_names.hosts: not a usable address"
		zone    = "bok_names.zone: not a DNS name"
		mapping = "bok_names.hosts: must be a mapping"
	)
	hosts := func(lines ...string) string { return "bok_names:\n  hosts:\n    " + strings.Join(lines, "\n    ") }
	bare := strings.TrimPrefix(func() string { k, _ := newKey(t); return k }(), "bok1:")
	var many []string
	for i := range 65 {
		many = append(many, fmt.Sprintf("h%d: 192.0.2.1", i))
	}
	for text, want := range map[string]string{
		"bok_names:":                                            "1: bok_names: must be a mapping",
		"\nbok_names: text":                                     "2: bok_names: must be a mapping",
		"bok_names: []":                                         "1: bok_names: must be a mapping",
		"bok_names:\n  zones: [bok]":                            "2: bok_names.zones: unknown option",
		"bok_names:\n  zone: 1\n  b: 1\n  a: 1":                 "4: bok_names.a: unknown option",
		"bok_names:\n  ? " + bare + "\n  : 1":                   "2: bok_names: unknown option",
		"bok_names:\n  enabled: 1":                              "2: bok_names.enabled: must be true or false",
		"bok_names:\n  enabled:":                                "2: bok_names.enabled: must be true or false",
		"bok_names:\n  enabled: 'true'\n  zone: 1":              "2: bok_names.enabled: must be true or false",
		"bok_names:\n  enabled: yes":                            "2: bok_names.enabled: must be true or false",
		"bok_names:\n  enabled: [true]":                         "2: bok_names.enabled: must be true or false",
		"bok_names:\n  hosts: 1\n  zone: a_b":                   "3: " + zone,
		"bok_names:\n  zone:":                                   "2: " + zone,
		"bok_names:\n  zone: true":                              "2: " + zone,
		"bok_names:\n  zone: [bok]":                             "2: " + zone,
		"bok_names:\n  zone: bok.":                              "2: " + zone,
		"bok_names:\n  zone: ''":                                "2: " + zone,
		"bok_names:\n  zone: " + strings.Repeat("a.", 95):       "2: " + zone,
		"bok_names:\n  zone: " + strings.Repeat("a.", 95) + "a": "2: " + zone, // 191 characters
		"bok_names:\n  zone: aB3" + strings.Repeat("x", 40):     "2: " + zone, // could be a key
		"bok_names:\n  zone: Local":                             "2: bok_names.zone: reserved",
		"bok_names:\n  zone: x.arpa":                            "2: bok_names.zone: reserved",
		"bok_names:\n  hosts:":                                  "2: " + mapping,
		"bok_names:\n  hosts: []":                               "2: " + mapping,
		"bok_names:\n  hosts:\n    - printer":                   "3: " + mapping,
		hosts(many...):                                          "3: bok_names.hosts: more than 64 names",
		hosts("a: 192.0.2.1", "a_b: 192.0.2.1"):                 "4: " + name,
		hosts("a.: 192.0.2.1"):                                  "3: " + name,
		hosts("'': 192.0.2.1"):                                  "3: " + name,
		hosts("5: 192.0.2.1"):                                   "3: " + name,
		hosts("a.lab: 192.0.2.1"):                               "3: " + outside,
		hosts("abok: 192.0.2.1", "x.abok: 1"):                   "4: " + outside,
		hosts("printer: 192.0.2.1", "Printer.bok: 192.0.2.1"):   "3: " + twice, // sorted as written
		hosts("printer: 192.0.2.1", "printer.bok: x"):           "4: " + twice,
		hosts("a:"):                           "3: " + number,
		hosts("a: []"):                        "3: " + number,
		hosts("a: {}"):                        "3: " + number,
		hosts("a: 1"):                         "3: " + number,
		hosts("a:", "  - 192.0.2.1", "  - 5"): "3: " + address,
		hosts("a: [[192.0.2.1]]"):             "3: " + address, hosts("a: [5]"): "3: " + address, hosts("a: [null]"): "3: " + address,
		hosts("a: [192.0.2.1, 192.0.2.2, 192.0.2.3, 192.0.2.4, 192.0.2.5, 192.0.2.6, 192.0.2.7, 192.0.2.8, 192.0.2.9]"): "3: " + number,
		hosts("a: 192.0.2"):                         "3: " + address,
		hosts("a: 192.0.2.1:80"):                    "3: " + address,
		hosts("a: host"):                            "3: " + address,
		hosts("a: ''"):                              "3: " + address,
		hosts("a: 0.0.0.0"):                         "3: " + address,
		hosts("a: '::'"):                            "3: " + address,
		hosts("a: 127.0.0.1"):                       "3: " + address,
		hosts("a: '::1'"):                           "3: " + address,
		hosts("a: '::ffff:127.0.0.1'"):              "3: " + address,
		hosts("a: 224.0.0.1"):                       "3: " + address,
		hosts("a: 'ff02::1'"):                       "3: " + address,
		hosts("a: 255.255.255.255"):                 "3: " + address,
		hosts("a: 'fe80::1%eth0'"):                  "3: " + address,
		hosts("a: [192.0.2.1, 192.0.2.1]"):          "3: " + address,
		hosts("a: [192.0.2.1, '::ffff:192.0.2.1']"): "3: " + address,
		hosts("b: x", "a: []"):                      "4: " + number, // in alphabetical order
	} {
		_, err := ParseNames([]byte(text))
		wantError(t, err, "config:"+want)
		// The same in a file.
		path := write(t, filepath.Join(t.TempDir(), "config.yml"), text)
		_, err = LoadNames(path)
		wantError(t, err, path+":"+want)
	}
}

func TestNamesFiles(t *testing.T) {
	dir := t.TempDir()
	key, _ := newKey(t)
	keys := write(t, filepath.Join(dir, "keys"), key)
	a := write(t, filepath.Join(dir, "a.yml"), "bok: {key_file: "+keys+"}\n")
	if s, err := LoadNames(dir); err != nil || !reflect.DeepEqual(s, names.Default()) {
		t.Errorf("without a section: %v, %v", s, err)
	}
	// In another file than the section bok.
	b := write(t, filepath.Join(dir, "sub", "b.yaml"), "bok_names: {zone: lab}\n")
	symlink(t, b, filepath.Join(dir, "c.yml"))
	if s, err := LoadNames(dir); err != nil || s.Zone != "lab" {
		t.Errorf("%v, %v", s, err)
	}
	if _, err := Load(dir, 0); err != nil {
		t.Error(err)
	}
	write(t, a, "bok: {key_file: "+keys+"}\nbok_names:\n")
	_, err := LoadNames(dir)
	want := []string{a, filepath.Join(dir, "c.yml")}
	if slices.Contains(want, b) || err == nil {
		t.Fatal(err)
	}
	wantError(t, err, "bok_names section in more than one file: "+strings.Join(want, ", "))
	_, err = LoadNames(filepath.Join(dir, "missing"))
	wantError(t, err, "no config files found at "+filepath.Join(dir, "missing"))
}
