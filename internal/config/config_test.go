package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/tigrino/bok/internal/codec"
	"github.com/tigrino/bok/internal/transport"
)

func newKey(t *testing.T) (text, fingerprint string) {
	t.Helper()
	var secret [codec.KeyLen]byte
	rand.Read(secret[:])
	key, err := codec.Derive(secret)
	if err != nil {
		t.Fatal(err)
	}
	return codec.EncodeKey(secret), key.Fingerprint()
}

func write(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skip("no symbolic links here:", err)
	}
}

// load reads a configuration file with the given content, in which KEYS stands for a
// valid key file.
func load(t *testing.T, content string, listenPort int) (*transport.Settings, error, string) {
	t.Helper()
	dir := t.TempDir()
	text, _ := newKey(t)
	keys := write(t, filepath.Join(dir, "keys"), text+"\n")
	path := write(t, filepath.Join(dir, "config.yml"), strings.ReplaceAll(content, "KEYS", keys))
	s, err := Load(path, listenPort)
	return s, err, path
}

func wantError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want %q", want)
	}
	if err.Error() != want {
		t.Fatalf("error %q\nwant  %q", err, want)
	}
}

func TestDefaults(t *testing.T) {
	s, err, _ := load(t, "bok:\n  key_file: KEYS\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Keys) != 1 || len(s.PublicAddrs) != 0 || s.MaxDatagram != 1232 || s.PaddingMax != 512 || !s.WatchNetwork ||
		s.Junk != (transport.Junk{CountMin: 2, CountMax: 5, SizeMin: 64, SizeMax: 512}) {
		t.Errorf("wrong defaults: %+v", s)
	}
}

func TestAllOptions(t *testing.T) {
	s, err, _ := load(t, `
listen: {port: 23817}
bok:
  key_file: KEYS
  public_addrs:
    - 203.0.113.10
    - "203.0.113.10:4000"
    - 2001:db8::10
    - "[2001:db8::10]:65535"
    - 203.0.113.10
  max_datagram: 1400
  padding_max: 0
  junk: {count_min: 0, count_max: 16, size_min: 52, size_max: 1400}
  watch_network: false
`, 23817)
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.AddrPort{
		netip.AddrPortFrom(netip.MustParseAddr("203.0.113.10"), 0),
		netip.MustParseAddrPort("203.0.113.10:4000"),
		netip.AddrPortFrom(netip.MustParseAddr("2001:db8::10"), 0),
		netip.MustParseAddrPort("[2001:db8::10]:65535"),
		netip.AddrPortFrom(netip.MustParseAddr("203.0.113.10"), 0),
	}
	if !slices.Equal(s.PublicAddrs, want) {
		t.Errorf("public addresses %v, want %v", s.PublicAddrs, want)
	}
	if s.MaxDatagram != 1400 || s.PaddingMax != 0 || s.WatchNetwork ||
		s.Junk != (transport.Junk{CountMin: 0, CountMax: 16, SizeMin: 52, SizeMax: 1400}) {
		t.Errorf("wrong settings: %+v", s)
	}
}

func TestLimits(t *testing.T) {
	// Each option with its limits, and other options that make both of them possible.
	for _, o := range []struct {
		name            string
		lowest, highest int
		others          string
	}{
		{"max_datagram", 576, 1452, ""},
		{"padding_max", 0, 1024, ""},
		{"junk.count_min", 0, 16, "count_max: 16"},
		{"junk.count_max", 0, 16, "count_min: 0"},
		{"junk.size_min", 52, 1232, "size_max: 1232"},
		{"junk.size_max", 52, 1232, "size_min: 52"},
	} {
		content := func(v int) string {
			if name, ok := strings.CutPrefix(o.name, "junk."); ok {
				return fmt.Sprintf("bok:\n  key_file: KEYS\n  junk:\n    %s: %d\n    %s\n", name, v, o.others)
			}
			return fmt.Sprintf("bok:\n  key_file: KEYS\n\n  %s: %d\n", o.name, v)
		}
		for _, v := range []int{o.lowest, o.highest} {
			if _, err, _ := load(t, content(v), 0); err != nil {
				t.Errorf("%s: %d: %v", o.name, v, err)
			}
		}
		for _, v := range []int{o.lowest - 1, o.highest + 1} {
			_, err, path := load(t, content(v), 0)
			wantError(t, err, fmt.Sprintf("%s:4: bok.%s: must be between %d and %d", path, o.name, o.lowest, o.highest))
		}
	}

	// The upper limit of the sizes follows max_datagram.
	_, err, path := load(t, "bok: {key_file: KEYS, max_datagram: 600, junk: {size_max: 601}}", 0)
	wantError(t, err, path+":1: bok.junk.size_max: must be between 52 and 600")
}

func TestOptionErrors(t *testing.T) {
	const head = "bok:\n  key_file: KEYS\n"
	const long = "a_name_of_exactly_32_characters_"
	for _, c := range []struct{ content, want string }{
		{"bok:\n", "1: bok: must be a mapping"},
		{"bok: ~\n", "1: bok: must be a mapping"},
		{"bok: text\n", "1: bok: must be a mapping"},
		{"bok: [key_file]\n", "1: bok: must be a mapping"},
		{"a: 1\nbok: !!map text\n", "2: bok: must be a mapping"},

		{"bok: {}\n", "1: bok.key_file: missing"},
		{"bok:\n  key_file:\n", "2: bok.key_file: must be a string"},
		{"bok:\n  key_file: 5\n", "2: bok.key_file: must be a string"},
		{"bok:\n  key_file: [KEYS]\n", "2: bok.key_file: must be a string"},
		{"bok:\n  key_file: !!str [KEYS]\n", "2: bok.key_file: must be a string"},
		{"bok:\n  key_file: ''\n", "2: bok.key_file: must be an absolute path"},
		{"bok:\n  key_file: keys\n", "2: bok.key_file: must be an absolute path"},

		{head + "  public_addrs:\n", "3: bok.public_addrs: must be a list"},
		{head + "  public_addrs: 203.0.113.10\n", "3: bok.public_addrs: must be a list"},
		{head + "  public_addrs: !!seq text\n", "3: bok.public_addrs: must be a list"},
		{head + "  public_addrs: {a: b}\n", "3: bok.public_addrs: must be a list"},

		{head + "  max_datagram:\n", "3: bok.max_datagram: must be an integer"},
		{head + "  max_datagram: 1232.0\n", "3: bok.max_datagram: must be an integer"},
		{head + "  max_datagram: '1232'\n", "3: bok.max_datagram: must be an integer"},
		{head + "  max_datagram: true\n", "3: bok.max_datagram: must be an integer"},
		{head + "  max_datagram: [1232]\n", "3: bok.max_datagram: must be an integer"},
		{head + "  max_datagram: 9999999999999999999\n", "3: bok.max_datagram: must be between 576 and 1452"},
		{head + "  padding_max: x\n", "3: bok.padding_max: must be an integer"},
		{head + "  watch_network:\n", "3: bok.watch_network: must be true or false"},
		{head + "  watch_network: 'false'\n", "3: bok.watch_network: must be true or false"},
		{head + "  watch_network: 0\n", "3: bok.watch_network: must be true or false"},
		{head + "  watch_network: [true]\n", "3: bok.watch_network: must be true or false"},
		{head + "  junk: 5\n  watch_network: x\n", "3: bok.junk: must be a mapping"},

		{head + "  junk:\n", "3: bok.junk: must be a mapping"},
		{head + "  junk: 5\n", "3: bok.junk: must be a mapping"},
		{head + "  junk: {count_min: x}\n", "3: bok.junk.count_min: must be an integer"},
		{head + "  junk: {count_min: 4, count_max: 3}\n", "3: bok.junk: count_min is above count_max"},
		{head + "  junk: {count_min: 6}\n", "3: bok.junk: count_min is above count_max"},
		{head + "  junk: {size_min: 200, size_max: 199}\n", "3: bok.junk: size_min is above size_max"},
		{head + "  junk: {size_max: 63}\n", "3: bok.junk: size_min is above size_max"},

		{head + "  other: 1\n", "3: bok.other: unknown option"},
		{head + "  junk: {other: 1}\n", "3: bok.junk.other: unknown option"},
		{head + "  " + long + ": 1\n", "3: bok." + long + ": unknown option"},
		{head + "  x" + long + ": 1\n", "3: bok: unknown option"},
		{head + "  Other: 1\n", "3: bok: unknown option"},
		{head + "  junk: {key-file: 1}\n", "3: bok: unknown option"},
		{head + "  '': 1\n", "3: bok: unknown option"},

		// The line of the name and not of the value or of the first option.
		{"bok:\n\n  junk:\n    count_min: 5\n", "1: bok.key_file: missing"},
		{head + "  junk:\n\n    count_min: 6\n", "3: bok.junk: count_min is above count_max"},
		{head + "  junk:\n    size_max: 60\n", "3: bok.junk: size_min is above size_max"},
		{head + "  other:\n    - 1\n", "3: bok.other: unknown option"},
		{head + "  junk:\n    other:\n      a: 1\n", "4: bok.junk.other: unknown option"},
		{"a: &a\n  other: 1\nbok:\n  <<: *a\n", "2: bok.other: unknown option"},

		// The order of the checks.
		{"bok:\n  zeta: 1\n  junk: {b: 1}\n  alpha: 1\n", "4: bok.alpha: unknown option"},
		{"bok:\n  zeta: 1\n  junk: {b: 1}\n", "3: bok.junk.b: unknown option"},
		{"bok:\n  junk: 5\n  zeta: 1\n", "3: bok.zeta: unknown option"},
		{"bok:\n  junk: 5\n  padding_max: x\n", "1: bok.key_file: missing"},
		{head + "  junk: 5\n  padding_max: x\n  max_datagram: x\n", "5: bok.max_datagram: must be an integer"},
		{head + "  junk: 5\n  padding_max: x\n", "4: bok.padding_max: must be an integer"},
		{"bok:\n  key_file: /nowhere\n  junk: 5\n", "3: bok.junk: must be a mapping"},
	} {
		_, err, path := load(t, c.content, 0)
		t.Run("", func(t *testing.T) {
			t.Log(c.content)
			wantError(t, err, path+":"+c.want)
			// ParseSection has the same errors, except for the option that it ignores.
			if !strings.Contains(c.want, "key_file") {
				_, err := ParseSection([]byte(c.content), 0)
				wantError(t, err, "config:"+c.want)
			}
		})
	}
}

func TestPublicAddrErrors(t *testing.T) {
	for _, entry := range []string{
		"node.example.com", "'node.example.com:4000'", "''", "5", "", "[203.0.113.10]", "~",
		"'203.0.113.10:0'", "'203.0.113.10:65536'", "'203.0.113.10:'", "'[203.0.113.10]:4000'",
		"'[2001:db8::10]'", "'[2001:db8::10]:0'", "'fe80::1%eth0'", "'[fe80::1%eth0]:4000'",
		"0.0.0.0", "'::'", "'::ffff:0.0.0.0'", "'0.0.0.0:4000'", "'[::]:4000'", "'64:ff9b::'",
		"224.0.0.1", "'ff02::1'", "'::ffff:224.0.0.1'", "'[ff02::1]:4000'", "203.0.113.0/24",
	} {
		_, err, path := load(t, "bok:\n  key_file: KEYS\n  public_addrs:\n    - 203.0.113.10\n    - "+entry+"\n", 23817)
		t.Run(entry, func(t *testing.T) {
			wantError(t, err, path+":5: bok.public_addrs: entry 2 is not an address or address:port")
		})
	}

	_, err, path := load(t, "bok:\n  key_file: KEYS\n  public_addrs: ['203.0.113.10:4000', 203.0.113.10]\n", 0)
	wantError(t, err, path+":3: bok.public_addrs: entry 2 has no port and listen.port is 0")
}

func TestYAMLForms(t *testing.T) {
	for name, content := range map[string]string{
		"aliases": `
numbers: {max: &max 1300, file: &file KEYS, list: &list [&addr 203.0.113.10]}
common: &common {key_file: *file, max_datagram: *max, public_addrs: *list, junk: {count_max: 9}}
bok: *common
`,
		"merge keys": `
common: &common {key_file: KEYS, max_datagram: 700, junk: {count_max: 3}}
junk: &junk {count_max: 9, size_max: 100}
bok:
  <<: *common
  max_datagram: 1300
  public_addrs: [203.0.113.10]
  junk:
    <<: *junk
    size_max: 512
`,
		"merged root": `
base: &base {bok: {key_file: KEYS, max_datagram: 1300, public_addrs: [203.0.113.10], junk: {count_max: 9}}}
<<: *base
`,
		"number notations": `
bok: {key_file: !!str KEYS, max_datagram: 0x514, public_addrs: ["203.0.113.10"], junk: {count_max: 0b1001, size_max: 0o1000}}
`,
		"null key": `
bok: {key_file: KEYS, max_datagram: 1_300, ~: 5, public_addrs: ["203.0.113.10"], junk: {count_max: 9, ~: 5}}
`,
		"second document": `
bok: {key_file: KEYS, max_datagram: 1300, public_addrs: ["203.0.113.10"], junk: {count_max: 9}}
---
bok: broken
`,
	} {
		t.Run(name, func(t *testing.T) {
			s, err, _ := load(t, content, 23817)
			if err != nil {
				t.Fatal(err)
			}
			if s.MaxDatagram != 1300 || len(s.PublicAddrs) != 1 ||
				s.Junk != (transport.Junk{CountMin: 2, CountMax: 9, SizeMin: 64, SizeMax: 512}) {
				t.Errorf("wrong settings: %+v", s)
			}
		})
	}
}

func TestParseSection(t *testing.T) {
	for _, keyFile := range []string{"", "key_file: ,", "key_file: 5,", "key_file: relative,", "key_file: {a: 1},"} {
		s, err := ParseSection([]byte("bok: {"+keyFile+" public_addrs: [203.0.113.10], max_datagram: 1300, junk: {count_max: 9}}"), 23817)
		if err != nil {
			t.Errorf("%s: %v", keyFile, err)
			continue
		}
		if s.Keys != nil || len(s.PublicAddrs) != 1 || s.MaxDatagram != 1300 || s.PaddingMax != 512 || s.Junk.CountMax != 9 {
			t.Errorf("%s: wrong settings: %+v", keyFile, s)
		}
	}
	text, _ := newKey(t)
	for content, want := range map[string]string{
		"":                            "no bok section in config",
		"a: 1":                        "no bok section in config",
		"bok:":                        "config:1: bok: must be a mapping",
		text + ": 1\n" + text + ": 2": "config: yaml: unmarshal errors:\n  line 2: mapping key \"bok1:(hidden)\" already defined at line 1",
	} {
		_, err := ParseSection([]byte(content), 0)
		wantError(t, err, want)
	}
	_, err := ParseSection([]byte("bok: {public_addrs: [203.0.113.10]}"), 0)
	wantError(t, err, "config:1: bok.public_addrs: entry 1 has no port and listen.port is 0")
}

func TestYAMLErrors(t *testing.T) {
	for name, content := range map[string]string{
		"syntax":                  "bok: [\n",
		"root is a list":          "- bok\n",
		"root is text":            "bok\n",
		"duplicate section":       "bok: {key_file: KEYS}\nbok: {key_file: KEYS}\n",
		"duplicate option":        "bok:\n  key_file: KEYS\n  key_file: KEYS\n",
		"duplicate option inside": "bok: {key_file: KEYS, junk: {count_max: 3, count_max: 4}}\n",
		"contains itself":         "bok: &a\n  <<: *a\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err, path := load(t, content, 0)
			if err == nil || !strings.HasPrefix(err.Error(), path+": yaml: ") {
				t.Errorf("error %v", err)
			}
		})
	}
	// An alias of the section inside itself is legal YAML.
	_, err, path := load(t, "bok: &a\n  key_file: *a\n", 0)
	wantError(t, err, path+":1: bok.key_file: must be a string")
}

func TestFiles(t *testing.T) {
	text, _ := newKey(t)
	dir := t.TempDir()
	section := "bok: {key_file: " + write(t, filepath.Join(dir, "keys"), text) + "}\n"
	base := filepath.Join(dir, "conf")
	loads := func(path string) {
		t.Helper()
		if _, err := Load(path, 0); err != nil {
			t.Fatal(err)
		}
	}

	_, err := Load(base, 0)
	wantError(t, err, "no config files found at "+base)

	// Other names do not count, unless the user names the file.
	other := write(t, filepath.Join(base, "z.conf"), section)
	_, err = Load(base, 0)
	wantError(t, err, "no config files found at "+base)
	loads(other)

	write(t, filepath.Join(base, "05.yml"), "")
	write(t, filepath.Join(base, "10.yml"), "# only a comment\n")
	write(t, filepath.Join(base, "20.yaml"), "listen: {port: 5}\n")
	_, err = Load(base, 0)
	wantError(t, err, "no bok section in "+base)

	// Subdirectories are searched, also behind symbolic links.
	nested := write(t, filepath.Join(base, "sub", "deep", "30.yml"), section)
	loads(base)
	linked := write(t, filepath.Join(dir, "elsewhere", "40.yaml"), "bok:\n")
	symlink(t, filepath.Dir(linked), filepath.Join(base, "link"))
	_, err = Load(base, 0)
	wantError(t, err, "bok section in more than one file: "+
		filepath.Join(base, "link", "40.yaml")+", "+nested)

	// A dangling link is skipped.
	if err := os.Remove(linked); err != nil {
		t.Fatal(err)
	}
	symlink(t, linked, filepath.Join(base, "50.yml"))
	loads(base)

	// Paths in errors are absolute.
	t.Chdir(dir)
	broken := write(t, filepath.Join(base, "15.yml"), "a: [\n")
	_, err = Load("conf", 0)
	if err == nil || !strings.HasPrefix(err.Error(), broken+": yaml: ") {
		t.Errorf("error %v", err)
	}
}

// TestFileOrder uses names for which the order of the paths, which Nebula follows, differs
// from the order in which the directories are searched.
func TestFileOrder(t *testing.T) {
	dir := t.TempDir()
	second := write(t, filepath.Join(dir, "a", "x.yml"), "bok:\n")
	first := write(t, filepath.Join(dir, "a.yml"), "bok:\n")
	_, err := Load(dir, 0)
	wantError(t, err, "bok section in more than one file: "+first+", "+second)
}

func TestUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs file permissions that apply to this user")
	}
	text, _ := newKey(t)
	dir := t.TempDir()
	keys := write(t, filepath.Join(dir, "keys"), text)
	file := write(t, filepath.Join(dir, "conf", "config.yml"), "bok: {key_file: "+keys+"}\n")

	if err := os.Chmod(keys, 0); err != nil {
		t.Fatal(err)
	}
	_, err := Load(file, 0)
	wantError(t, err, "key file "+keys+": permission denied")

	if err := os.Chmod(file, 0); err != nil {
		t.Fatal(err)
	}
	_, err = Load(file, 0)
	wantError(t, err, file+": permission denied")

	if err := os.Chmod(filepath.Dir(file), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(filepath.Dir(file), 0o700) })
	_, err = Load(filepath.Dir(file), 0)
	wantError(t, err, filepath.Dir(file)+": permission denied")
}

// TestNoKeyInErrors puts a key into every place where somebody could paste it.
func TestNoKeyInErrors(t *testing.T) {
	var random [codec.KeyLen]byte
	rand.Read(random[:])
	random[0] = 0
	text := codec.EncodeKey(random)
	secret := strings.TrimPrefix(text, "bok1:")
	// This one begins with a slash, like an absolute path.
	random[0] = 0xff
	slash := strings.TrimPrefix(codec.EncodeKey(random), "bok1:")
	for _, key := range []string{text, secret, strings.ToLower(secret), slash} {
		for _, content := range []string{
			"bok: '%s'",
			"bok: ['%s']",
			"bok: {key_file: '%s'}",
			"bok: {key_file: ['%s']}",
			"bok: {key: '%s'}",
			"bok: {'%s': 1}",
			"bok: {key_file: KEYS, public_addrs: ['%s']}",
			"bok: {key_file: KEYS, public_addrs: '%s'}",
			"bok: {key_file: KEYS, max_datagram: '%s'}",
			"bok: {key_file: KEYS, padding_max: '%s'}",
			"bok: {key_file: KEYS, junk: '%s'}",
			"bok: {key_file: KEYS, junk: {'%s': 1}}",
			"bok: {key_file: KEYS, junk: {count_min: '%s'}}",
			// The decoder quotes the first characters of a value, and other texts in full.
			"%s",
			"bok: {%[1]s: 1, %[1]s: 2}",
			"%[1]s: 1\n%[1]s: 2",
			"bok: {key_file: KEYS, junk: {%[1]s: 1, %[1]s: 2}}",
			"bok: {{ %s }: 1}",
			"bok: {key_file: '/nowhere/%s'}",
			"bok: {key_file: {{ %s }}}",
		} {
			_, err, _ := load(t, fmt.Sprintf(content, key), 0)
			if err == nil {
				t.Errorf("%s: no error", content)
			} else if contains(err.Error(), key, text) {
				t.Errorf("%s: the error contains the key", content)
			}
		}
	}
}

// TestFileWithSeveralNames uses the links that Kubernetes creates for a mounted file.
func TestFileWithSeveralNames(t *testing.T) {
	text, _ := newKey(t)
	dir := t.TempDir()
	base := filepath.Join(dir, "conf")
	section := "bok: {key_file: " + write(t, filepath.Join(dir, "keys"), text) + "}\n"
	first := write(t, filepath.Join(base, "..2026_01", "config.yml"), section)
	symlink(t, "..2026_01", filepath.Join(base, "..data"))
	symlink(t, filepath.Join("..data", "config.yml"), filepath.Join(base, "config.yml"))
	if _, err := Load(base, 0); err != nil {
		t.Error(err)
	}
	// A copy is another file.
	second := write(t, filepath.Join(base, "copy.yml"), section)
	_, err := Load(base, 0)
	wantError(t, err, "bok section in more than one file: "+first+", "+second)
}

func TestDeviceAsConfig(t *testing.T) {
	if info, err := os.Stat(os.DevNull); err != nil || info.Mode().IsRegular() {
		t.Skip("no device here")
	}
	_, err := Load(os.DevNull, 0)
	wantError(t, err, os.DevNull+": not a regular file or directory")
}

// contains tells whether message shows a part of key. Behind the prefix, one character is
// too much. Without it only a complete key can be recognised, but the YAML decoder quotes
// at most 7 characters of a value.
func contains(message, key, prefixed string) bool {
	if key == prefixed {
		return strings.Contains(message, key[:len("bok1:")+1])
	}
	return strings.Contains(message, key[:8])
}

func TestHideKeys(t *testing.T) {
	key, _ := newKey(t)
	secret := strings.TrimPrefix(key, "bok1:")
	const hidden = "bok1:(hidden)"
	for text, want := range map[string]string{
		"":                                   "",
		"not a bok1 key":                     "not a bok1 key",
		key:                                  hidden,
		"a " + key + " b " + key + "\n":      "a " + hidden + " b " + hidden + "\n",
		"str `" + key[:7] + "...` into":      "str `" + hidden + "...` into",
		`{"` + key + `":interface {}(nil)}`:  `{"` + hidden + `":interface {}(nil)}`,
		`{\"` + key + `\":interface {}(nil)`: `{\"` + hidden + `\":interface {}(nil)`,
		`{"bok1":"` + secret + `"}`:          `{"` + hidden + `"}`,
		`{\"bok1\":\"` + secret + `\"}`:      `{\"` + hidden + `\"}`,
		"bok1: " + secret + "\nnext":         hidden + "\nnext",
		"bok1:\n    " + secret:               hidden + "\n    (hidden)",
		// The key without its prefix.
		secret:                              "(hidden)",
		strings.ToLower(secret):             "(hidden)",
		`parsing "` + secret + `": invalid`: `parsing "(hidden)": invalid`,
		"/etc/bok/" + secret + ": no":       "/etc/bok/(hidden): no",
		"key_file: /etc/bok/" + key + "\n":  "key_file: /etc/bok/" + hidden + "\n",
		secret + secret:                     "(hidden)(hidden)",
		"bok1:-_" + secret:                  hidden,
	} {
		if got := string(HideKeys([]byte(text))); got != want {
			t.Errorf("%q\nbecomes %q\nwant    %q", text, got, want)
		}
	}
}

// TestHideKeysKeeps contains texts that users need, although some have a part with the
// form of a key.
func TestHideKeysKeeps(t *testing.T) {
	random := make([]byte, 48+48+32)
	rand.Read(random)
	// The last line of the block has 44 characters and ends with "=".
	block := string(pem.EncodeToMemory(&pem.Block{Type: "NEBULA CERTIFICATE V2", Bytes: random}))
	lines := strings.Split(block, "\n")
	if last := lines[3]; len(last) != 44 || !strings.HasSuffix(last, "=") {
		t.Fatalf("the block does not test the critical case: %s", block)
	}
	ssh := func(name string, length int) string {
		wire := append([]byte{0, 0, 0, byte(len(name))}, name...)
		return name + " " + base64.StdEncoding.EncodeToString(append(wire, make([]byte, length-len(wire))...)) + " user"
	}
	for _, text := range []string{
		block,
		block + "a\n" + block,
		strings.ReplaceAll(block, "\n", `\n`),
		"    " + strings.ReplaceAll(block, "\n", "\n    "),
		`{"pem":"` + strings.ReplaceAll(block, "\n", `\n`) + `"}`,
		ssh("ssh-ed25519", 51),
		ssh("ssh-rsa", 407),
		ssh("ecdsa-sha2-nistp256", 104),
		"SHA256:" + strings.TrimSuffix(base64.StdEncoding.EncodeToString(random[:32]), "="),
		"fingerprint: " + hex.EncodeToString(random[:32]),
		"firewallHashes=SHA:" + hex.EncodeToString(random[:32]) + ",FNV:2782948616",
	} {
		if got := string(HideKeys([]byte(text))); got != text {
			t.Errorf("%s\nbecomes\n%s", text, got)
		}
	}
}
