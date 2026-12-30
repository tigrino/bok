package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/tigrino/bok/internal/codec"
)

// With this variable, the test program behaves like bok. The tests start themselves as
// a process this way and need no build of their own.
const actAsBok = "BOK_TEST_ACT_AS_BOK"

func TestMain(m *testing.M) {
	if os.Getenv(actAsBok) != "" {
		showTestParts()
		main()
	}
	os.Exit(m.Run())
}

func command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], args...)
	// The race detector would change the exit code because of a race in Nebula, see
	// checkRaces, and wait for a second at the end of every process.
	cmd.Env = append(os.Environ(), actAsBok+"=1", "NOTIFY_SOCKET=", "GORACE=exitcode=0 atexit_sleep_ms=0")
	return cmd
}

func bok(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := command(ctx, args...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	var exit *exec.ExitError
	if err := cmd.Run(); err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	if ctx.Err() != nil {
		t.Fatalf("bok %q does not end", args)
	}
	checkRaces(t, errOut.String())
	return out.String(), errOut.String(), cmd.ProcessState.ExitCode()
}

// checkRaces looks for reports of the race detector in the output of a process. Nebula
// v1.12.0 has a race when it stops with tun.disabled, which does not count.
func checkRaces(t *testing.T, output string) {
	t.Helper()
	for i, report := range strings.Split(output, "WARNING: DATA RACE") {
		report, _, _ = strings.Cut(report, "==================")
		if i > 0 && !strings.Contains(report, "overlay.(*disabledTun).Close()") {
			t.Errorf("data race: %s", report)
		}
	}
}

// testNode is a directory with everything that a node needs.
type testNode struct {
	t      *testing.T
	dir    string
	config string
	keys   string
	socket string
}

func newTestNode(t *testing.T) *testNode {
	t.Helper()
	// t.TempDir is too long for the path of a socket.
	dir, err := os.MkdirTemp("", "bok")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	n := &testNode{
		t:      t,
		dir:    dir,
		config: filepath.Join(dir, "config.yml"),
		keys:   filepath.Join(dir, "keys"),
		socket: filepath.Join(dir, "ctl.sock"),
	}

	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	details := cert.TBSCertificate{
		Version:   cert.Version2,
		Curve:     cert.Curve_CURVE25519,
		Name:      "example-ca",
		NotBefore: time.Now().Add(-time.Hour).Truncate(time.Second),
		NotAfter:  time.Now().Add(time.Hour).Truncate(time.Second),
		PublicKey: caPublic,
		IsCA:      true,
	}
	ca, err := details.Sign(nil, details.Curve, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	details.Name, details.IsCA = "node", false
	details.PublicKey = private.PublicKey().Bytes()
	details.Networks = []netip.Prefix{netip.MustParsePrefix("10.20.30.1/24")}
	own, err := details.Sign(ca, details.Curve, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]cert.Certificate{"ca.crt": ca, "node.crt": own} {
		pem, err := c.MarshalPEM()
		if err != nil {
			t.Fatal(err)
		}
		n.write(name, string(pem))
	}
	n.write("node.key", string(cert.MarshalPrivateKeyToPEM(details.Curve, private.Bytes())))
	return n
}

func (n *testNode) write(name, content string) {
	n.t.Helper()
	if err := os.WriteFile(filepath.Join(n.dir, name), []byte(content), 0o600); err != nil {
		n.t.Fatal(err)
	}
}

// writeKeys creates new keys and returns their texts and fingerprints.
func (n *testNode) writeKeys(count int) (texts, fingerprints []string) {
	n.t.Helper()
	for range count {
		var secret [codec.KeyLen]byte
		rand.Read(secret[:])
		key, err := codec.Derive(secret)
		if err != nil {
			n.t.Fatal(err)
		}
		texts = append(texts, codec.EncodeKey(secret))
		fingerprints = append(fingerprints, key.Fingerprint())
	}
	n.write("keys", strings.Join(texts, "\n")+"\n")
	return texts, fingerprints
}

// base is a configuration without the bok section that needs no privileges.
func (n *testNode) base(listen, localAPI string) string {
	return fmt.Sprintf(`pki: {ca: %[1]s/ca.crt, cert: %[1]s/node.crt, key: %[1]s/node.key}
tun: {disabled: true}
listen: {host: 127.0.0.1, %s}
local_api: %s
firewall:
  outbound: [{port: any, proto: any, host: any}]
  inbound: [{port: any, proto: any, host: any}]
`, n.dir, listen, localAPI)
}

func (n *testNode) ownSocket() string {
	return "{control: {socket: " + n.socket + "}}"
}

func (n *testNode) section(options string) string {
	return "bok: {key_file: " + n.keys + options + "}\n"
}

func TestCommandLine(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.yml")
	const hint = "Run \"bok -help\" for the usage.\n"
	const ctlHint = "Run \"bok ctl -h\" for the usage.\n"
	versions := regexp.MustCompile(`^bok unknown \(nebula \d+\.\d+\.\d+\)\n$`)

	for _, c := range []struct {
		args           string
		stdout, stderr string // exact text, or VERSION
		code           int
	}{
		{"-help", usage, "", 0},
		{"-h", usage, "", 0},
		{"--help", usage, "", 0},
		{"-version", "VERSION", "", 0},
		// The order if several are given.
		{"-version -test -help extra", usage, "", 0},
		{"-test -version extra", "VERSION", "", 0},
		{"-test -config " + missing + " extra", "", "bok: unknown command \"extra\"\n" + hint, 1},

		{"clt", "", "bok: unknown command \"clt\"\n" + hint, 1},
		{"-config " + missing + " clt", "", "bok: unknown command \"clt\"\n" + hint, 1},
		{"-other", "", "bok: flag provided but not defined: -other\n" + hint, 1},
		{"-config", "", "bok: flag needs an argument: -config\n" + hint, 1},
		{"-test=x", "", "bok: invalid boolean value \"x\" for -test: parse error\n" + hint, 1},
		{"keygen extra", "", "bok: keygen accepts no arguments\n" + hint, 1},
		{"keygen -h", "", "bok: keygen accepts no arguments\n" + hint, 1},
		{"-test keygen", "", "bok: keygen accepts no arguments\n" + hint, 1},

		{"-config " + missing, "", "bok: no config files found at " + missing + "\n", 1},
		{"-test -config " + missing, "", "bok: no config files found at " + missing + "\n", 1},

		{"ctl -h", ctlUsage, "", 0},
		{"-config x ctl -help", ctlUsage, "", 0},
		{"ctl -other", "", "bok: flag provided but not defined: -other\n" + ctlHint, 1},
		{"ctl help -socket", "", "bok: flag needs an argument: -socket\n" + ctlHint, 1},
		{"ctl -config " + missing + " help", "", "bok: no config files found at " + missing + "\n", 1},
		{"-config " + missing + " ctl help", "", "bok: no config files found at " + missing + "\n", 1},
	} {
		t.Run(c.args, func(t *testing.T) {
			stdout, stderr, code := bok(t, strings.Fields(c.args)...)
			if c.stdout == "VERSION" {
				if !versions.MatchString(stdout) {
					t.Errorf("stdout %q", stdout)
				}
			} else if stdout != c.stdout {
				t.Errorf("stdout %q, want %q", stdout, c.stdout)
			}
			if stderr != c.stderr {
				t.Errorf("stderr %q, want %q", stderr, c.stderr)
			}
			if code != c.code {
				t.Errorf("exit code %d, want %d", code, c.code)
			}
		})
	}
}

func TestKeygen(t *testing.T) {
	first, stderr, code := bok(t, "keygen")
	if code != 0 || stderr != "" {
		t.Fatalf("exit code %d, stderr %q", code, stderr)
	}
	if _, err := codec.DecodeKey(strings.TrimSuffix(first, "\n")); err != nil || !strings.HasSuffix(first, "\n") {
		t.Error("the output is not one line with a key")
	}
	if second, _, _ := bok(t, "keygen"); second == first {
		t.Error("the same key twice")
	}
}

func TestSafeWriter(t *testing.T) {
	for text, want := range map[string]string{
		"a\tb\n":                      "a\tb\n",
		"Z\u00fcrich \u2013 \u65e5\n": "Z\u00fcrich \u2013 \u65e5\n",
		"\x1b]0;x\x07\x1b[2J":         "\ufffd]0;x\ufffd\ufffd[2J",
		"a\rb\x00\x7f":                "a\ufffdb\ufffd\ufffd",
		"c1 \u009b2J \u0080 \u009f":   "c1 \ufffd2J \ufffd \ufffd",
		"raw \x9b2J \xff":             "raw \ufffd2J \ufffd",
	} {
		var out strings.Builder
		length, err := safeWriter{&out}.Write([]byte(text))
		if out.String() != want || length != len(text) || err != nil {
			t.Errorf("%q becomes %q, want %q, length %d, error %v", text, out.String(), want, length, err)
		}
	}
}

func TestKeygenWriteError(t *testing.T) {
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skip("no device that is always full")
	}
	defer full.Close()
	cmd := command(t.Context(), "keygen")
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = full, &stderr
	if err := cmd.Run(); cmd.ProcessState.ExitCode() != 1 {
		t.Errorf("%v, want exit code 1", err)
	}
	if s := stderr.String(); !strings.HasPrefix(s, "bok: ") || strings.Contains(s, "bok1:") {
		t.Errorf("stderr %q", s)
	}
}

// TestConfigErrors checks the errors that are printed on stderr before anything starts, with and without -test.
func TestConfigErrors(t *testing.T) {
	n := newTestNode(t)
	texts, _ := n.writeKeys(1)
	base := n.base("port: 0", n.ownSocket())
	for name, c := range map[string]struct{ config, stderr string }{
		"empty file":     {"", "bok: no bok section in CONFIG\n"},
		"no section":     {base, "bok: no bok section in CONFIG\n"},
		"broken section": {"bok: {key_file: x}\n" + base, "bok: CONFIG:1: bok.key_file: must be an absolute path\n"},
		"dynamic port": {n.section(", public_addrs: [203.0.113.10]") + base,
			"bok: CONFIG:1: bok.public_addrs: entry 1 has no port and listen.port is 0\n"},
		"syntax": {"bok: [\n", "bok: CONFIG: yaml: line 1: did not find expected node content\n"},
		"statistics": {n.section("") + base + "stats: {type: prometheus, listen: '127.0.0.1:0', path: metrics, interval: 1s}\n",
			"bok: stats.path: not a valid path\n"},
		"value that stops the node": {n.section("") + base + "lighthouse: {interval: -1}\n",
			"bok: lighthouse.interval: must be between 0 and 9223372036\n"},
		"logging": {n.section("") + base + "logging: {level: x}\n", "bok: not a valid logging level: \"x\"\n"},
	} {
		t.Run(name, func(t *testing.T) {
			n.write("config.yml", c.config)
			for _, args := range [][]string{{"-config", n.config}, {"-test", "-config", n.config}} {
				stdout, stderr, code := bok(t, args...)
				if want := strings.ReplaceAll(c.stderr, "CONFIG", n.config); stderr != want {
					t.Errorf("stderr %q, want %q", stderr, want)
				}
				if stdout != "" || code != 1 {
					t.Errorf("stdout %q, exit code %d", stdout, code)
				}
				if strings.Contains(stderr, texts[0]) {
					t.Error("the output contains the key")
				}
			}
		})
	}
}

// TestNoKeyInOutput puts a key where Nebula or the YAML decoder quotes it.
func TestNoKeyInOutput(t *testing.T) {
	n := newTestNode(t)
	texts, _ := n.writeKeys(1)
	const hidden = "bok1:(hidden)"
	for _, c := range []string{
		"KEY",
		"bok: {key_file: {{ KEY }}}",
		"bok: {key_file: {{ SPACED }}}",
		"bok: {KEY: 1, KEY: 2}",
		"KEY: 1\nKEY: 2",
		"bok: {key_file: !!int KEY}",
	} {
		t.Run(c, func(t *testing.T) {
			n.write("config.yml", strings.NewReplacer("KEY", texts[0],
				"SPACED", strings.Replace(texts[0], ":", ": ", 1)).Replace(c))
			for _, args := range [][]string{{"-config", n.config}, {"-test", "-config", n.config}, {"ctl", "-config", n.config, "help"}} {
				stdout, stderr, code := bok(t, args...)
				if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "bok: "+n.config+": yaml: ") &&
					!strings.HasPrefix(stderr, "bok: yaml: ") {
					t.Errorf("%q: exit code %d, or an unexpected output", args[0], code)
				}
				if !strings.Contains(stderr, hidden) {
					t.Errorf("%q: nothing is hidden, so this case tests nothing", args[0])
				}
				if strings.Contains(strings.ReplaceAll(stderr, hidden, ""), "bok1:") || strings.Contains(stderr, texts[0][5:]) {
					t.Errorf("%q: the output contains a part of the key", args[0])
				}
			}
		})
	}

	// Nebula splits addresses at the colon and quotes the rest.
	for _, c := range []string{
		"static_host_map: {10.20.30.2: ['KEY']}",
		"stats: {type: graphite, host: 'KEY', interval: 1s}",
		"lighthouse: {hosts: ['KEY']}",
	} {
		n.write("config.yml", n.section("")+n.base("port: 0", "{}")+strings.Replace(c, "KEY", texts[0], 1)+"\n")
		stdout, stderr, code := bok(t, "-test", "-config", n.config)
		if code != 1 || !strings.Contains(stdout+stderr, "(hidden)") || strings.Contains(stdout+stderr, texts[0][5:]) {
			t.Errorf("%s: exit code %d, or the key is not hidden", c, code)
		}
	}

	// The configuration that -test prints, and an unknown command.
	n.write("config.yml", n.section("")+n.base("port: 0", "{}")+"other: "+texts[0]+"\n")
	stdout, _, code := bok(t, "-test", "-config", n.config)
	if code != 0 || !strings.Contains(stdout, "other: "+hidden) || strings.Contains(stdout, texts[0]) {
		t.Errorf("-test: exit code %d, or the key is not hidden", code)
	}
	if _, stderr, _ := bok(t, texts[0]); !strings.Contains(stderr, hidden) || strings.Contains(stderr, texts[0]) {
		t.Error("unknown command: the key is not hidden")
	}
}

func TestConfigTest(t *testing.T) {
	n := newTestNode(t)
	texts, fingerprints := n.writeKeys(2)
	n.write("config.yml", n.section(", public_addrs: [203.0.113.10, '[2001:db8::10]:4000']")+
		n.base("port: 23817", n.ownSocket()))
	before, _ := os.ReadDir(n.dir)

	stdout, stderr, code := bok(t, "-config", n.config, "-test")
	if code != 0 || stderr != "" {
		t.Fatalf("exit code %d, stderr %q\n%s", code, stderr, stdout)
	}
	for _, want := range []string{
		`level=INFO msg="Disguise is active" subsystem=bok keys="[` + strings.Join(fingerprints, " ") +
			`]" publicAddrs="[203.0.113.10:23817 [2001:db8::10]:4000]"`,
		"key_file: " + n.keys,
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("%s\nis missing in the output:\n%s", want, stdout)
		}
	}
	for _, text := range texts {
		if strings.Contains(stdout, strings.TrimPrefix(text, "bok1:")) {
			t.Error("the output contains a key")
		}
	}
	if after, _ := os.ReadDir(n.dir); len(after) != len(before) {
		t.Errorf("-test created a file: %v", after)
	}

	// Nebula prints a private key in the configuration, Bok hides it.
	private, err := os.ReadFile(filepath.Join(n.dir, "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	inline := strings.Replace(n.base("port: 0", "{}"), n.dir+"/node.key", strconv.Quote(string(private)), 1)
	n.write("config.yml", n.section("")+inline)
	stdout, stderr, code = bok(t, "-config", n.config, "-test")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "(private key hidden)") ||
		strings.Contains(stdout, strings.Split(string(private), "\n")[1]) || !strings.Contains(stdout, "node.crt") {
		t.Errorf("private key in the configuration: exit code %d, stderr %q, or the key is not hidden", code, stderr)
	}

	// An error that only Nebula finds goes to the log.
	n.write("config.yml", n.section("")+strings.Replace(n.base("port: 0", "{}"), "node.crt", "missing.crt", 1))
	stdout, stderr, code = bok(t, "-config", n.config, "-test")
	if code != 1 || stderr != "" || !strings.Contains(stdout, "level=ERROR") {
		t.Errorf("exit code %d, stderr %q\n%s", code, stderr, stdout)
	}
}

func TestWarnings(t *testing.T) {
	const (
		public = "bok.public_addrs is not set on a lighthouse or relay, handshakes copied from other nodes will be answered"
		port   = "listen.port 4242 is known as the port of Nebula, use another one"
		send   = `listen.send_recv_error is not \"always\", recovery after a crash takes longer`
		accept = `listen.accept_recv_error is not \"always\", recovery after a crash takes longer`
		names  = "static_host_map contains host names, their DNS queries are not disguised"
		zone   = "bok_names.zone: names in lab are never looked up on the Internet"
	)
	n := newTestNode(t)
	n.writeKeys(1)
	for name, c := range map[string]struct {
		listen, options, others string
		want                    []string
	}{
		"none":                      {listen: "port: 23817, send_recv_error: always, accept_recv_error: always"},
		"lighthouse":                {listen: "port: 23817", others: "lighthouse: {am_lighthouse: true}", want: []string{public}},
		"relay":                     {listen: "port: 23817", others: "relay: {am_relay: yes}", want: []string{public}},
		"neither":                   {listen: "port: 23817", others: "relay: {am_relay: false}"},
		"lighthouse with addresses": {listen: "port: 23817", options: ", public_addrs: [203.0.113.10]", others: "lighthouse: {am_lighthouse: true}"},
		"port":                      {listen: "port: 4242", want: []string{port}},
		"never":                     {listen: "port: 1, send_recv_error: never, accept_recv_error: never", want: []string{send, accept}},
		"private":                   {listen: "port: 1, send_recv_error: private, accept_recv_error: private", want: []string{send, accept}},
		"false":                     {listen: "port: 1, send_recv_error: false, accept_recv_error: 'no'", want: []string{send, accept}},
		"static addresses":          {listen: "port: 1", others: `static_host_map: {10.20.30.2: ["203.0.113.10:4000", "[2001:db8::10]:4000"], 10.20.30.3: "203.0.113.11:4000"}`},
		"static name":               {listen: "port: 1", others: `static_host_map: {10.20.30.2: ["203.0.113.10:4000", "localhost:4000"]}`, want: []string{names}},
		"zone":                      {listen: "port: 4242", others: "bok_names: {zone: lab, enabled: false}", want: []string{port, zone}},
		"own zone":                  {listen: "port: 1", others: "bok_names: {zone: bok.example.com, hosts: {printer: 192.0.2.10}}"},
		"like always":               {listen: "port: 1, send_recv_error: true, accept_recv_error: other"},
	} {
		t.Run(name, func(t *testing.T) {
			n.write("config.yml", n.section(c.options)+n.base(c.listen, "{}")+c.others+"\n")
			stdout, stderr, code := bok(t, "-config", n.config, "-test")
			if code != 0 {
				t.Fatalf("exit code %d, stderr %q\n%s", code, stderr, stdout)
			}
			var got []string
			for line := range strings.Lines(stdout) {
				if strings.Contains(line, "level=WARN") && strings.Contains(line, "subsystem=bok") {
					got = append(got, line)
				}
			}
			if len(got) != len(c.want) {
				t.Fatalf("%d warnings, want %d: %q", len(got), len(c.want), got)
			}
			for i, want := range c.want {
				if !strings.Contains(got[i], want) {
					t.Errorf("warning %q\nwant    %q", got[i], want)
				}
			}
		})
	}
}
