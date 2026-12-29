//go:build linux

package libbok

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// cheap fails the test if f allocates more megabytes in total than allowed, or takes more
// than 5 seconds. The race detector makes everything about ten times slower.
func cheap(t *testing.T, megabytes uint64, f func()) {
	t.Helper()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	f()
	d := time.Since(start)
	runtime.ReadMemStats(&after)
	if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > megabytes {
		t.Errorf("%d MB allocated, more than %d", used, megabytes)
	}
	limit := 5 * time.Second
	if raceDetector {
		limit *= 10
	}
	if d > limit {
		t.Errorf("took %v", d)
	}
}

func repeat(part string, count int) string { return strings.Repeat(part, count) }

// numbered returns part(0), part(1) and so on in one text.
func numbered(count int, part func(i int) string) string {
	var b strings.Builder
	for i := range count {
		b.WriteString(part(i))
	}
	return b.String()
}

// TestLimitsOfText has one configuration at each limit and one just above.
func TestLimitsOfText(t *testing.T) {
	id, key := newIdentity(t), newNetworkKey()
	const (
		expanded = "config: larger than 4 MiB when its aliases are expanded"
	)
	names := func(count int) string {
		return "x: &x {" + numbered(count, func(i int) string { return fmt.Sprintf("n%d: 1, ", i) }) + "}\n"
	}
	long := "x: &x " + repeat("x", 10000) + "\n"
	binary := "x: &x !!binary " + base64.StdEncoding.EncodeToString(make([]byte, 75000)) + "\n"
	lines := "x: &x \"" + repeat(`a\n`, 1000) + "\"\n"
	merged := "x: &x {" + numbered(100, func(i int) string { return fmt.Sprintf("n%d: %s, ", i, repeat("x", 90)) }) + "}\n"
	levels := func(count int) string { return "x: " + repeat("[", count) + "1" + repeat("]", count) + "\n" }
	for _, test := range []struct{ name, good, bad, want string }{
		{"length", "#" + repeat("x", maxConfig-len(text(nil))-2) + "\n", "#" + repeat("x", maxConfig-len(text(nil))-1) + "\n",
			"config: larger than 1 MiB"},
		{"names", names(4096), names(4097), "config:4: more than 4096 names in one section"},
		{"names in all sections", names(4096) + "y: [" + repeat("*x,", 6) + "]\n", names(4096) + "y: [" + repeat("*x,", 8) + "]\n",
			"config: too many names in all sections together"},
		{"levels", levels(29), levels(31), "config:4: more than 32 levels"},
		{"aliases", long + "y: [" + repeat("*x,", 410) + "]\n", long + "y: [" + repeat("*x,", 420) + "]\n", expanded},
		{"aliases of binary data", binary + "y: [" + repeat("*x,", 40) + "]\n", binary + "y: [" + repeat("*x,", 42) + "]\n", expanded},
		{"lines", lines + "y: [" + repeat("*x,", 270) + "]\n", lines + "y: [" + repeat("*x,", 290) + "]\n", expanded},
		{"merge keys", merged + "y: {<<: [" + repeat("*x,", 300) + "]}\n", merged + "y: {<<: [" + repeat("*x,", 400) + "]}\n", expanded},
	} {
		t.Run(test.name, func(t *testing.T) {
			cheap(t, 1200, func() { checkOK(t, id, text(nil)+test.good) })
			cheap(t, 300, func() { checkFails(t, text(nil)+test.bad, key, id.pki(), "config", test.want) })
		})
	}
}

// TestHostileTexts uses small texts, for which one of the readers would need gigabytes or
// minutes.
func TestHostileTexts(t *testing.T) {
	id, key := newIdentity(t), newNetworkKey()
	const expanded = "config: larger than 4 MiB when its aliases are expanded"
	// The list stands for 100 MB. Reading it as an option formats all of it.
	list := "x: &x " + repeat("x", 10000) + "\nlist: &list [" + repeat("*x,", 10000) + "]\n"
	for _, test := range []struct{ name, config, want string }{
		{"port", list + with("listen", "{port: *list}"), expanded},
		{"level", list + with("logging", "{level: *list}"), expanded},
		{"certificates", list + with("pki", "{ca: *list, blocklist: *list}"), expanded},
		{"ignored section", list + with("stats", "*list"), expanded},
		{"section bok", list + with("bok", "{x: *list, public_addrs: *list}"), expanded},
		{"nested aliases", text(nil) + "a: &a [" + repeat("x,", 1000) + "]\nb: &b [" + repeat("*a,", 1000) + "]\nc: [" + repeat("*b,", 1000) + "]\n", expanded},
		{"same name", text(nil) + repeat("x: 1\n", 4000), "config:5: x: repeats the name in line 4"},
		{"same name in bok", with("bok", "{"+repeat("x: 1,", 4000)+"}"), "config:1: x: repeats the name in line 1"},
		{"aliases as names", text(nil) + "x: &x a\ny: {" + repeat("*x : 1,", 4000) + "}\n", "config:5: x: repeats the name in line 5"},
		{"same name behind aliases", text(nil) + "x: &x {" + repeat("x: 1,", 40) + "}\ny: [" + repeat("*x,", 9000) + "]\n", "config:4: x: repeats"},
		{"key as a name", text(nil) + "y: {" + key + ": 1, " + key + ": 2}\n", "config:4: repeats the name in line 4"},
		// These stay with the decoder.
		{"alias in its own target", text(nil) + "x: &x [*x]\n", "config: yaml: "},
		{"deep text", text(nil) + "x: " + repeat("[", 100000), "config: yaml: "},
	} {
		t.Run(test.name, func(t *testing.T) {
			if len(test.config) > 101<<10 {
				t.Fatalf("%d bytes are not small", len(test.config))
			}
			cheap(t, 40, func() { checkFails(t, test.config, key, id.pki(), "config", test.want) })
		})
	}
}

func TestLimitsOfOtherArguments(t *testing.T) {
	id, key := newIdentity(t), newNetworkKey()
	pad := func(text string, length int) string { return text + repeat(" ", length-len(text)) }
	cheap(t, 100, func() {
		if got := parse[checkResult](t, new(Library).Check(text(nil), pad(key+"\n#", 64<<10), pad(id.pki(), 1<<20))); got.Error != "" {
			t.Error(got.Error)
		}
		checkFails(t, text(nil), pad(key+"\n#", 64<<10+1), id.pki(), "keys", "keys: larger than 64 KiB")
		checkFails(t, text(nil), key, pad(id.pki(), 1<<20+1), "internal", "pki: larger than 1 MiB")
	})
}

func TestLimitsOfLists(t *testing.T) {
	id, key := newIdentity(t), newNetworkKey()
	expressions := func(count int, expression string) string {
		return with("lighthouse", "{local_allow_list: {interfaces: {"+
			numbered(count, func(i int) string { return fmt.Sprintf(`'%d%s': true, `, i, expression) })+"}}}")
	}
	hosts := func(count int, entry func(i int) string) string {
		return with("static_host_map", "{10.99.0.1: ["+numbered(count, entry)+"]}")
	}
	address := func(i int) string { return fmt.Sprintf("'192.0.2.1:%d', ", i+1) }
	manyNames := func(count int) string {
		return with("static_host_map", "{"+numbered(count, func(i int) string {
			return fmt.Sprintf("10.99.1.%d: 'h%d.example.com:1', ", i, i)
		})+"}")
	}
	rules := func(in, out int) string {
		const rule = "{port: 1, proto: tcp, host: any}, "
		return with("firewall", "{inbound: ["+repeat(rule, in)+"], outbound: ["+repeat(rule, out)+"]}")
	}
	const interfaces = "lighthouse.local_allow_list.interfaces: "
	const forbidden = interfaces + `an expression contains "{", "\p" or "\P"`
	for _, test := range []struct{ name, good, bad, want string }{
		{"expressions", expressions(64, "x.*"), expressions(65, "x.*"), interfaces + "more than 64 expressions"},
		{"length of an expression", expressions(9, repeat("x", 255)), expressions(9, repeat("x", 256)), interfaces + "an expression has more than 256 characters"},
		{"repetition", expressions(1, "[ab]+"), expressions(1, "([ab]{9}){1000}"), forbidden},
		{"class", expressions(1, `\w`), expressions(1, repeat(`\pL`, 80)), forbidden},
		{"other class", expressions(1, `\W`), expressions(1, `\PL`), forbidden},
		{"addresses", hosts(64, address), hosts(65, address), "static_host_map: more than 64 addresses for one host"},
		{"host names", manyNames(256), manyNames(257), "static_host_map: more than 256 host names"},
		{"rules", rules(1000, 24), rules(1000, 25), "firewall: more than 1024 rules"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cheap(t, 300, func() { checkOK(t, id, test.good) })
			cheap(t, 60, func() { checkFails(t, test.bad, key, id.pki(), "config", test.want) })
		})
	}
	// Ordinary lists that are long.
	cheap(t, 300, func() {
		checkOK(t, id, with("pki", "{blocklist: ["+numbered(4000, func(i int) string { return fmt.Sprintf("'%064x', ", i) })+"]}"))
		checkOK(t, id, with("tun", "{unsafe_routes: ["+numbered(1000, func(i int) string {
			return fmt.Sprintf("{route: 198.18.%d.%d/32, via: 10.99.0.1}, ", i/250, i%250)
		})+"]}"))
	})
}

func TestLimitsOfValues(t *testing.T) {
	id, key := newIdentity(t), newNetworkKey()
	const names = "static_host_map: {10.99.0.1: ['lighthouse.example.com:1']}\n"
	section := func(option, value string) string {
		parts := strings.Split(option, ".")
		if len(parts) == 3 {
			value = "{" + parts[2] + ": " + value + "}"
		}
		return with(parts[0], "{"+parts[1]+": "+value+"}")
	}
	for _, test := range []struct {
		option    string
		good, bad []string
		want      string
	}{
		{"handshakes.try_interval", []string{"10ms", "1h", "text"}, []string{"9999us", "1ns"}, "must be at least 10ms"},
		{"firewall.conntrack.routine_cache_timeout", []string{"0", "0s", "100ms", "24h"}, []string{"99ms", "1ns"}, "must be 0 or at least 100ms"},
		{"firewall.conntrack.tcp_timeout", []string{"1s", "24h"}, []string{"999ms", "0s", "-1s"}, "must be at least 1s"},
		{"firewall.conntrack.udp_timeout", []string{"1s", "24h"}, []string{"999ms", "0s", "-1s"}, "must be at least 1s"},
		{"firewall.conntrack.default_timeout", []string{"1s", "24h"}, []string{"999ms", "0s", "-1s"}, "must be at least 1s"},
		{"timers.requery_wait_duration", []string{"1s", "24h"}, []string{"999ms", "0s", "-1s"}, "must be at least 1s"},
		{"punchy.delay", []string{"0s", "1m"}, []string{"-1ns", "61s"}, "must be between 0 and 1m"},
		{"punchy.respond_delay", []string{"0s", "1m"}, []string{"-1ns", "61s"}, "must be between 0 and 1m"},
		{"counters.try_promote", []string{"10", "-1"}, []string{"9", "1"}, "must be at least 10"},
		{"counters.requery_every_packets", []string{"10", "-1"}, []string{"9", "1"}, "must be at least 10"},
	} {
		for _, value := range test.good {
			checkOK(t, id, section(test.option, value))
		}
		for _, value := range test.bad {
			checkFails(t, section(test.option, value), key, id.pki(), "config", test.option+": "+test.want)
		}
	}
	// Without host names, the interval is not used.
	checkOK(t, id, section("static_map.cadence", "1ns"))
	checkOK(t, id, names+section("static_map.cadence", "1s"))
	checkFails(t, names+section("static_map.cadence", "999ms"), key, id.pki(), "config", "static_map.cadence: must be at least 1s")
	// The program refuses these as well and has its own texts.
	checkFails(t, section("handshakes.try_interval", "0s"), key, id.pki(), "config", "handshakes.try_interval: must be greater than 0 and at most 1h")
	checkFails(t, names+section("static_map.cadence", "0s"), key, id.pki(), "config", "static_map.cadence: must be greater than 0")
}

// TestCheckAsksNobody: a query for a host name would tell the author of the configuration
// who examines it. Not parallel, because it replaces the resolver of the process.
func TestCheckAsksNobody(t *testing.T) {
	var queries atomic.Int32
	original := net.DefaultResolver
	defer func() { net.DefaultResolver = original }()
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		queries.Add(1)
		return nil, errors.New("refused by the test")
	}}

	id := newIdentity(t)
	config := with("static_host_map", `{10.99.0.1: ["one.example.com:1", "192.0.2.7:1"], 10.99.0.2: "two.example.com:1"}`)
	got := checkOK(t, id, config)
	if len(got.Warnings) != 1 {
		t.Errorf("warnings: %q", got.Warnings)
	}
	// The same test as before a reload.
	n, err := check(arguments{config, newNetworkKey(), id.pki()})
	must(t, err)
	must(t, n.test(false))
	time.Sleep(100 * time.Millisecond) // the resolver would run in the background
	if q := queries.Load(); q != 0 {
		t.Errorf("%d queries", q)
	}
	// The node itself has to find its lighthouse.
	if hosts := fmt.Sprint(n.settings["static_host_map"]); !strings.Contains(hosts, "one.example.com:1") || !strings.Contains(hosts, "two.example.com:1") {
		t.Errorf("the node gets %s", hosts)
	}
	// Mistakes in the option are still found.
	for _, hosts := range []string{"{10.99.0.1: ['one.example.com']}", "{10.99.0.1: ['one.example.com:x']}", "{x: ['one.example.com:1']}"} {
		if got := parse[failureResult](t, new(Library).Check(with("static_host_map", hosts), newNetworkKey(), id.pki())); got.Code != "config" {
			t.Errorf("%s: %+v", hosts, got)
		}
	}
}

func TestLengthOfErrors(t *testing.T) {
	n := newTestNode(t, hooks{})
	// Nebula quotes the value.
	long := with("cipher", repeat("é", 100000))
	got := parse[failureResult](t, n.Check(long, n.key, n.id.pki())).Error
	if len(got) > 4096 || len(got) < 4090 || !strings.HasSuffix(got, "é [...]") || !utf8.ValidString(got) {
		t.Errorf("%d bytes, ending with %q", len(got), got[max(0, len(got)-20):])
	}
	good := n.config
	n.config = long
	if text := n.start(); text != got {
		t.Errorf("start: %d bytes", len(text))
	}
	n.config = good
	n.mustStart()
	if text := n.reloadWith(long, n.key); text != got {
		t.Errorf("reload: %d bytes", len(text))
	}
	for line := range strings.Lines(n.logText()) {
		if len(line) > 5000 {
			t.Errorf("a line of %d bytes: %.100s", len(line), line)
		}
	}
	if text := clean(repeat("x", 4096)); text != repeat("x", 4096) {
		t.Error("a text of 4 KiB was cut")
	}
}

// TestCutInsideSecret: at the place where a text is cut off, the filter sees only a part of a
// secret.
func TestCutInsideSecret(t *testing.T) {
	planted, parts := secrets(t)
	const limit = 1000
	for i, secret := range planted {
		for start := limit - len(secret) - 2; start <= limit; start++ {
			text := repeat(". ", start/2) + repeat(" ", start%2) + secret + repeat(" .", 100)
			got := string(cleanBytes([]byte(text), limit))
			for offset := 0; offset+8 <= len(parts[i]); offset++ {
				if strings.Contains(got, parts[i][offset:offset+8]) {
					t.Fatalf("secret %d at %d: a part of it is visible: %q", i, start, got[max(0, len(got)-80):])
				}
			}
		}
	}
}

func TestLongLogLine(t *testing.T) {
	r, w := newPipe(t)
	l := newLogWriter(t, w)
	_, err := unix.FcntlInt(uintptr(w), unix.F_SETPIPE_SZ, 1<<20)
	must(t, err)
	line := []byte("level=INFO " + repeat("x", 10<<20) + "\n")
	cheap(t, 5, func() { l.Write(line) })
	l.Write([]byte("next\n"))
	got := readAll(t, r)
	if lines := strings.Split(got, "\n"); len(lines) != 3 || len(lines[0]) > maxLogLine || !strings.HasSuffix(lines[0], " [...]") || lines[1] != "next" {
		t.Errorf("%d bytes, %d lines", len(got), len(lines))
	}
}
