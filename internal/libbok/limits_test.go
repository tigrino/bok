//go:build linux

package libbok

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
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
		return with("static_host_map", "{10.20.30.1: ["+numbered(count, entry)+"]}")
	}
	address := func(i int) string { return fmt.Sprintf("'192.0.2.1:%d', ", i+1) }
	manyNames := func(count int) string {
		return with("static_host_map", "{"+numbered(count, func(i int) string {
			return fmt.Sprintf("10.20.31.%d: 'h%d.example.com:1', ", i, i)
		})+"}")
	}
	// Names count as well, one for each host.
	total := func(count int) string {
		return with("static_host_map", "{"+numbered((count+63)/64, func(i int) string {
			size := min(64, count-64*i)
			return fmt.Sprintf("10.20.31.%d: ['a.example.com:1', %s], ", i, numbered(size-1, address))
		})+"}")
	}
	vpnAddrs := func(count int) string {
		return "[" + numbered(count, func(i int) string { return fmt.Sprintf("10.20.30.%d, ", i+10) }) + "]"
	}
	lighthouses := func(count int) string {
		return text(map[string]string{
			"lighthouse": "{hosts: " + vpnAddrs(count) + "}",
			"static_host_map": "{" + numbered(count, func(i int) string {
				return fmt.Sprintf("10.20.30.%d: ['192.0.2.1:%d'], ", i+10, i+1)
			}) + "}",
		})
	}
	relays := func(count int) string { return with("relay", "{relays: "+vpnAddrs(count)+"}") }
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
		{"host names", manyNames(32), manyNames(33), "static_host_map: more than 32 host names"},
		{"addresses in total", total(256), total(257), "static_host_map: more than 256 addresses in total"},
		{"lighthouses", lighthouses(16), lighthouses(17), "lighthouse.hosts: more than 16 entries"},
		{"relays", relays(16), relays(17), "relay.relays: more than 16 entries"},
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
			return fmt.Sprintf("{route: 198.18.%d.%d/32, via: 10.20.30.1}, ", i/250, i%250)
		})+"]}"))
	})
}

func TestLimitsOfValues(t *testing.T) {
	id, key := newIdentity(t), newNetworkKey()
	const names = "static_host_map: {10.20.30.1: ['lighthouse.example.com:1']}\n"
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
		{"handshakes.try_interval", []string{"100ms", "1h", "text"}, []string{"99ms", "10ms", "1ns"}, "must be at least 100ms"},
		{"handshakes.retries", []string{"100", "0", "50"}, []string{"101", "1000"}, "must not be above 100"},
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
	checkOK(t, id, names+section("static_map.cadence", "10s"))
	checkFails(t, names+section("static_map.cadence", "9999ms"), key, id.pki(), "config", "static_map.cadence: must be at least 10s")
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
	config := with("static_host_map", `{10.20.30.1: ["one.example.com:1", "192.0.2.7:1"], 10.20.30.2: "two.example.com:1"}`)
	got := checkOK(t, id, config)
	if len(got.Warnings) != 2 {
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
	for _, hosts := range []string{"{10.20.30.1: ['one.example.com']}", "{10.20.30.1: ['one.example.com:x']}", "{x: ['one.example.com:1']}"} {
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

// TestDNSAddressLimit checks that a patch in Nebula keeps at most maxDNSRemotes addresses
// from a DNS reply for a static_host_map name. Without it, a hostile resolver turns the node
// into a flooder. The test counts the handshake packets, which go to every resolved address,
// and so fails if a Nebula update loses the patch.
func TestDNSAddressLimit(t *testing.T) {
	const addresses = 150
	original := net.DefaultResolver
	defer func() { net.DefaultResolver = original }()
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: fakeDNS(t, "flood.example.", addresses)}

	n := newTestNode(t, hooks{})
	// The only peer is a lighthouse whose name resolves to many addresses. Each handshake
	// round is sent to all of them, so the sealed counter grows with their number.
	n.config = text(map[string]string{
		"static_host_map": `{10.20.30.9: ["flood.example:4242"]}`,
		"lighthouse":      "{hosts: [10.20.30.9], interval: 10}",
		"handshakes":      "{try_interval: 100ms}",
	})
	n.mustStart()
	time.Sleep(1500 * time.Millisecond)
	sealed := n.running().node.Status().Counters["bok.tx.sealed"]
	n.Stop()
	// With the cap, a round reaches 8 addresses, so a handful of rounds stay well below 100.
	// Without it, a round reaches 150 and the count passes 400 within a second.
	if sealed > 100 {
		t.Errorf("%d sealed handshake packets, the DNS address limit is missing from the Nebula patch", sealed)
	}
	if sealed == 0 {
		t.Error("no handshakes were sent, the test proves nothing")
	}
}

// fakeDNS runs a UDP and TCP DNS server on loopback that answers A queries for name with
// count addresses in 198.51.100.0/22, and returns a Dial that reaches it. A UDP answer that
// does not fit is marked truncated so the resolver retries over TCP.
var gotDNS atomic.Int64

func fakeDNS(t *testing.T, name string, count int) func(context.Context, string, string) (net.Conn, error) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	must(t, err)
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			gotDNS.Add(1)
			if answer := answerDNS(b[:n], name, count); answer != nil {
				if len(answer) > 1232 {
					answer = truncatedDNS(b[:n])
				}
				pc.WriteTo(answer, from)
			}
		}
	}()
	tl, err := net.Listen("tcp", pc.LocalAddr().String())
	must(t, err)
	t.Cleanup(func() { tl.Close() })
	go func() {
		for {
			conn, err := tl.Accept()
			if err != nil {
				return
			}
			go serveTCPDNS(conn, name, count)
		}
	}()
	addr := pc.LocalAddr().String()
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
}

func serveTCPDNS(c net.Conn, name string, count int) {
	defer c.Close()
	for {
		var h [2]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return
		}
		q := make([]byte, int(h[0])<<8|int(h[1]))
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		answer := answerDNS(q, name, count)
		if answer == nil {
			return
		}
		if _, err := c.Write(append([]byte{byte(len(answer) >> 8), byte(len(answer))}, answer...)); err != nil {
			return
		}
	}
}

// truncatedDNS returns a well-formed answer with the TC bit set and no records, so the
// resolver retries over TCP.
func truncatedDNS(q []byte) []byte {
	p := bytes.IndexByte(q[12:], 0) + 12
	if p < 13 || p+5 > len(q) {
		return nil
	}
	a := append([]byte{}, q[:12]...)
	a[2], a[3] = 0x83, 0x80 // response, truncated
	a[6], a[7], a[8], a[9], a[10], a[11] = 0, 0, 0, 0, 0, 0
	return append(a, q[12:p+5]...)
}

// answerDNS builds an answer for an A query, or nil if it does not match.
func answerDNS(q []byte, name string, count int) []byte {
	if len(q) < 17 {
		return nil
	}
	p := bytes.IndexByte(q[12:], 0) + 12 // the root label of the question
	if p < 13 || p+5 > len(q) || !bytes.Equal(q[12:p], labels(name)) {
		return nil
	}
	end := p + 5 // plus qtype and qclass
	answer := append([]byte{}, q[:2]...)
	answer = append(answer, 0x81, 0x80, 0, 1)
	var records []byte
	n := 0
	if q[end-4] == 0 && q[end-3] == 1 { // type A
		for i := range count {
			records = append(records, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4,
				198, 51, 100+byte(i>>8), byte(i))
			n++
		}
	}
	answer = append(answer, byte(n>>8), byte(n), 0, 0, 0, 0)
	answer = append(answer, q[12:end]...)
	return append(answer, records...)
}

// labels encodes a DNS name without the trailing root label.
func labels(name string) []byte {
	var out []byte
	for _, part := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		out = append(out, byte(len(part)))
		out = append(out, part...)
	}
	return out
}
