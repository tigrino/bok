//go:build linux

package libbok

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	bokconfig "github.com/tigrino/bok/internal/config"
	"github.com/tigrino/bok/internal/names"
	"github.com/tigrino/bok/internal/node"
	"github.com/tigrino/bok/internal/transport"
)

// newApp returns the socket for the library and that of the app.
func newApp(t testing.TB) (fd, app int) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	must(t, err)
	defer unix.Close(fds[0])
	fd = 1300 + int(lastTun.Add(1)%700)
	must(t, unix.Dup3(fds[0], fd, 0))
	must(t, unix.SetsockoptTimeval(fds[1], unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 20}))
	t.Cleanup(func() { unix.Close(fds[1]) })
	return fd, fds[1]
}

// startNames starts a node with names. namesFD can be -1.
func (n *testNode) startNames(stored string, namesFD int) string {
	n.t.Helper()
	n.fd, n.other = newTun(n.t)
	n.t.Cleanup(func() { n.other.Close() })
	return n.StartNames(n.config, n.key, n.id.pki(), stored, n.fd, int(n.log.Fd()), namesFD)
}

func (n *testNode) mustStartNames(stored string, namesFD int) {
	n.t.Helper()
	if err := n.startNames(stored, namesFD); err != "" {
		n.t.Fatal(err)
	}
}

func (n *testNode) known() namesText {
	n.t.Helper()
	return parse[namesText](n.t, n.Names("", "", ""))
}

func TestNamesDescriptor(t *testing.T) {
	n := newTestNode(t, hooks{})
	for _, fd := range []int{-2, 1299} {
		if got := n.startNames("", fd); got != "names descriptor: bad file descriptor" {
			t.Errorf("%d: %q", fd, got)
		}
		occupy(t, n.fd)()
	}
	pair := func(kind int) int {
		fds, err := unix.Socketpair(unix.AF_UNIX, kind|unix.SOCK_CLOEXEC, 0)
		must(t, err)
		unix.Close(fds[1])
		return fds[0]
	}
	null, err := unix.Open("/dev/null", unix.O_RDWR|unix.O_CLOEXEC, 0)
	must(t, err)
	udp, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	must(t, err)
	for i, low := range []int{pair(unix.SOCK_STREAM), pair(unix.SOCK_DGRAM), null, udp} {
		const fd = 1298
		must(t, unix.Dup3(low, fd, unix.O_CLOEXEC))
		unix.Close(low)
		if got := n.startNames("", fd); got != "names descriptor: not a socket for packets" {
			t.Errorf("%d: %q", i, got)
		}
		occupy(t, fd)()
	}
	// The same number twice is closed once.
	n.fd, n.other = newTun(t)
	defer n.other.Close()
	if got := n.StartNames(n.config, n.key, n.id.pki(), "", n.fd, -1, n.fd); got != "names descriptor: bad file descriptor" {
		t.Error(got)
	}
	occupy(t, n.fd)()

	// The order of the checks, and the end after each kind of error.
	fd, _ := newApp(t)
	if got := n.StartNames("", "", "", "", -1, 999, fd); got != "tun descriptor: bad file descriptor" {
		t.Error(got)
	}
	occupy(t, fd)()
	for _, config := range []string{"bok: 1", with("cipher", "x"), with("lighthouse", "{hosts: [192.0.2.1]}")} {
		good := n.config
		n.config = config
		fd, app := newApp(t)
		if got := n.startNames("", fd); got == "" {
			t.Fatal("the node has started")
		}
		occupy(t, fd)()
		if count, err := unix.Read(app, make([]byte, 1)); count != 0 || err != nil {
			t.Errorf("the app does not notice the end: %d, %v", count, err)
		}
		n.config = good
	}
	if got := n.Names("", "", ""); !strings.Contains(got, `"no_names"`) {
		t.Errorf("after failed starts: %s", got)
	}

	fd, _ = newApp(t)
	n.mustStartNames("", fd)
	second, _ := newApp(t)
	tun, other := newTun(t)
	defer other.Close()
	if got := n.StartNames(n.config, n.key, n.id.pki(), "", tun, -1, second); got != "a node is already running" {
		t.Error(got)
	}
	occupy(t, second)()
	occupy(t, tun)()
	if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Errorf("flags %d, %v", flags, err)
	}
	n.Stop()
	occupy(t, fd)()
}

// startLighthouse runs a lighthouse in this process, with other nodes in its file.
func startLighthouse(t *testing.T, ca *authority, key string, port int, others ...string) *node.Node {
	t.Helper()
	n, _ := startLighthouseWith(t, ca, key, port, "", others...)
	return n
}

// startLighthouseWith also hands out the updates in a directory. reload returns false if it has failed.
func startLighthouseWith(t *testing.T, ca *authority, key string, port int, updates string, others ...string) (n *node.Node, reload func() bool) {
	t.Helper()
	directory := t.TempDir()
	list := listOf(t, others...)
	must(t, os.WriteFile(filepath.Join(directory, node.NamesFile), append([]byte("boknames1\n"), list.Bytes()...), 0o600))
	id := ca.sign(t, request{name: "lighthouse.bok", network: "10.20.30.1/24"})
	c := config.NewC(slog.New(slog.DiscardHandler))
	settings := text(map[string]string{
		"listen":     fmt.Sprintf("{host: 127.0.0.1, port: %d}", port),
		"lighthouse": "{am_lighthouse: true}",
		"firewall":   "{outbound: [], inbound: []}",
		"pki":        toJSON(map[string]string{"ca": id.ca, "cert": id.cert, "key": id.key}),
	})
	must(t, c.LoadString(settings))
	keys, err := bokconfig.ParseKeys([]byte(key))
	must(t, err)
	n, err = node.New(node.Options{
		Config: c, Log: slog.New(slog.DiscardHandler), Metrics: metrics.NewRegistry(), Version: "test",
		Device: func(_ *config.C, _ *slog.Logger, networks []netip.Prefix, _ int) (overlay.Device, error) {
			return overlay.NewUserDevice(networks)
		},
		Load: func(*config.C) (*transport.Settings, error) {
			return &transport.Settings{Keys: keys, MaxDatagram: 1232}, nil
		},
		LoadNames:   func(*config.C) (*names.Settings, error) { return names.Default(), nil },
		StateDir:    directory,
		LoadUpdates: func(*config.C) (*bokconfig.Updates, error) { return &bokconfig.Updates{Directory: updates}, nil },
	})
	must(t, err)
	must(t, n.Create(false))
	must(t, n.Start())
	t.Cleanup(func() { n.Control().Stop(); n.Control().Wait() })
	return n, func() bool { return !c.ReloadConfigString(settings).Failed }
}

// lookup sends a query for an A record through the tun device and returns the answer.
func (n *testNode) lookup(name string) *dnsmessage.Message {
	n.t.Helper()
	n.query(name)
	return n.answer()
}

func (n *testNode) query(name string) {
	n.t.Helper()
	qname, err := dnsmessage.NewName(name)
	must(n.t, err)
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 1}, Questions: []dnsmessage.Question{{Name: qname, Type: 1, Class: 1}}}
	message, err := q.Pack()
	must(n.t, err)
	p := make([]byte, 28, 28+len(message))
	p = append(p, message...)
	p[0], p[8], p[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	copy(p[12:], []byte{10, 20, 30, 7, 10, 20, 30, 1})
	copy(p[20:], []byte{0x90, 0, 0, 53, 0, byte(8 + len(message))})
	_, err = n.other.Write(p)
	must(n.t, err)
}

func (n *testNode) answer() *dnsmessage.Message {
	n.t.Helper()
	b := make([]byte, 65535)
	must(n.t, unix.SetsockoptTimeval(int(n.other.Fd()), unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 20}))
	count, err := n.other.Read(b)
	must(n.t, err)
	var m dnsmessage.Message
	must(n.t, m.Unpack(b[28:count]))
	return &m
}

func TestStartNames(t *testing.T) {
	ca := newAuthority(t, -hour, year)
	port := freePort(t)
	n := newTestNode(t, hooks{})
	n.id = ca.sign(t, request{})
	nas := ca.sign(t, request{name: "nas.bok", network: "10.20.30.5/24"}).cert
	startLighthouse(t, ca, n.key, port, nas)
	sections := map[string]string{
		"lighthouse":      "{hosts: [10.20.30.1]}",
		"static_host_map": fmt.Sprintf(`{10.20.30.1: ["127.0.0.1:%d"]}`, port),
		"bok_names":       "{hosts: {printer: 192.0.2.10}}",
	}
	n.config = text(sections)
	fd, app := newApp(t)
	begin := time.Now()
	n.mustStartNames("x", fd)
	if !strings.Contains(n.logText(), `level=WARN msg="The stored names cannot be used" subsystem=bok error=damaged`) {
		t.Error("no warning about the stored text")
	}
	// The first lookup waits for the first list.
	m := n.lookup("nas.bok.")
	t.Logf("first answer after %v", time.Since(begin))
	if len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{10, 20, 30, 5} {
		t.Fatalf("%+v\n%s", m, n.logText())
	}
	b := make([]byte, 1000)
	if count, err := unix.Read(app, b); err != nil || !slices.Equal(b[:count], []byte{3, 0, 0, 0, 0}) {
		t.Errorf("message to the app: %x, %v", b[:max(count, 0)], err)
	}
	got := n.known()
	if got.short() != "printer.bok|null|192.0.2.10|null\nlighthouse.bok|lighthouse.bok|10.20.30.1|null\nnas.bok|nas.bok|10.20.30.5|null\n10.20.30.1 current 2" &&
		got.short() != "printer.bok|null|192.0.2.10|null\nlighthouse.bok|lighthouse.bok|10.20.30.1|null\nnas.bok|nas.bok|10.20.30.5|null\nphone.bok|phone|10.20.30.7|null\n10.20.30.1 current 3" {
		t.Errorf("%s", got.short())
	}
	if got.Node != fingerprintOf(t, n.id.cert) || !*got.Hosts[1].Connected || *got.Hosts[2].Connected || got.Hosts[0].Connected != nil || got.Stored == nil {
		t.Errorf("%+v", got)
	}
	if s := parse[struct{ Names struct{ Hosts, Changed int } }](t, n.Status()); s.Names.Hosts != len(got.Hosts) || s.Names.Changed != 1 {
		t.Errorf("%+v", s)
	}

	// A foreign name.
	n.query("www.example.com.")
	count, err := unix.Read(app, b)
	if err != nil || b[0] != 1 {
		t.Fatalf("%x, %v", b[:max(count, 0)], err)
	}
	b[0], b[7] = 2, b[7]|0x80
	unix.Write(app, b[:count])
	if m := n.answer(); !m.Response || len(m.Answers) != 0 || m.ID != 1 {
		t.Errorf("%+v", m)
	}

	// The device needs a new start only if zone, servers or search domains change.
	restart := func(change map[string]string, want bool) {
		t.Helper()
		all := make(map[string]string)
		for name, value := range sections {
			all[name] = value
		}
		for name, value := range change {
			all[name] = value
		}
		if got := n.Reload(text(all), n.key, n.id.pki()); got != "" {
			t.Fatal(got)
		}
		if got := n.status().RestartRequired; got != want {
			t.Errorf("%v: restart required %v", change, got)
		}
	}
	restart(map[string]string{"bok_names": "{hosts: {printer: 192.0.2.11}}"}, false)
	if m := n.lookup("printer.bok."); m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{192, 0, 2, 11} {
		t.Errorf("%+v", m)
	}
	restart(map[string]string{"bok_names": "{zone: lab}"}, true)
	if m := n.lookup("nas.lab."); m.RCode != dnsmessage.RCodeNameError {
		t.Errorf("%+v", m)
	}
	restart(map[string]string{"bok_names": "{enabled: false}"}, true)
	want := `{"node":"` + fingerprintOf(t, n.id.cert) + `","zones":["bok"],"hosts":[],"lighthouses":[],"stored":null}`
	if got := n.Names("", "", ""); got != want {
		t.Errorf("%s\nwant %s", got, want)
	}
	if s := parse[struct{ Names *struct{} }](t, n.Status()); s.Names != nil {
		t.Error("a status of names that are switched off")
	}
	n.id = ca.sign(t, request{keys: nil})
	restart(nil, false)
	if got := n.known(); got.Node != fingerprintOf(t, n.id.cert) || len(got.Hosts) < 3 {
		t.Errorf("%+v", got)
	}
	n.Rebind()

	n.Stop()
	occupy(t, fd)()
	last := n.known()
	if last.Lighthouses[0].Certificates < 2 || last.Stored == nil || slices.ContainsFunc(last.Hosts, func(h hostText) bool {
		return h.Connected != nil
	}) {
		t.Errorf("after the end: %+v", last)
	}
	// The next start has the names at once, also without a lighthouse, and answers no lookups.
	n.config = text(map[string]string{"bok_names": sections["bok_names"], "lighthouse": sections["lighthouse"], "static_host_map": `{10.20.30.1: ["127.0.0.1:9"]}`})
	n.mustStartNames(*last.Stored, -1)
	if got := n.known(); len(got.Hosts) != len(last.Hosts) || got.Lighthouses[0].State != "asking" {
		t.Errorf("%+v", got)
	}
	// Nebula gets the packet and drops it.
	n.query("nas.bok.")
	time.Sleep(50 * time.Millisecond)
	if count, _, err := unix.Recvfrom(int(n.other.Fd()), make([]byte, 100), unix.MSG_DONTWAIT); err != unix.EAGAIN {
		t.Errorf("an answer without a socket: %d, %v", count, err)
	}
	n.Stop()

	// A start without names forgets the state of the last one.
	n.config = text(nil)
	n.mustStart()
	if got := n.Names("", "", ""); got != `{"code":"no_names","error":"no node with names"}` {
		t.Error(got)
	}
}

// TestNamesWarnings: what could surprise the users of lookups is in the log of a node with names, but
// not of one without.
func TestNamesWarnings(t *testing.T) {
	const zone = "bok_names.zone: names in lab are never looked up on the Internet"
	n := newTestNode(t, hooks{})
	has := func(warning string) bool {
		return strings.Contains(n.logText(), `level=WARN msg="`+warning+`" subsystem=bok`)
	}
	n.mustStart()
	n.Stop()
	if has(noLighthouse) {
		t.Error("a warning about lookups without names")
	}
	n.mustStartNames("", -1)
	if !has(noLighthouse) || has(zone) {
		t.Errorf("after the start: %s", n.logText())
	}
	if got := n.Reload(with("bok_names", "{hosts: {printer: 192.0.2.10}}"), n.key, n.id.pki()); got != "" {
		t.Fatal(got)
	}
	if !has("bok_names.hosts: printer.bok has an address outside of the VPN and its routes") {
		t.Errorf("after the reload: %s", n.logText())
	}
}

// TestIsOwn: in a search domain, only names below ZONE.DOMAIN belong to the network.
func TestIsOwn(t *testing.T) {
	s := &nameSettings{
		Settings: &names.Settings{Enabled: true, Zone: "bok"}, search: []string{"bok", "Example.org", "example.com."},
		networks: []netip.Prefix{netip.MustParsePrefix("10.20.30.7/24"), netip.MustParsePrefix("2001:db8:1::7/64")},
	}
	isOwn := s.isOwn()
	six := "5." + strings.Repeat("0.", 19) + "1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
	for name, want := range map[string]bool{
		"bok.": true, "nas.bok.": true, "NAS.Bok.": true, "a.b.bok.": true,
		"bok.example.org.": true, "nas.bok.example.org.": true, "nas.BOK.example.com.": true, "a.b.bok.example.org.": true,
		"example.org.": false, "www.example.org.": false, "nas.example.org.": false, "xbok.example.org.": false, "bok.www.example.org.": false,
		"nas.bok.example.net.": false, "nas.": false, "nas.lab.": false, "xbok.": false, ".": false,
		"5.30.20.10.in-addr.arpa.": true, "5.31.20.10.in-addr.arpa.": false, six: true, "2" + six[1:]: true, strings.Replace(six, "1.0.0.0.8", "2.0.0.0.8", 1): false,
	} {
		if got := isOwn(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// TestReloadKeepsDevice: a reload changes neither the servers for foreign names nor lets names of the
// network leave the phone, because the tun device stays the same.
func TestReloadKeepsDevice(t *testing.T) {
	const withDNS = "{enabled: true, nameservers: [10.20.30.1], search_domains: [example.org], match_domains: [example.net]}"
	for _, c := range []struct {
		name, before string
		app          []string // names that the app gets, before and after
		own          []string // that nobody gets
	}{
		{"without the section dns", "{enabled: false}", []string{"www.example.com.", "www.example.net.", "nas.bok.example.org."}, []string{"nas.bok.", "5.30.20.10.in-addr.arpa."}},
		{"with it", withDNS, []string{"www.example.com.", "www.example.org.", "nas.bok.example.com."}, []string{"nas.bok.", "nas.bok.example.org.", "5.30.20.10.in-addr.arpa."}},
	} {
		n := newTestNode(t, hooks{})
		config := func(dns, bokNames string) string {
			return text(map[string]string{"lighthouse": "{hosts: [10.20.30.1]}", "static_host_map": `{10.20.30.1: ["127.0.0.1:9"]}`, "dns": dns, "bok_names": bokNames})
		}
		n.config = config(c.before, "{}")
		fd, app := newApp(t)
		n.mustStartNames("", fd)
		b := make([]byte, 1000)
		goesToApp := func(when, name string) {
			t.Helper()
			n.query(name)
			if count, err := unix.Read(app, b); err != nil || b[0] != 1 || !strings.Contains(string(b[:count]), strings.Split(name, ".")[1]) {
				t.Errorf("%s, %s: %s does not go to the app: %x, %v", c.name, when, name, b[:max(count, 0)], err)
			}
		}
		// Status also lists the tunnels, which is a race inside Nebula while a handshake is going on.
		restartRequired := func() bool {
			n.mu.Lock()
			defer n.mu.Unlock()
			return n.current.restart || n.current.changed
		}
		for _, name := range c.app {
			goesToApp("start", name)
		}
		for when, now := range map[string][2]string{
			"another server":       {"{enabled: true, nameservers: [10.20.30.9], match_domains: []}", "{}"},
			"other match_domains":  {"{enabled: true, nameservers: [10.20.30.1], search_domains: [example.org], match_domains: [example.com]}", "{}"},
			"other search domains": {"{enabled: true, nameservers: [10.20.30.1], search_domains: [example.com], match_domains: [example.net]}", "{}"},
			"another zone":         {c.before, "{zone: lab}"},
			"switched off":         {c.before, "{enabled: false}"},
		} {
			if got := n.Reload(config(now[0], now[1]), n.key, n.id.pki()); got != "" {
				t.Fatal(got)
			}
			if !restartRequired() {
				t.Errorf("%s, %s: no restart required", c.name, when)
			}
			for _, name := range c.app {
				goesToApp(when, name)
			}
			for _, name := range c.own {
				if m := n.lookup(name); m.RCode != dnsmessage.RCodeServerFailure {
					t.Errorf("%s, %s: %s: %+v", c.name, when, name, m)
				}
			}
		}
		if got := n.Reload(n.config, n.key, n.id.pki()); got != "" || restartRequired() {
			t.Errorf("%s: %q, or a restart is still required", c.name, got)
		}
		n.Stop()
	}
}

// TestSearchDuringReload: the goroutine that fetches lists asks for the search domains while a reload
// replaces the settings. Without a lock, this is only allowed because they stay those of the start.
func TestSearchDuringReload(t *testing.T) {
	settings := func(domain string) *checked {
		return &checked{names: &nameSettings{Settings: names.Default(), search: []string{"bok", domain}}}
	}
	r := &run{logger: slog.New(slog.DiscardHandler), next: settings("example.org")}
	var o node.Options
	must(t, new(nameRun).prepare(r, &o, &descriptor{fd: -1}))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 1000 {
			if got := o.Search(); !slices.Equal(got, []string{"example.org"}) {
				t.Errorf("%q", got)
				return
			}
		}
	}()
	for range 1000 {
		r.next = settings("example.com")
	}
	<-done
}

func TestNamesStates(t *testing.T) {
	g := newGate()
	n := newTestNode(t, hooks{create: g.pass})
	started := async(func() string { return n.startNames("", -1) })
	g.await(t)
	const none = `{"code":"no_names","error":"no node with names"}`
	if got := n.Names("", "", ""); got != none {
		t.Error(got)
	}
	stop := async(n.stop)
	time.Sleep(20 * time.Millisecond)
	close(g.open)
	returns(t, "start", started, "stopped during the start")
	returns(t, "stop", stop, "")
	if got := n.Names("", "", ""); got != none {
		t.Error(got)
	}

	n = newTestNode(t, hooks{})
	fd, _ := newApp(t)
	n.mustStartNames("", fd)
	r := n.running()
	r.reloading.Lock()
	stop = async(n.stop)
	await(t, "state stopping", func() bool { return n.state() == stopping })
	if got := n.known(); got.Error != "" || len(got.Zones) != 1 {
		t.Errorf("%+v", got)
	}
	r.reloading.Unlock()
	returns(t, "stop", stop, "")
	if got := n.known(); got.Error != "" || got.Stored == nil || *got.Stored != "boknames1:AA" {
		t.Errorf("%+v", got)
	}

	// A failed start forgets the state of the last node.
	good := n.config
	n.config = with("cipher", "x")
	if got := n.startNames("", -1); got == "" {
		t.Fatal("the node has started")
	}
	if got := n.Names("", "", ""); got != none {
		t.Errorf("after a failed start: %s", got)
	}
	n.config = good

	// A node that ends by itself.
	fd, _ = newApp(t)
	n.mustStartNames("", fd)
	n.other.Close()
	within(t, "wait", func() { n.Wait() })
	occupy(t, fd)()
	if got := n.known(); got.Error != "" {
		t.Errorf("%+v", got)
	}
}

func TestNamesStartedOften(t *testing.T) {
	n := newTestNode(t, hooks{})
	n.config = text(map[string]string{"lighthouse": "{hosts: [10.20.30.1]}", "static_host_map": `{10.20.30.1: ["127.0.0.1:9"]}`})
	cycle := func() {
		fd, _ := newApp(t)
		n.mustStartNames("", fd)
		n.query("x.bok.") // waits
		n.Stop()
		occupy(t, fd)()
		occupy(t, n.fd)()
	}
	cycle()
	goroutines := settled(t)
	for range 15 {
		cycle()
	}
	if now := settled(t); now > goroutines {
		t.Errorf("%d goroutines, %d before", now, goroutines)
	}
}
