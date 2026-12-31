package node

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"

	"github.com/tigrino/bok/internal/codec"
	"github.com/tigrino/bok/internal/names"
	"github.com/tigrino/bok/internal/transport"
)

const day = 24 * time.Hour

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// authority is a CA for several nodes.
type authority struct {
	t   *testing.T
	crt cert.Certificate
	key ed25519.PrivateKey
}

func newAuthority(t *testing.T) *authority {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	tbs := cert.TBSCertificate{
		Version: cert.Version2, Name: "example-ca", IsCA: true, PublicKey: public,
		NotBefore: now.Add(-100 * day), NotAfter: now.Add(100 * day),
	}
	return &authority{t, must[cert.Certificate](t)(tbs.Sign(nil, cert.Curve_CURVE25519, key)), key}
}

func (a *authority) pool() *cert.CAPool {
	pool := cert.NewCAPool()
	if err := pool.AddCA(a.crt); err != nil {
		a.t.Fatal(err)
	}
	return pool
}

// sign returns a certificate that began some days ago and ends in some days, with its private key.
func (a *authority) sign(name, network string, from, to int) (cert.Certificate, []byte) {
	a.t.Helper()
	key := must[*ecdh.PrivateKey](a.t)(ecdh.X25519().GenerateKey(rand.Reader))
	now := time.Now().Truncate(time.Second)
	tbs := cert.TBSCertificate{
		Version: cert.Version2, Name: name, Networks: []netip.Prefix{netip.MustParsePrefix(network)}, PublicKey: key.PublicKey().Bytes(),
		NotBefore: now.Add(time.Duration(from) * day), NotAfter: now.Add(time.Duration(to) * day),
	}
	return must[cert.Certificate](a.t)(tbs.Sign(a.crt, cert.Curve_CURVE25519, a.key)), key.Bytes()
}

// member returns only the certificate.
func (a *authority) member(name, address string, from, to int) cert.Certificate {
	a.t.Helper()
	c, _ := a.sign(name, address+"/24", from, to)
	return c
}

// serviceFixture is a nameService without a node.
type serviceFixture struct {
	*nameService
	t       *testing.T
	log     logBuffer
	set     *names.Settings
	present []cert.Certificate
	cas     *cert.CAPool
	clock   time.Time
}

func newServiceFixture(t *testing.T, a *authority, directory string) *serviceFixture {
	t.Helper()
	f := &serviceFixture{t: t, set: names.Default(), cas: a.pool(), clock: time.Now()}
	log := slog.New(slog.NewTextHandler(&f.log, nil))
	f.nameService = &nameService{
		log:          log,
		networks:     []netip.Prefix{netip.MustParsePrefix("10.20.30.1/24")},
		settings:     func() *names.Settings { return f.set },
		certificates: func() []cert.Certificate { return append(f.present, nil) },
		pool:         func() *cert.CAPool { return f.cas },
		now:          func() time.Time { return f.clock },
		ended:        make(chan struct{}),
		tooMany:      make(map[string]bool),
		equal:        make(map[string]string),
		file:         newNameFile(directory, log),
	}
	return f
}

// wantLog compares the messages since the last call.
func (f *serviceFixture) wantLog(what string, want ...string) string {
	f.t.Helper()
	text := f.log.take()
	var got []string
	for line := range strings.Lines(text) {
		_, message, _ := strings.Cut(line, "msg=")
		got = append(got, strings.TrimSpace(message))
	}
	if len(got) != len(want) {
		f.t.Errorf("%s: log:\n%s", what, text)
		return text
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			f.t.Errorf("%s: %s\nwant %s", what, got[i], want[i])
		}
	}
	return text
}

func (f *serviceFixture) names() string {
	f.t.Helper()
	present := f.nameService.present.Load()
	if present == nil {
		return "nothing"
	}
	var all []string
	for _, c := range present.list.Certificates() {
		all = append(all, c.Name())
	}
	slices.Sort(all)
	return strings.Join(all, " ")
}

func TestNameService(t *testing.T) {
	a, directory := newAuthority(t), t.TempDir()
	path := filepath.Join(directory, "names")
	own, nas := a.member("lighthouse", "10.20.30.1", -1, 10), a.member("nas.bok", "10.20.30.5", -1, 10)
	f := newServiceFixture(t, a, directory)

	f.update()
	if f.names() != "nothing" {
		t.Error("a list before the file was read")
	}
	f.load()
	f.present = []cert.Certificate{own}
	f.update()
	f.wantLog("start", `"Names are handed out" hosts=1 file=`+path)
	f.save()
	f.present = []cert.Certificate{own, nas}
	f.update()
	f.update()
	f.wantLog("another node", `"List of names changed" hosts=2`)
	f.save()
	content := must[[]byte](t)(os.ReadFile(path))
	if store, skipped, err := ReadNames(path); err != nil || skipped != 0 || len(store.Certificates()) != 2 || !bytes.HasPrefix(content, []byte("boknames1\n\x02")) {
		t.Errorf("file: %d, %v", skipped, err)
	}
	if info := must[os.FileInfo](t)(os.Stat(path)); runtime.GOOS != "windows" && info.Mode() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}

	// A restart while the other node is switched off.
	f = newServiceFixture(t, a, directory)
	f.present = []cert.Certificate{own}
	f.load()
	f.update()
	f.wantLog("restart", `"Names are handed out" hosts=2`)
	if !f.file.stored.Load() || f.dirty || f.names() != "lighthouse nas.bok" {
		t.Errorf("after a restart: %s", f.names())
	}

	// The same name with another address.
	f.present = append(f.present, a.member("NAS", "10.20.30.7", 0, 10))
	f.update()
	f.update()
	text := f.wantLog("the same name", `"List of names changed" hosts=3`, `"Two certificates have the same name, it is not answered" name=nas.bok fingerprints="[`)
	for _, c := range []cert.Certificate{nas, f.present[1]} {
		if !strings.Contains(text, must[string](t)(c.Fingerprint())) {
			t.Error("a fingerprint is missing in the log")
		}
	}
	if !strings.Contains(text, `advice="If a host got a new address, put the fingerprint of its old certificate into pki.blocklist on every lighthouse. If two hosts have the same name, sign`) {
		t.Errorf("no advice: %s", text)
	}
	// The administrator blocks the old one.
	f.cas = a.pool()
	f.cas.BlocklistFingerprint(must[string](t)(nas.Fingerprint()))
	f.update()
	f.wantLog("block list", `"List of names changed" hosts=2`)
	if f.names() != "NAS lighthouse" || len(f.store.Certificates()) != 3 {
		t.Errorf("after the block: %s", f.names())
	}

	// Switched off, nothing is collected, stored or answered.
	f.save()
	request := make([]byte, 1100)
	request[0], request[1] = 1, 1
	if f.answer(request) == nil || f.answer(request[:49]) != nil {
		t.Error("wrong answers")
	}
	f.set = &names.Settings{Zone: "bok"}
	if f.answer(request) != nil {
		t.Error("answered although it is switched off")
	}
	f.present = append(f.present, a.member("later", "10.20.30.9", -1, 10))
	f.update()
	f.save()
	if f.names() != "nothing" || len(f.store.Certificates()) != 3 {
		t.Errorf("switched off: %s", f.names())
	}
	f.wantLog("switched off")
	f.set = names.Default()
	f.update()
	f.wantLog("switched on", `"Names are handed out" hosts=3`)
}

// TestNameServiceClock: the list is right again after the clock, the CA or the block list was
// wrong during a restart.
func TestNameServiceClock(t *testing.T) {
	a, directory := newAuthority(t), t.TempDir()
	own, nas := a.member("lighthouse", "10.20.30.1", -1, 10), a.member("nas", "10.20.30.5", -1, 10)
	good := newServiceFixture(t, a, directory)
	good.present = []cert.Certificate{own, nas}
	good.load()
	good.update()
	good.save()
	want := good.nameService.present.Load().list.Hash()
	blocked := a.pool()
	blocked.BlocklistFingerprint(must[string](t)(nas.Fingerprint()))
	for name, change := range map[string]func(*serviceFixture){
		"behind":  func(f *serviceFixture) { f.clock = f.clock.Add(-200 * time.Hour) },
		"ahead":   func(f *serviceFixture) { f.clock = f.clock.Add(3650 * day) },
		"no CA":   func(f *serviceFixture) { f.cas = newAuthority(t).pool() },
		"blocked": func(f *serviceFixture) { f.cas = blocked },
	} {
		for _, broken := range []bool{true, false} {
			f := newServiceFixture(t, a, directory)
			if broken {
				change(f)
				f.present = []cert.Certificate{own}
			}
			f.load()
			f.update()
			f.save()
			if !broken && f.nameService.present.Load().list.Hash() != want {
				t.Errorf("%s: %s", name, f.names())
			}
		}
	}
}

func TestNamesFileProblems(t *testing.T) {
	a := newAuthority(t)
	own := a.member("lighthouse", "10.20.30.1", -1, 10)
	b := must[[]byte](t)(own.Marshal())
	entry := append([]byte{2, byte(len(b) >> 8), byte(len(b))}, b...)
	for name, c := range map[string]struct {
		content string // of the file
		log     string
		bad     bool
	}{
		"no header":  {"text", "error=damaged", true},
		"empty":      {"", "error=damaged", true},
		"cut":        {namesHeader + string(entry[:50]), "error=damaged", true},
		"too large":  {namesHeader + strings.Repeat("x", names.MaxStore+1), `error="too large"`, true},
		"directory":  {"", `error="not a regular file"`, true},
		"named pipe": {"", `error="not a regular file"`, true},
		"link":       {namesHeader, `error="not a regular file"`, true},
		"unreadable": {namesHeader + "\x09\x00\x01\x00", "count=1", false},
	} {
		directory := t.TempDir()
		path := filepath.Join(directory, "names")
		if name == "directory" {
			os.Mkdir(path, 0o700)
		} else if name == "named pipe" {
			makePipe(t, path)
		} else if name == "link" {
			os.WriteFile(path+".target", []byte(c.content), 0o600)
			os.Symlink(path+".target", path)
		} else if err := os.WriteFile(path, []byte(c.content), 0o600); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(path+".new", []byte("from a crash"), 0o600)
		f := newServiceFixture(t, a, directory)
		f.present = []cert.Certificate{own}
		f.load()
		if text := f.log.take(); !strings.Contains(text, c.log) || !strings.Contains(text, "file="+path) || strings.Count(text, "\n") != 1 {
			t.Errorf("%s: log %q", name, text)
		}
		f.update()
		f.save()
		if got := string(must[[]byte](t)(os.ReadFile(path))); got != namesHeader+string(entry) {
			t.Errorf("%s: new file %q", name, got)
		}
		if _, err := os.Stat(path + ".bad"); (err == nil) != c.bad {
			t.Errorf("%s: names.bad: %v", name, err)
		}
		if _, err := os.Stat(path + ".new"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: names.new: %v", name, err)
		}
	}
}

func TestNamesNotWritable(t *testing.T) {
	a := newAuthority(t)
	parent := t.TempDir()
	directory := filepath.Join(parent, "later")
	f := newServiceFixture(t, a, directory)
	f.present = []cert.Certificate{a.member("lighthouse", "10.20.30.1", -1, 10)}
	f.load()
	f.update()
	f.log.take()
	for range 3 {
		f.save()
	}
	f.wantLog("missing directory", `"The names cannot be stored" file=`+filepath.Join(directory, "names")+` error="no such file or directory"`)
	if f.file.stored.Load() || f.names() != "lighthouse" {
		t.Error("stored, or no list")
	}
	os.Mkdir(directory, 0o700)
	f.save()
	f.wantLog("works again")
	if _, _, err := ReadNames(filepath.Join(directory, "names")); err != nil || !f.file.stored.Load() {
		t.Error("not stored", err)
	}
	// The next problem is a new one.
	os.RemoveAll(directory)
	f.present = append(f.present, a.member("nas", "10.20.30.5", -1, 10))
	f.update()
	f.log.take()
	f.save()
	f.wantLog("missing again", `"The names cannot be stored"`)

	// Without a directory there is nothing to do.
	f = newServiceFixture(t, a, "")
	f.present = []cert.Certificate{a.member("lighthouse", "10.20.30.1", -1, 10)}
	f.load()
	f.update()
	f.save()
	f.wantLog("no directory", `"Names are handed out" hosts=1 file=""`)
	if f.file.stored.Load() {
		t.Error("stored without a directory")
	}
}

// TestTooManyNames: each certificate that does not fit is reported once.
func TestTooManyNames(t *testing.T) {
	a := newAuthority(t)
	f := newServiceFixture(t, a, "")
	f.networks = []netip.Prefix{netip.MustParsePrefix("10.20.0.1/16")}
	for i := range 40 {
		_, key := a.sign("x", "10.20.0.1/16", 0, 1)
		tbs := cert.TBSCertificate{
			Version: cert.Version2, Name: fmt.Sprintf("n%d", i), PublicKey: key, Groups: []string{strings.Repeat("g", 3800)},
			Networks: []netip.Prefix{netip.MustParsePrefix(fmt.Sprintf("10.20.1.%d/16", i+1))}, NotBefore: a.crt.NotBefore(), NotAfter: a.crt.NotAfter(),
		}
		f.present = append(f.present, must[cert.Certificate](t)(tbs.Sign(a.crt, cert.Curve_CURVE25519, a.key)))
	}
	f.load()
	f.update()
	f.update()
	const text = "A certificate does not fit into the list of names"
	in := f.nameService.present.Load().list.Len()
	if out := strings.Count(f.log.take(), text); out == 0 || in+out != 40 {
		t.Errorf("%d in the list, %d in the log", in, out)
	}
}

func TestNamesPanic(t *testing.T) {
	f := newServiceFixture(t, newAuthority(t), "")
	f.load()
	f.update()
	f.log.take()
	f.settings = func() *names.Settings { panic("intended") }
	n := &Node{log: f.nameService.log, service: f.nameService}
	for range 2 {
		if n.handle(nil, nil, make([]byte, 100)) != nil {
			t.Error("answered")
		}
	}
	f.wantLog("handler", `"A message about names cannot be handled" error=intended`)
	if f.guard(f.update) {
		t.Error("the panic was not noticed")
	}
	f.wantLog("update", `"Names are no longer renewed" error=intended`)
	f.settings = names.Default
	if !f.guard(f.update) {
		t.Error("the lock was not released")
	}
}

func TestPrintNames(t *testing.T) {
	expires := time.Date(2027, 12, 1, 0, 0, 0, 0, time.UTC)
	addr := func(text string) []netip.Addr { return []netip.Addr{netip.MustParseAddr(text)} }
	entries := []names.Entry{
		{Names: []string{"printer.bok"}, Addrs: append(addr("192.0.2.10"), addr("2001:db8::10")...)},
		{Names: []string{"nas.bok"}, Certificate: "nas.bok", Fingerprint: "11", Groups: []string{"phones", "a\n"}, Addrs: addr("10.20.30.5"), Expires: expires},
		{Certificate: "desk.lab\x1b[2J", Fingerprint: "22", Addrs: addr("10.20.30.8"), Expires: expires, Problem: "dots"},
		{Certificate: "far", Fingerprint: "33", Expires: expires, Problem: "address"},
	}
	const head = `printer.bok  192.0.2.10, 2001:db8::10  fixed
nas.bok  10.20.30.5  until 2027-12-01T00:00:00Z
-  10.20.30.8  until 2027-12-01T00:00:00Z  problem: dots  "desk.lab\x1b[2J"  22
-  -  until 2027-12-01T00:00:00Z  problem: address  "far"  33
`
	cam := func(name, fingerprint, problem string, since int) names.Entry {
		return names.Entry{
			Certificate: name, Fingerprint: fingerprint, Addrs: addr("10.20.30.9"), Begins: expires.AddDate(0, 0, -since), Expires: expires,
			Problem: problem, Answered: "cam.bok", Ambiguous: true,
		}
	}
	key := names.Entry{Certificate: "-----BEGIN PRIVATE KEY", Fingerprint: "77", Addrs: addr("10.20.30.10"), Expires: expires, Problem: "characters"}
	mixed := []names.Entry{cam("CAM.bok", "44", "ambiguous", 20), key, entries[2], cam("cam", "45", "ambiguous", 10), cam("cam.bok", "46", "expired", 30), entries[1]}
	const advice = "Ambiguous names:\n" +
		"- If a host got a new address, put the fingerprint of its old certificate into pki.blocklist on every lighthouse.\n" +
		"- If two hosts have the same name, sign a new certificate with another name for one of them, install it, and then block its old one in the same way.\n"
	for want, s := range map[string]namesStatus{
		"list: 3 certificates, 600 bytes, stored in /x/names\n" + head:   {number: 3, size: 600, file: "/x/names", entries: entries},
		"list: 0 certificates, 0 bytes, not stored\n":                    {},
		"names: switched off\n":                                          {reason: "switched off"},
		"names: not renewed any more because of an error, see the log\n": {reason: failedText, failed: true},
		"list: 1 certificates, 5 bytes, not stored\n" +
			"names: not renewed any more because of an error, see the log\n" +
			"nas.bok  10.20.30.5  until 2027-12-01T00:00:00Z\n": {number: 1, size: 5, failed: true, entries: entries[1:2]},
		"list: 6 certificates, 5 bytes, not stored\n" +
			"nas.bok  10.20.30.5  until 2027-12-01T00:00:00Z\n" +
			"-  10.20.30.9  since 2027-11-21T00:00:00Z  until 2027-12-01T00:00:00Z  problem: ambiguous  name: cam.bok  \"cam\"  45\n" +
			"-  10.20.30.9  since 2027-11-11T00:00:00Z  until 2027-12-01T00:00:00Z  problem: ambiguous  name: cam.bok  \"CAM.bok\"  44\n" +
			"-  10.20.30.9  since 2027-11-01T00:00:00Z  until 2027-12-01T00:00:00Z  problem: expired  name: cam.bok  \"cam.bok\"  46\n" +
			"-  10.20.30.10  until 2027-12-01T00:00:00Z  problem: characters  \"(private key hidden)  77\n" +
			"-  10.20.30.8  until 2027-12-01T00:00:00Z  problem: dots  \"desk.lab\\x1b[2J\"  22\n" + advice: {number: 6, size: 5, entries: mixed},
	} {
		var b strings.Builder
		if err := printNames(s, &b); err != nil || b.String() != want {
			t.Errorf("%s\nwant\n%s", b.String(), want)
		}
	}

	text := string(must[[]byte](t)(json.Marshal(NameEntries(entries[:3], func(e names.Entry) bool { return e.Fingerprint == "11" }))))
	want := `[{"names":["printer.bok"],"certificate":null,"fingerprint":null,"groups":null,"groups_cut":null,"addrs":["192.0.2.10","2001:db8::10"],"expires":null,"problem":null,"connected":null},` +
		`{"names":["nas.bok"],"certificate":"nas.bok","fingerprint":"11","groups":["phones","a�"],"groups_cut":true,"addrs":["10.20.30.5"],"expires":"2027-12-01T00:00:00Z","problem":null,"connected":true},` +
		`{"names":[],"certificate":"desk.lab\u001b[2J","fingerprint":"22","groups":[],"groups_cut":false,"addrs":["10.20.30.8"],"expires":"2027-12-01T00:00:00Z","problem":"dots","connected":false}]`
	if text != want {
		t.Errorf("%s\nwant\n%s", text, want)
	}
	if text := string(must[[]byte](t)(json.Marshal(namesStatus{Hosts: NameEntries(nil, nil)}))); text != `{"hosts":[]}` {
		t.Error(text)
	}
}

// meshNode is a node of a network with a CA in common.
type meshNode struct {
	*fixture
	*Node
	set      *names.Settings
	setErr   error
	settings string // without pki
}

func newMeshNode(t *testing.T, a *authority, key *codec.Key, name, address, settings string) *meshNode {
	t.Helper()
	f := newFixture(t, "")
	crt, private := a.sign(name, address+"/24", -1, 10)
	base := must[overlay.Device](t)(overlay.NewUserDevice(crt.Networks()))
	f.device = &device{Device: base}
	f.pki = fmt.Sprintf("pki: {ca: %q, cert: %q, key: %q", must[[]byte](t)(a.crt.MarshalPEM()), must[[]byte](t)(crt.MarshalPEM()),
		cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, private))
	m := &meshNode{fixture: f, set: names.Default(), settings: settings}
	f.options.Load = func(*config.C) (*transport.Settings, error) {
		return &transport.Settings{Keys: []*codec.Key{key}, MaxDatagram: 1232}, nil
	}
	f.options.LoadNames = func(*config.C) (*names.Settings, error) { return m.set, m.setErr }
	if err := f.options.Config.LoadString(m.text("")); err != nil {
		t.Fatal(err)
	}
	return m
}

func (m *meshNode) text(blocked string) string {
	return m.pki + ", blocklist: [" + blocked + "]}\nfirewall: {outbound: [], inbound: []}\n" + m.settings
}

func (m *meshNode) reload(blocked string) (failed bool) {
	return m.fixture.options.Config.ReloadConfigString(m.text(blocked)).Failed
}

// status runs the command.
func (m *meshNode) status() namesStatus { return m.Node.namesStatus() }

// TestNamesInTunnel asks a lighthouse without any rule in its firewall through a real tunnel.
func TestNamesInTunnel(t *testing.T) {
	a := newAuthority(t)
	var secret [codec.KeyLen]byte
	rand.Read(secret[:])
	key := must[*codec.Key](t)(codec.Derive(secret))
	port := freePort(t)
	listen := fmt.Sprintf("listen: {host: 127.0.0.1, port: %d}\n", port)
	lighthouse := newMeshNode(t, a, key, "lighthouse.bok", "10.20.30.1", listen+"lighthouse: {am_lighthouse: true}\n")
	lighthouse.fixture.options.StateDir = t.TempDir()
	lighthouse.Node = lighthouse.fixture.start()
	phone := newMeshNode(t, a, key, "phone", "10.20.30.7", "listen: {host: 127.0.0.1, port: 0}\nlighthouse: {hosts: [10.20.30.1], interval: 1}\n"+
		fmt.Sprintf("static_host_map: {10.20.30.1: ['127.0.0.1:%d']}\n", port))
	phone.Node = phone.fixture.start()
	if s := phone.status(); s.reason != "this node is no lighthouse" {
		t.Errorf("%+v", s)
	}
	if s := lighthouse.status(); s.number != 1 || len(s.Hosts) != 1 || s.Hosts[0].Names[0] != "lighthouse.bok" || !*s.Hosts[0].Connected {
		t.Errorf("%+v", s)
	}

	replies := make(chan []byte, 100)
	phone.Control().SetBokHandler(func(_ *cert.CachedCertificate, from []netip.Addr, message []byte) []byte {
		if len(from) == 1 && from[0] == netip.MustParseAddr("10.20.30.1") {
			replies <- bytes.Clone(message)
		}
		return nil
	})
	request := make([]byte, 1100)
	request[0], request[1] = 1, 1
	number := byte(0)
	// ask returns nil if there is no answer.
	ask := func(attempts int) []byte {
		t.Helper()
		for range attempts {
			number++
			request[9] = number
			phone.Control().SendBok(netip.MustParseAddr("10.20.30.1"), request)
			for late := time.After(200 * time.Millisecond); late != nil; {
				select {
				case r := <-replies:
					if r[9] == number {
						return r
					}
				case <-late:
					late = nil
				}
			}
		}
		return nil
	}
	count := func(reply []byte) int {
		if reply == nil {
			return -1
		}
		l, _, err := names.ParseList(reply[50:])
		if err != nil {
			t.Fatal(err)
		}
		return l.Len()
	}
	if got := count(ask(50)); got != 1 {
		t.Fatalf("%d certificates", got)
	}

	// After a reload, the certificate of the phone is there at once.
	lighthouse.set = &names.Settings{Enabled: true, Zone: "lab"}
	if lighthouse.reload("") {
		t.Error("the reload failed")
	}
	if text := lighthouse.fixture.log.take(); !strings.Contains(text, "bok_names.zone: names in lab are never looked up on the Internet") {
		t.Errorf("no warning: %s", text)
	}
	if got := count(ask(5)); got != 2 {
		t.Errorf("%d certificates", got)
	}
	s := lighthouse.status()
	if s.number != 2 || len(s.Hosts) != 2 || s.Hosts[0].Names[0] != "phone.lab" || !*s.Hosts[0].Connected || *s.Hosts[1].Problem != "dots" {
		t.Errorf("%+v", s)
	}

	// An invalid section changes nothing.
	lighthouse.setErr = errors.New("intended")
	if !lighthouse.reload("") {
		t.Error("the reload did not fail")
	}
	if text := lighthouse.fixture.log.take(); !strings.Contains(text, `level=ERROR msg="The bok_names section cannot be used, the previous settings stay active" subsystem=bok error=intended`) {
		t.Errorf("log: %s", text)
	}
	if s := lighthouse.status(); s.Hosts[0].Names[0] != "phone.lab" {
		t.Errorf("%+v", s)
	}
	lighthouse.setErr = nil

	lighthouse.set = &names.Settings{Zone: "bok"}
	lighthouse.reload("")
	if ask(3) != nil {
		t.Error("answered although it is switched off")
	}
	if s := lighthouse.status(); s.reason != "switched off" || s.Hosts == nil {
		t.Errorf("%+v", s)
	}
	// Valid names count although the section bok cannot be used.
	load := lighthouse.fixture.options.Load
	lighthouse.Node.options.Load = func(*config.C) (*transport.Settings, error) { return nil, errors.New("intended") }
	lighthouse.set = &names.Settings{Enabled: true, Zone: "lab"}
	if !lighthouse.reload("") || lighthouse.status().Hosts[0].Names[0] != "phone.lab" {
		t.Error("the names do not count, or the reload did not fail")
	}
	lighthouse.Node.options.Load = load

	lighthouse.set = names.Default()
	lighthouse.reload(*s.Hosts[1].Fingerprint) // its own certificate
	if got := count(ask(5)); got != 1 {
		t.Errorf("%d certificates after the block", got)
	}

	// A name like the beginning of a key must not hide the rest of the output.
	service := lighthouse.service
	service.mu.Lock()
	service.store.Add(a.member("-----BEGIN PRIVATE KEY", "10.20.30.77", -1, 5), service.pool())
	service.dirty = true
	service.mu.Unlock()
	service.update()
	if s := lighthouse.status(); !slices.ContainsFunc(s.Hosts, func(e NameEntry) bool { return e.Certificate != nil && *e.Certificate == "(private key hidden)" }) {
		t.Errorf("%+v", s.entries)
	}

	// What was collected last is stored before the node ends.
	directory := lighthouse.fixture.options.StateDir
	if s := lighthouse.status(); s.file != filepath.Join(directory, "names") {
		t.Errorf("file %q", s.file)
	}
	lighthouse.Node.Control().Stop()
	lighthouse.Node.Control().Wait()
	lighthouse.Finish()
	if store, _, err := ReadNames(filepath.Join(directory, "names")); err != nil || len(store.Certificates()) != 3 {
		t.Errorf("after the end: %v", err)
	}

	// The file is as it should be only if the last attempt has worked.
	os.Rename(directory, directory+"-away")
	service.dirty = true
	service.save()
	if service.file.stored.Load() || !service.dirty {
		t.Error("stored in spite of an error")
	}
	os.Rename(directory+"-away", directory)
}

// TestFirstCollectionFails: the node starts, but nothing is collected or handed out any more.
func TestFirstCollectionFails(t *testing.T) {
	f := newFixture(t, fmt.Sprintf("listen: {host: 127.0.0.1, port: %d}\nlighthouse: {am_lighthouse: true}", freePort(t)))
	f.options.LoadNames = func(*config.C) (*names.Settings, error) { return names.Default(), nil }
	n := must[*Node](t)(New(f.options))
	if err := n.Create(false); err != nil {
		t.Fatal(err)
	}
	defer f.stop(n)
	n.service.now = func() time.Time { panic("intended") }
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	n.service.now = time.Now // run would work again
	select {
	case <-n.service.ended:
	default:
		t.Error("the collection goes on")
	}
	n.Finish()
	if s := n.namesStatus(); s.reason != failedText || !s.failed || !strings.Contains(f.log.take(), `msg="Names are no longer renewed"`) {
		t.Errorf("%+v", s)
	}
}

// TestLighthouseAndPhone is a node that is a lighthouse and a phone at the same time.
func TestLighthouseAndPhone(t *testing.T) {
	a := newAuthority(t)
	var secret [codec.KeyLen]byte
	rand.Read(secret[:])
	key := must[*codec.Key](t)(codec.Derive(secret))
	m := newMeshNode(t, a, key, "both", "10.20.30.1", fmt.Sprintf("listen: {host: 127.0.0.1, port: %d}\nlighthouse: {am_lighthouse: true}\n", freePort(t)))
	m.fixture.options.Fetch = true
	m.Node = m.fixture.start()
	request := make([]byte, 1100)
	request[0], request[1] = 1, 1
	if reply := m.handle(nil, []netip.Addr{two}, request); !names.IsReply(reply) {
		t.Errorf("%x", reply)
	}

	// Requests must fit into the datagrams that are allowed after a reload.
	if got := m.fetcher.requestLen(); got != 1100 {
		t.Errorf("requests of %d bytes", got)
	}
	m.Node.options.Load = func(*config.C) (*transport.Settings, error) {
		return &transport.Settings{Keys: []*codec.Key{key}, MaxDatagram: 700}, nil
	}
	if m.reload("") {
		t.Fatal("the reload failed")
	}
	if got := m.fetcher.requestLen(); got != 700-116 {
		t.Errorf("requests of %d bytes after a reload", got)
	}

	// The setting counts before the table is gone.
	if m.Names() == nil {
		t.Fatal("no table")
	}
	m.names.Store(&names.Settings{Zone: "bok"})
	if m.fetcher.table.Load() == nil || m.Names() != nil {
		t.Error("the names are not switched off at once")
	}
}

func TestAskedLighthouses(t *testing.T) {
	c := config.NewC(slog.New(slog.DiscardHandler))
	hosts := []any{"10.20.30.7", "10.20.30.1", "nonsense", "10.20.30.1", "::ffff:10.20.30.1"}
	want := []netip.Addr{one}
	for i := range 20 {
		addr := netip.AddrFrom4([4]byte{10, 20, 30, byte(100 + i)})
		if hosts = append(hosts, addr.String()); i < 15 {
			want = append(want, addr)
		}
	}
	c.Settings = map[string]any{"lighthouse": map[string]any{"hosts": hosts}}
	if got := AskedLighthouses(c, []netip.Prefix{netip.MustParsePrefix("10.20.30.7/24")}); !slices.Equal(got, want) {
		t.Errorf("%v\nwant %v", got, want)
	}
}

func TestConnectedTo(t *testing.T) {
	addrs := func(texts ...string) (all []netip.Addr) {
		for _, text := range texts {
			all = append(all, netip.MustParseAddr(text))
		}
		return all
	}
	connected := connectedTo([]nebula.ControlHostInfo{{VpnAddrs: addrs("10.20.30.5", "2001:db8:1::5")}}, "own")
	for name, c := range map[string]struct {
		e    names.Entry
		want bool
	}{
		"first address":            {names.Entry{Every: addrs("10.20.30.5")}, true},
		"second address":           {names.Entry{Every: addrs("10.20.30.9", "2001:db8:1::5")}, true},
		"outside of the networks":  {names.Entry{Addrs: addrs("10.20.30.9"), Every: addrs("10.20.30.9", "10.20.30.5")}, true},
		"another one":              {names.Entry{Every: addrs("10.20.30.6")}, false},
		"the node itself":          {names.Entry{Fingerprint: "own"}, true},
		"a fixed name, no address": {names.Entry{}, false},
	} {
		if connected(c.e) != c.want {
			t.Errorf("%s: %v", name, !c.want)
		}
	}
	if connectedTo(nil, "")(names.Entry{}) {
		t.Error("connected without a certificate")
	}
}

// TestAmbiguousLog: the log names all certificates, also expired ones, and again if they change or
// if only the time does.
func TestAmbiguousLog(t *testing.T) {
	a := newAuthority(t)
	f := newServiceFixture(t, a, "")
	print := func(c cert.Certificate) string { return must[string](t)(c.Fingerprint()) }
	expired, present, later := a.member("nas", "10.20.30.5", -50, -10), a.member("nas.bok", "10.20.30.6", -20, 50), a.member("NAS", "10.20.30.7", 5, 50)
	f.present = []cert.Certificate{expired, present, later}
	f.load()
	const text = `"Two certificates have the same name, it is not answered" name=nas.bok fingerprints="[`
	f.update()
	f.wantLog("expired", `"Names are handed out" hosts=3`, text+print(present)+" "+print(expired)+`]"`)
	f.update()
	if f.wantLog("no change"); !f.compare.Equal(later.NotBefore().Add(-2 * time.Minute)) {
		t.Errorf("compared again at %v", f.compare)
	}
	compared := f.compared
	f.clock = f.clock.Add(10 * time.Second)
	if f.update(); f.compared != compared {
		t.Error("compared without a reason")
	}
	f.clock = f.clock.Add(6 * day) // the list stays the same
	f.update()
	f.wantLog("later", text+print(later)+" "+print(present)+" "+print(expired)+`]"`)
	f.clock = f.clock.Add(-6 * day)
	f.update()
	f.wantLog("clock set back", text+print(present)+" "+print(expired)+`]"`)
}

// TestNoNames: without LoadNames, as in the library, a lighthouse has no service.
func TestNoNames(t *testing.T) {
	f := newFixture(t, fmt.Sprintf("listen: {host: 127.0.0.1, port: %d}\nlighthouse: {am_lighthouse: true}", freePort(t)))
	f.options.StateDir = t.TempDir()
	n := f.start()
	if n.service != nil || slices.ContainsFunc(must[[]os.DirEntry](t)(os.ReadDir(f.options.StateDir)), func(os.DirEntry) bool { return true }) {
		t.Error("the service runs")
	}
	f = newFixture(t, "")
	f.options.LoadNames = func(*config.C) (*names.Settings, error) { return nil, errors.New("intended") }
	if _, err := New(f.options); err == nil || err.Error() != "intended" {
		t.Error(err)
	}
	// It comes before the values of Nebula.
	f.options.Config.Settings = with(f.options.Config.Settings, values{"lighthouse.interval": -1})
	if err := CheckValues(f.options.Config); err == nil {
		t.Fatal("no other error")
	}
	if _, err := New(f.options); err == nil || err.Error() != "intended" {
		t.Error(err)
	}
}
