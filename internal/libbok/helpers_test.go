//go:build linux

package libbok

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/overlay/tio"
	"github.com/slackhq/nebula/routing"
	"golang.org/x/sys/unix"

	"github.com/tigrino/bok/internal/codec"
)

// patience is how long a test waits for something that must happen.
const patience = 30 * time.Second

// authority is a CA that lives as long as the test.
type authority struct {
	crt cert.Certificate
	key []byte
	pem string
}

// identity is what a node gets from its CA.
type identity struct{ ca, cert, key string }

func (i identity) pki() string {
	return toJSON(map[string]string{"ca": i.ca, "cert": i.cert, "key": i.key})
}

const (
	hour = time.Hour
	year = 365 * 24 * time.Hour
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newAuthority(t testing.TB, from, to time.Duration) *authority {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	now := time.Now()
	tbs := cert.TBSCertificate{
		Version: cert.Version2, Name: "test-ca", IsCA: true, Curve: cert.Curve_CURVE25519,
		NotBefore: now.Add(from), NotAfter: now.Add(to), PublicKey: public,
	}
	crt, err := tbs.Sign(nil, cert.Curve_CURVE25519, private)
	must(t, err)
	text, err := crt.MarshalPEM()
	must(t, err)
	return &authority{crt, private, string(text)}
}

// request describes a certificate. The zero value of a field means something that works.
type request struct {
	version  cert.Version
	name     string
	network  string // several are separated by spaces
	from, to time.Duration
	keys     *nodeKeys
	groups   []string
}

type nodeKeys struct{ public, private []byte }

func newNodeKeys(t testing.TB) *nodeKeys {
	t.Helper()
	var texts struct{ Private_key, Public_key string }
	must(t, json.Unmarshal([]byte(new(Library).GenerateNodeKeys()), &texts))
	private, _, _, err := cert.UnmarshalPrivateKeyFromPEM([]byte(texts.Private_key))
	must(t, err)
	public, _, _, err := cert.UnmarshalPublicKeyFromPEM([]byte(texts.Public_key))
	must(t, err)
	return &nodeKeys{public, private}
}

func (a *authority) sign(t testing.TB, r request) identity {
	t.Helper()
	if r.version == 0 {
		r.version = cert.Version2
	}
	if r.name == "" {
		r.name = "phone"
	}
	if r.network == "" {
		r.network = "10.20.30.7/24"
	}
	if r.from == 0 {
		r.from = -hour / 2
	}
	if r.to == 0 {
		r.to = hour
	}
	if r.keys == nil {
		r.keys = newNodeKeys(t)
	}
	var networks []netip.Prefix
	for _, network := range strings.Fields(r.network) {
		networks = append(networks, netip.MustParsePrefix(network))
	}
	now := time.Now()
	tbs := cert.TBSCertificate{
		Version: r.version, Name: r.name, Curve: cert.Curve_CURVE25519,
		Networks:  networks,
		Groups:    r.groups,
		NotBefore: now.Add(r.from), NotAfter: now.Add(r.to), PublicKey: r.keys.public,
	}
	crt, err := tbs.Sign(a.crt, cert.Curve_CURVE25519, a.key)
	must(t, err)
	text, err := crt.MarshalPEM()
	must(t, err)
	return identity{a.pem, string(text), string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, r.keys.private))}
}

func newIdentity(t testing.TB) identity {
	t.Helper()
	return newAuthority(t, -hour, year).sign(t, request{})
}

func newNetworkKey() string { return new(Library).GenerateNetworkKey() }

func fingerprint(t testing.TB, key string) string {
	t.Helper()
	secret, err := codec.DecodeKey(key)
	must(t, err)
	k, err := codec.Derive(secret)
	must(t, err)
	return k.Fingerprint()
}

// base is a configuration that works. Each section in it can be replaced by name.
var base = map[string]string{
	"listen":   `{host: 127.0.0.1, port: 0}`,
	"firewall": `{outbound: [{port: any, proto: any, host: any}], inbound: [{proto: any, port: any, host: any}]}`,
	"bok":      `{}`,
}

// text returns base with other or additional sections. An empty value removes a section.
func text(sections map[string]string) string {
	all := make(map[string]string)
	for name, value := range base {
		all[name] = value
	}
	for name, value := range sections {
		all[name] = value
	}
	var lines []string
	for name, value := range all {
		if value != "" {
			lines = append(lines, name+": "+value+"\n")
		}
	}
	slices.Sort(lines)
	return strings.Join(lines, "")
}

func with(name, value string) string { return text(map[string]string{name: value}) }

// freePort returns a UDP port that nobody uses. A lighthouse needs a fixed one.
func freePort(t testing.TB) int {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(t, err)
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// testDevice replaces the tun device by a socket, for which no privileges are needed.
type testDevice struct {
	*os.File
	networks []netip.Prefix
	hooks    hooks
}

func (d *testDevice) Close() error {
	return errors.Join(d.hooks.close(), d.File.Close())
}

func (d *testDevice) Activate() error                       { return d.hooks.activate() }
func (d *testDevice) Networks() []netip.Prefix              { return d.networks }
func (d *testDevice) Name() string                          { return "test" }
func (d *testDevice) RoutesFor(netip.Addr) routing.Gateways { return nil }
func (d *testDevice) Queues(int) ([]tio.Queue, error) {
	return []tio.Queue{tio.NewSingleQueueNoClose(d.File, 65535)}, nil
}

// hooks run inside the start of a node.
type hooks struct {
	create   func() error // in the device factory, which closes the descriptor after an error
	activate func() error // in Control.Start
	close    func() error // when Nebula closes the device
}

func nothing() error { return nil }

func newLibrary(h hooks) *Library {
	if h.create == nil {
		h.create = nothing
	}
	if h.activate == nil {
		h.activate = nothing
	}
	if h.close == nil {
		h.close = nothing
	}
	return &Library{
		BokVersion: "0.0.1",
		newDevice: func(fd *int) overlay.DeviceFactory {
			return func(_ *config.C, _ *slog.Logger, networks []netip.Prefix, _ int) (overlay.Device, error) {
				d := &testDevice{os.NewFile(uintptr(*fd), "test"), networks, h}
				if err := h.create(); err != nil {
					d.Close()
					return nil, err
				}
				return d, nil
			}
		},
	}
}

// lastTun is the number of the last tun descriptor. Each one gets a number that nothing else
// uses. Low numbers would not do, because Nebula opens sockets for a short time, also just
// after its end, and one of them could get the number that a test looks at.
var lastTun atomic.Int64

// newTun returns a descriptor for Start and the other end. The node ends by itself when
// the other end is closed.
func newTun(t testing.TB) (fd int, other *os.File) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	must(t, err)
	defer unix.Close(fds[0])
	other = os.NewFile(uintptr(fds[1]), "other end")
	fd = 300 + int(lastTun.Add(1)%700)
	must(t, unix.Dup3(fds[0], fd, unix.O_CLOEXEC))
	return fd, other
}

// testNode is a Library with everything that a start needs.
type testNode struct {
	*Library
	t      testing.TB
	id     identity
	key    string
	config string
	log    *os.File
	other  *os.File
	fd     int // the number of the last tun descriptor
}

func newTestNode(t testing.TB, h hooks) *testNode {
	t.Helper()
	n := &testNode{Library: newLibrary(h), t: t, id: newIdentity(t), key: newNetworkKey(), config: text(nil)}
	var err error
	n.log, err = os.OpenFile(filepath.Join(t.TempDir(), "log"), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	must(t, err)
	t.Cleanup(func() {
		n.Stop()
		n.log.Close()
	})
	return n
}

func (n *testNode) start() string {
	n.t.Helper()
	n.fd, n.other = newTun(n.t)
	n.t.Cleanup(func() { n.other.Close() })
	return n.Start(n.config, n.key, n.id.pki(), n.fd, int(n.log.Fd()))
}

func (n *testNode) mustStart() {
	n.t.Helper()
	if err := n.start(); err != "" {
		n.t.Fatal(err)
	}
}

func (n *testNode) logText() string {
	n.t.Helper()
	b, err := os.ReadFile(n.log.Name())
	must(n.t, err)
	return string(b)
}

func (n *testNode) state() state {
	n.t.Helper()
	return n.status().State
}

// statusResult has the types that an app sees.
type statusResult struct {
	State           state
	Reason          *string
	RestartRequired bool `json:"restart_required"`
	LogDropped      int  `json:"log_dropped"`
	Bok             *struct {
		Version string
		Keys    []struct {
			Fingerprint string
			Sending     bool
		}
		Counters map[string]int
	}
	Peers []struct {
		Name       *string
		VPNAddrs   []string `json:"vpn_addrs"`
		Remote     *string
		Relays     []string
		Pending    bool
		Lighthouse bool
	}
}

func (n *testNode) status() statusResult {
	n.t.Helper()
	return parse[statusResult](n.t, n.Status())
}

func parse[T any](t testing.TB, text string) (v T) {
	t.Helper()
	if strings.Contains(text, "\n") {
		t.Errorf("more than one line: %s", text)
	}
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatalf("%v: %s", err, text)
	}
	return v
}

// await waits until a condition is true.
func await(t testing.TB, what string, condition func() bool) {
	t.Helper()
	for deadline := time.Now().Add(patience); !condition(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited in vain for: %s\n%s", what, stacks())
		}
	}
}

// within fails the test if f does not return.
func within(t testing.TB, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(patience):
		t.Fatalf("%s does not return\n%s", what, stacks())
	}
}

// settled returns the number of goroutines as soon as those of earlier nodes have ended.
func settled(t testing.TB) int {
	t.Helper()
	number, since := 0, time.Now()
	await(t, "a constant number of goroutines", func() bool {
		if now := runtime.NumGoroutine(); now != number {
			number, since = now, time.Now()
		}
		return time.Since(since) > 100*time.Millisecond
	})
	return number
}

func stacks() string {
	b := make([]byte, 1<<20)
	return string(b[:runtime.Stack(b, true)])
}

func isOpen(fd int) bool {
	_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	return err == nil
}

// occupy puts another file under the number of a descriptor that must be closed, and
// returns a function that checks that nobody has closed the number again.
func occupy(t testing.TB, fd int) (verify func()) {
	t.Helper()
	if isOpen(fd) {
		t.Fatalf("descriptor %d is still open: %s", fd, openFiles(t))
	}
	null, err := os.Open("/dev/null")
	must(t, err)
	defer null.Close()
	must(t, unix.Dup3(int(null.Fd()), fd, unix.O_CLOEXEC))
	return func() {
		t.Helper()
		// Finalizers close forgotten files.
		runtime.GC()
		runtime.GC()
		time.Sleep(time.Millisecond)
		if err := unix.Close(fd); err != nil {
			t.Errorf("descriptor %d was closed twice", fd)
		}
	}
}

// openFiles returns what the descriptors of the process lead to.
func openFiles(t testing.TB) []string {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	must(t, err)
	var files []string
	for _, e := range entries {
		if target, err := os.Readlink("/proc/self/fd/" + e.Name()); err == nil {
			files = append(files, fmt.Sprintf("%s -> %s", e.Name(), target))
		}
	}
	return files
}

func addr(t testing.TB, text string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(text)
	must(t, err)
	return a
}
