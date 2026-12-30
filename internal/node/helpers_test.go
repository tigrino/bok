package node

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/overlay"
	"github.com/tigrino/bok/internal/codec"
	"github.com/tigrino/bok/internal/transport"
)

// logBuffer collects log lines.
type logBuffer struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

// take returns the text since the last call.
func (l *logBuffer) take() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	text := l.text.String()
	l.text.Reset()
	return text
}

// device is Nebula's device without a tun interface that also counts how often it is
// closed. The one for tun.disabled has a race when it stops.
type device struct {
	overlay.Device
	mu     sync.Mutex
	closed int
}

func (d *device) Close() error {
	d.mu.Lock()
	d.closed++
	d.mu.Unlock()
	return d.Device.Close()
}

func (d *device) closeCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closed
}

// fixture has the parts of a node for a test.
type fixture struct {
	t       *testing.T
	pki     string
	log     logBuffer
	device  *device
	calls   []string // of Load and Prepare
	options Options
}

// newFixture returns options for a node with a configuration that needs no privileges.
// extra is added to it.
func newFixture(t *testing.T, extra string) *fixture {
	t.Helper()
	f := &fixture{t: t, pki: newPKI(t)}
	base, err := overlay.NewUserDevice([]netip.Prefix{netip.MustParsePrefix("10.20.30.1/24")})
	if err != nil {
		t.Fatal(err)
	}
	f.device = &device{Device: base}

	var secret [codec.KeyLen]byte
	rand.Read(secret[:])
	key, err := codec.Derive(secret)
	if err != nil {
		t.Fatal(err)
	}
	settings := &transport.Settings{
		Keys: []*codec.Key{key}, MaxDatagram: 1232, PaddingMax: 512,
		Junk: transport.Junk{CountMin: 2, CountMax: 5, SizeMin: 64, SizeMax: 512},
	}
	l := logging.NewLogger(&f.log)
	f.options = Options{
		Config:  config.NewC(l),
		Log:     l,
		Metrics: metrics.NewRegistry(),
		Version: Version("test"),
		Device: func(*config.C, *slog.Logger, []netip.Prefix, int) (overlay.Device, error) {
			return f.device, nil
		},
		Load: func(*config.C) (*transport.Settings, error) {
			f.calls = append(f.calls, "load")
			return settings, nil
		},
		Prepare: func(*config.C) { f.calls = append(f.calls, "prepare") },
	}
	if err := f.options.Config.LoadString(f.config(extra)); err != nil {
		t.Fatal(err)
	}
	return f
}

// config returns a whole configuration. extra must not repeat a section.
func (f *fixture) config(extra string) string {
	return f.pki + "firewall: {outbound: [{port: any, proto: any, host: any}], inbound: []}\n" + extra + "\n"
}

func newPKI(t *testing.T) string {
	t.Helper()
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	details := cert.TBSCertificate{
		Version: cert.Version2, Curve: cert.Curve_CURVE25519, Name: "example-ca", IsCA: true, PublicKey: caPublic,
		NotBefore: time.Now().Add(-time.Hour).Truncate(time.Second),
		NotAfter:  time.Now().Add(time.Hour).Truncate(time.Second),
	}
	ca, err := details.Sign(nil, details.Curve, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	details.Name, details.IsCA, details.PublicKey = "node", false, private.PublicKey().Bytes()
	details.Networks = []netip.Prefix{netip.MustParsePrefix("10.20.30.1/24")}
	own, err := details.Sign(ca, details.Curve, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := ca.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	ownPEM, err := own.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("pki: {ca: %q, cert: %q, key: %q}\n",
		caPEM, ownPEM, cert.MarshalPrivateKeyToPEM(details.Curve, private.Bytes()))
}

// start creates and starts a node that is stopped at the end of the test.
func (f *fixture) start() *Node {
	f.t.Helper()
	n, err := New(f.options)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := n.Create(false); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { f.stop(n) })
	if err := n.Start(); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// stop ends a node and checks that nothing is left open.
func (f *fixture) stop(n *Node) {
	f.t.Helper()
	done := make(chan error, 1)
	go func() {
		n.Control().Stop()
		done <- n.Control().Wait()
	}()
	select {
	case err := <-done:
		if err != nil {
			f.t.Errorf("the node ended with an error: %v", err)
		}
	case <-time.After(20 * time.Second):
		f.t.Fatal("the node does not stop")
	}
	if count := f.device.closeCount(); count != 1 {
		f.t.Errorf("the device was closed %d times", count)
	}
}

// freePort returns a UDP port that was free a moment ago.
func freePort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

// wantFreePort checks that no socket uses the port any more.
func wantFreePort(t *testing.T, port int) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Errorf("a socket was not closed: %v", err)
		return
	}
	conn.Close()
}
