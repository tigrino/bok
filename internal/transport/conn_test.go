package transport

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/udp"

	"github.com/tigrino/bok/internal/codec"
)

func TestShutdownOnlyIfPresent(t *testing.T) {
	d, _, _, _ := newDeps(0)
	tr := New(testSettings([]*codec.Key{testKey(t, 0)}), d)

	plain := newTestSocket()
	w := tr.Wrap(plain)
	if _, ok := w.(interface{ Shutdown() error }); ok {
		t.Error("Shutdown is present, but the socket does not have it")
	}
	if got := w.(interface{ Unwrap() udp.Conn }).Unwrap(); got != udp.Conn(plain) {
		t.Errorf("Unwrap returns %v", got)
	}

	with := shutdownSocket{newTestSocket()}
	w = tr.Wrap(with)
	s, ok := w.(interface{ Shutdown() error })
	if !ok {
		t.Fatal("Shutdown is missing")
	}
	if err := s.Shutdown(); err == nil || err.Error() != "shutdown" {
		t.Errorf("Shutdown returns %v", err)
	}
	if !slices.Equal(with.calls, []string{"Shutdown"}) {
		t.Errorf("calls: %v", with.calls)
	}
	if got := w.(interface{ Unwrap() udp.Conn }).Unwrap(); got != udp.Conn(with) {
		t.Errorf("Unwrap returns %v", got)
	}
	// This is what the patched Nebula does with the sockets.
	if got := udp.Unwrap([]udp.Conn{w}); got[0] != udp.Conn(with) {
		t.Errorf("udp.Unwrap returns %v", got)
	}
}

func TestForwardedMethods(t *testing.T) {
	e := newEnv(t, testSettings([]*codec.Key{testKey(t, 0)}))
	if err := e.conn.Rebind(); err == nil || err.Error() != "rebind" {
		t.Errorf("Rebind: %v", err)
	}
	if a, err := e.conn.LocalAddr(); a != e.socket.local || err != nil {
		t.Errorf("LocalAddr: %v %v", a, err)
	}
	if !e.conn.IPv4Only() || !e.conn.SupportsMultipleReaders() {
		t.Error("IPv4Only or SupportsMultipleReaders is not forwarded")
	}
	e.conn.ReloadConfig(config.NewC(nil), nil)
	if err := e.conn.Close(); err == nil || err.Error() != "close" {
		t.Errorf("Close: %v", err)
	}
	if err := e.conn.ListenOut(nil, nil); err == nil || err.Error() != "listen" {
		t.Errorf("ListenOut: %v", err)
	}
	want := []string{"Rebind", "IPv4Only", "SupportsMultipleReaders", "ReloadConfig", "Close"}
	if !slices.Equal(e.socket.calls, want) {
		t.Errorf("calls: %v, want %v", e.socket.calls, want)
	}
}

func TestPortOfTheSocket(t *testing.T) {
	key := testKey(t, 0)
	noPort := netip.AddrPortFrom(ownRoutable.Addr(), 0)
	d, _, _, log := newDeps(0)
	tr := New(testSettings([]*codec.Key{key}, noPort), d)

	port := func() uint16 { return tr.Status().PublicAddrs[0].Addr.Port() }
	if port() != 0 {
		t.Errorf("port %d before the first socket", port())
	}
	// A reload before the first socket exists must not lose the later port.
	tr.Apply(testSettings([]*codec.Key{key}, noPort))
	tr.Wrap(newTestSocket())
	if port() != socketPort {
		t.Errorf("port %d after the first socket", port())
	}
	second := newTestSocket()
	second.local = netip.MustParseAddrPort("0.0.0.0:1")
	tr.Wrap(second)
	if port() != socketPort {
		t.Errorf("port %d after the second socket", port())
	}
	tr.Apply(testSettings([]*codec.Key{key}, noPort))
	if port() != socketPort {
		t.Errorf("port %d after a reload", port())
	}
	if log.String() != "" {
		t.Errorf("unexpected log: %s", log)
	}
}

// Without the port, an entry must match nothing. It must not switch the check off.
func TestUnknownPort(t *testing.T) {
	key := testKey(t, 0)
	d, clock, _, log := newDeps(0)
	e := &env{t: t, clock: clock, log: log, socket: newTestSocket(), nonces: newTestRandom()}
	e.socket.localErr = errors.New("no address")
	e.tr = New(testSettings([]*codec.Key{key}, netip.AddrPortFrom(ownRoutable.Addr(), 0)), d)
	e.conn = e.tr.Wrap(e.socket)
	e.listen()
	clock.advance(1e9)

	if !strings.Contains(log.String(), "level=ERROR") || !strings.Contains(log.String(), "no address") {
		t.Errorf("log: %s", log)
	}
	for _, to := range []netip.AddrPort{ownRoutable, netip.AddrPortFrom(ownRoutable.Addr(), 0)} {
		e.changes(map[string]int64{"bok.drop.destination": 1}, func() {
			e.socket.receive(peer, e.sealPacket(key, handshake1(), to))
		})
	}
	if len(e.got) != 0 {
		t.Error("a packet was passed on")
	}
}

func TestStatus(t *testing.T) {
	k1, k2 := testKey(t, 0), testKey(t, 1)
	mapped := netip.MustParseAddrPort("[64:ff9b::c01f:c40a]:0") // 192.31.196.10
	e := newEnv(t, testSettings([]*codec.Key{k1, k2}, mapped, ownPrivate))
	e.socket.receive(peer, e.sealPacket(k2, testPacket(), ownPrivate))
	s := e.tr.Status()
	if want := []KeyStatus{{k1.Fingerprint(), true, 0}, {k2.Fingerprint(), false, 1}}; !slices.Equal(s.Keys, want) {
		t.Errorf("keys %v, want %v", s.Keys, want)
	}
	if want := []AddrStatus{{ownRoutable, true}, {ownPrivate, false}}; !slices.Equal(s.PublicAddrs, want) {
		t.Errorf("addresses %v, want %v", s.PublicAddrs, want)
	}
	for _, name := range []string{
		"bok.tx.masked", "bok.tx.sealed", "bok.tx.decoys", "bok.rx.unmasked", "bok.rx.opened",
		"bok.rx.decoys", "bok.drop.foreign", "bok.drop.time", "bok.drop.destination",
		"bok.drop.replayed", "bok.recv_error.held", "bok.nonces",
	} {
		if _, ok := s.Counters[name]; !ok {
			t.Errorf("counter %s is missing", name)
		}
		if e.registry.Get(name) == nil {
			t.Errorf("%s is not registered", name)
		}
	}
	if len(s.Counters) != 12 {
		t.Errorf("%d counters: %v", len(s.Counters), s.Counters)
	}

	e.tr.Apply(testSettings([]*codec.Key{k1}))
	if s := e.tr.Status(); s.PublicAddrs == nil {
		t.Error("an empty list is nil and becomes null in JSON")
	}
	if bytes.Contains([]byte(e.log.String()), []byte("bok1:")) {
		t.Error("log contains a key")
	}
}
