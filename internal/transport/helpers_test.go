package transport

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"log/slog"
	"maps"
	mathrand "math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rcrowley/go-metrics"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/udp"

	"github.com/tigrino/bok/internal/codec"
)

var (
	peer      = netip.MustParseAddrPort("198.51.100.7:4000")
	otherPeer = netip.MustParseAddrPort("198.51.100.8:4000")
	// ownRoutable is in a range that the IANA registry marks as globally reachable.
	ownRoutable = netip.MustParseAddrPort("192.31.196.10:23817")
	ownPrivate  = netip.MustParseAddrPort("10.1.2.3:23817")

	startTime = time.Unix(1767225600, 0)
)

const socketPort = 23817

// testSocket records what Bok sends and lets a test act as the reader loop: after
// ListenOut, receive and flush are the functions that a real socket would call.
type testSocket struct {
	mu      sync.Mutex
	sent    []sentPacket
	batches int
	calls   []string

	local    netip.AddrPort
	localErr error
	writeErr func(n int) error // for the n-th packet sent with WriteTo, from 1
	written  func(n int) (int, error)
	singles  int

	receive udp.EncReader
	flush   func()
}

type sentPacket struct {
	data  []byte
	addr  netip.AddrPort
	batch bool
}

func newTestSocket() *testSocket {
	return &testSocket{local: netip.AddrPortFrom(netip.IPv4Unspecified(), socketPort)}
}

func (s *testSocket) call(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, name)
}

func (s *testSocket) Rebind() error                              { s.call("Rebind"); return errors.New("rebind") }
func (s *testSocket) LocalAddr() (netip.AddrPort, error)         { return s.local, s.localErr }
func (s *testSocket) IPv4Only() bool                             { s.call("IPv4Only"); return true }
func (s *testSocket) SupportsMultipleReaders() bool              { s.call("SupportsMultipleReaders"); return true }
func (s *testSocket) ReloadConfig(c *config.C, r *config.Reload) { s.call("ReloadConfig") }
func (s *testSocket) Close() error                               { s.call("Close"); return errors.New("close") }

func (s *testSocket) ListenOut(r udp.EncReader, flush func()) error {
	s.receive, s.flush = r, flush
	return errors.New("listen")
}

func (s *testSocket) WriteTo(b []byte, addr netip.AddrPort) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.singles++
	if s.writeErr != nil {
		if err := s.writeErr(s.singles); err != nil {
			return err
		}
	}
	s.sent = append(s.sent, sentPacket{bytes.Clone(b), addr, false})
	return nil
}

func (s *testSocket) WriteBatch(bufs [][]byte, addrs []netip.AddrPort) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batches++
	for i, b := range bufs {
		s.sent = append(s.sent, sentPacket{bytes.Clone(b), addrs[i], true})
	}
	if s.written != nil {
		return s.written(len(bufs))
	}
	return len(bufs), nil
}

func (s *testSocket) take() []sentPacket {
	s.mu.Lock()
	defer s.mu.Unlock()
	sent := s.sent
	s.sent = nil
	return sent
}

// shutdownSocket is a socket like the one for Linux.
type shutdownSocket struct{ *testSocket }

func (s shutdownSocket) Shutdown() error { s.call("Shutdown"); return errors.New("shutdown") }

type testClock struct {
	mu  sync.Mutex
	now time.Time
	up  time.Duration
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Uptime() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.up
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now, c.up = c.now.Add(d), c.up+d
}

func (c *testClock) step(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// testRandom repeats the same sequence in every run. pick replaces IntN.
type testRandom struct {
	mu   sync.Mutex
	r    *mathrand.Rand
	pick func(n int) int
}

func newTestRandom() *testRandom {
	return &testRandom{r: mathrand.New(mathrand.NewPCG(1, 2))}
}

func (r *testRandom) Nonce() (n [codec.NonceLen]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := 0; i < len(n); i += 8 {
		binary.BigEndian.PutUint64(n[i:], r.r.Uint64())
	}
	return n
}

func (r *testRandom) IntN(n int) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pick != nil {
		return r.pick(n)
	}
	return r.r.IntN(n)
}

// logBuffer is a writer for loggers that several goroutines use.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *logBuffer) lines(message string) []string {
	var found []string
	for line := range strings.Lines(l.String()) {
		if strings.Contains(line, `msg="`+message+`"`) {
			found = append(found, line)
		}
	}
	return found
}

type delivered struct {
	from   netip.AddrPort
	packet []byte // the slice that Nebula got, not a copy
}

// env is a node with one socket. Its packets come from a peer with the same key.
type env struct {
	t        testing.TB
	clock    *testClock
	random   *testRandom
	registry metrics.Registry
	log      *logBuffer
	tr       *Transport
	socket   *testSocket
	conn     udp.Conn

	got       []delivered
	flushes   int
	onDeliver func(delivered)

	nonces *testRandom // of the peer
}

func testSecret(n byte) (s [codec.KeyLen]byte) {
	for i := range s {
		s[i] = n + byte(i)
	}
	return s
}

func testKey(t testing.TB, n byte) *codec.Key {
	t.Helper()
	k, err := codec.Derive(testSecret(n))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testSettings(keys []*codec.Key, public ...netip.AddrPort) *Settings {
	return &Settings{
		Keys:        keys,
		PublicAddrs: public,
		MaxDatagram: 1232,
		PaddingMax:  512,
		Junk:        Junk{CountMin: 2, CountMax: 5, SizeMin: 64, SizeMax: 512},
	}
}

func newDeps(level slog.Level) (Deps, *testClock, *testRandom, *logBuffer) {
	clock := &testClock{now: startTime, up: 1000 * time.Hour}
	random := newTestRandom()
	log := &logBuffer{}
	return Deps{
		Log:     slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: level})),
		Metrics: metrics.NewRegistry(),
		Clock:   clock,
		Random:  random,
	}, clock, random, log
}

// newEnv returns a node that has been running for an hour.
func newEnv(t testing.TB, s *Settings) *env {
	t.Helper()
	d, clock, random, log := newDeps(slog.LevelDebug)
	e := &env{
		t: t, clock: clock, random: random, registry: d.Metrics, log: log,
		socket: newTestSocket(),
		nonces: &testRandom{r: mathrand.New(mathrand.NewPCG(3, 4))},
	}
	e.tr = New(s, d)
	e.conn = e.tr.Wrap(e.socket)
	e.listen()
	clock.advance(time.Hour)
	return e
}

func (e *env) listen() {
	e.conn.ListenOut(func(from netip.AddrPort, packet []byte) {
		d := delivered{from, packet}
		e.got = append(e.got, d)
		if e.onDeliver != nil {
			e.onDeliver(d)
		}
	}, func() { e.flushes++ })
}

func (e *env) stamp() uint32 { return uint32(e.clock.Now().Unix()) }

// seal builds a datagram as a peer would.
func (e *env) seal(k *codec.Key, env codec.Envelope, padding int) []byte {
	e.t.Helper()
	d, err := k.Seal(nil, e.nonces.Nonce(), env, padding)
	if err != nil {
		e.t.Fatal(err)
	}
	return d
}

func (e *env) sealPacket(k *codec.Key, packet []byte, to netip.AddrPort) []byte {
	e.t.Helper()
	return e.seal(k, codec.Envelope{
		Kind: codec.KindPacket, Time: e.stamp(), Dest: codec.DestHash(to), Packet: packet,
	}, 20)
}

// open decrypts what the node has sent.
func (e *env) open(k *codec.Key, d []byte) codec.Envelope {
	e.t.Helper()
	got, ok := k.Open(nil, d)
	if !ok {
		e.t.Fatalf("a datagram of %d bytes is not sealed with the expected key", len(d))
	}
	return got
}

// changes runs f and requires that exactly the given counters change.
func (e *env) changes(want map[string]int64, f func()) {
	e.t.Helper()
	before := e.tr.Status().Counters
	f()
	got := map[string]int64{}
	for name, v := range e.tr.Status().Counters {
		if d := v - before[name]; d != 0 {
			got[name] = d
		}
	}
	if !maps.Equal(got, want) {
		e.t.Errorf("counters changed by %v, want %v", got, want)
	}
}

// Nebula packets with a recognisable content.
func nebulaPacket(first uint32, index uint32, counter uint64, bodyLen int) []byte {
	p := binary.BigEndian.AppendUint32(nil, first)
	p = binary.BigEndian.AppendUint32(p, index)
	p = binary.BigEndian.AppendUint64(p, counter)
	for i := range bodyLen {
		p = append(p, byte(0x40+i))
	}
	return p
}

func dataPacket(bodyLen int) []byte { return nebulaPacket(0x11000000, 0x01020304, 77, bodyLen) }
func handshake1() []byte            { return nebulaPacket(0x10000000, 0, 1, 300) }
func handshake2() []byte            { return nebulaPacket(0x10000000, 5, 2, 300) }
func testPacket() []byte            { return nebulaPacket(0x14000000, 5, 9, 16) }
func recvError(index uint32) []byte { return nebulaPacket(0x12000000, index, 0, 0) }

func relayed(inner []byte) []byte {
	p := nebulaPacket(0x11010000, 0x0a0b0c0d, 78, 0)
	p = append(p, inner...)
	return append(p, bytes.Repeat([]byte{0xe0}, 16)...)
}

// sealRaw seals any plaintext, also one that codec refuses to build.
func sealRaw(t testing.TB, secret [codec.KeyLen]byte, nonce [codec.NonceLen]byte, plain []byte) []byte {
	t.Helper()
	key, err := hkdf.Key(sha256.New, secret[:], nil, "bok1 sealed", 32)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatal(err)
	}
	return aead.Seal(slices.Clone(nonce[:]), nonce[:], plain, nil)
}
