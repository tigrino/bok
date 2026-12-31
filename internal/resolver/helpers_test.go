//go:build linux

package resolver

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/overlay/tio"
	"github.com/slackhq/nebula/routing"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"github.com/tigrino/bok/internal/names"
)

const patience = 10 * time.Second

func must[T any](t testing.TB) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

var (
	server4 = netip.MustParseAddrPort("10.20.30.1:53")
	server6 = netip.MustParseAddrPort("[2001:db8:1::1]:53")
	client4 = netip.MustParseAddrPort("10.20.30.7:40000")
	client6 = netip.MustParseAddrPort("[2001:db8:1::7]:40000")
	flow4   = flow{client4, server4}
	flow6   = flow{client6, server6}
)

// toServer is the packet of a query. packetTo writes the way back, so the ends are exchanged.
func toServer(f flow, content []byte) []byte {
	return flow{client: f.server, server: f.client}.packetTo(content)
}

// testQueue is a tun device with one queue. Read returns what was put in, Write collects.
type testQueue struct {
	in     chan []tio.Packet
	out    chan []byte
	closed chan struct{}
	once   sync.Once
	closes int
}

func newTestQueue() *testQueue {
	return &testQueue{in: make(chan []tio.Packet, 100), out: make(chan []byte, 20000), closed: make(chan struct{})}
}

func (q *testQueue) Read() ([]tio.Packet, error) {
	select {
	case p := <-q.in:
		return p, nil
	case <-q.closed:
		return nil, io.EOF
	}
}

func (q *testQueue) Write(p []byte) (int, error) {
	select {
	case <-q.closed:
		return 0, io.ErrClosedPipe
	default:
	}
	q.out <- bytes.Clone(p)
	return len(p), nil
}

func (q *testQueue) Close() error {
	q.closes++
	q.once.Do(func() { close(q.closed) })
	return nil
}
func (q *testQueue) Activate() error                       { return nil }
func (q *testQueue) Networks() []netip.Prefix              { return nil }
func (q *testQueue) Name() string                          { return "test" }
func (q *testQueue) RoutesFor(netip.Addr) routing.Gateways { return nil }
func (q *testQueue) Queues(int) ([]tio.Queue, error)       { return []tio.Queue{q}, nil }

// lab is a resolver with a device and the end of the app.
type lab struct {
	*Resolver
	t       testing.TB
	device  *testQueue
	queue   tio.Queue
	app     int
	log     *syncBuffer
	mu      sync.Mutex
	table   *names.Table
	refresh func(missing bool) <-chan struct{}
	calls   []bool // of Refresh
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newLab(t testing.TB) *lab {
	t.Helper()
	fds := must[[2]int](t)(unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0))
	unix.SetNonblock(fds[1], false)
	unix.SetsockoptTimeval(fds[1], unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 10})
	l := &lab{t: t, device: newTestQueue(), app: fds[1], log: &syncBuffer{}}
	l.refresh = func(bool) <-chan struct{} { return nil }
	l.table = tableWith(t, true, member{"nas.bok", "10.20.30.5/24 2001:db8:1::5/64"})
	l.Resolver = must[*Resolver](t)(New(Options{
		Servers: []netip.Addr{server4.Addr(), server6.Addr()},
		Table: func() *names.Table {
			l.mu.Lock()
			defer l.mu.Unlock()
			return l.table
		},
		Refresh: func(missing bool) <-chan struct{} {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.calls = append(l.calls, missing)
			return l.refresh(missing)
		},
		IsOwn:  func(string) bool { return false },
		Socket: fds[0],
		Log:    slog.New(slog.NewTextHandler(l.log, nil)),
	}))
	device := l.Wrap(l.device)
	l.queue = must[[]tio.Queue](t)(device.Queues(1))[0]
	t.Cleanup(func() {
		device.Close()
		l.Resolver.Close()
		unix.Close(l.app)
	})
	return l
}

func (l *lab) setTable(table *names.Table) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.table = table
}

func (l *lab) setRefresh(f func(missing bool) <-chan struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refresh = f
}

// takeCalls returns the calls of Refresh, + for a missing name and - for any other.
func (l *lab) takeCalls() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	text := ""
	for _, missing := range l.calls {
		text += map[bool]string{true: "+", false: "-"}[missing]
	}
	l.calls = nil
	return text
}

func many(n byte) (addrs []netip.Addr) {
	for i := range n {
		addrs = append(addrs, netip.AddrFrom4([4]byte{192, 0, 2, i + 1}))
	}
	return addrs
}

type member struct{ name, networks string }

// tableWith returns a table with a fixed name and these certificates.
func tableWith(t testing.TB, hasList bool, members ...member) *names.Table {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	tbs := &cert.TBSCertificate{
		Version: cert.Version2, Name: "example-ca", IsCA: true, PublicKey: public, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
	ca := must[cert.Certificate](t)(tbs.Sign(nil, cert.Curve_CURVE25519, key))
	pool := cert.NewCAPool()
	if err := pool.AddCA(ca); err != nil {
		t.Fatal(err)
	}
	store := &names.Store{}
	for _, m := range members {
		tbs := &cert.TBSCertificate{
			Version: cert.Version2, Name: m.name, PublicKey: make([]byte, 32), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute * 30),
		}
		rand.Read(tbs.PublicKey)
		for _, n := range strings.Fields(m.networks) {
			tbs.Networks = append(tbs.Networks, netip.MustParsePrefix(n))
		}
		store.Add(must[cert.Certificate](t)(tbs.Sign(ca, cert.Curve_CURVE25519, key)), pool)
	}
	list, _ := store.List(pool, now)
	lists := names.Lists{}
	if hasList {
		lists[server4.Addr()] = list
	}
	six := make([]netip.Addr, 8)
	for i := range six {
		six[i] = netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 15: byte(i + 1)})
	}
	s := &names.Settings{Enabled: true, Zone: "bok", Hosts: []names.Host{
		{Name: "many.bok", Addrs: many(8)}, {Name: "printer.bok", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}, {Name: "six.bok", Addrs: six},
	}}
	networks := []netip.Prefix{netip.MustParsePrefix("10.20.30.7/24"), netip.MustParsePrefix("2001:db8:1::7/64")}
	return names.NewTable(s, networks, []string{"example.org"}, pool, lists)
}

// ask builds a query.
type ask struct {
	name  string
	kind  dnsmessage.Type
	class dnsmessage.Class // 0 means IN
	id    uint16
	edns  int // size in an OPT record, 0 without one
	op    dnsmessage.OpCode
	noRD  bool
}

func (a ask) question(t testing.TB) dnsmessage.Question {
	t.Helper()
	q := dnsmessage.Question{Name: must[dnsmessage.Name](t)(dnsmessage.NewName(a.name)), Type: a.kind, Class: a.class}
	if q.Class == 0 {
		q.Class = dnsmessage.ClassINET
	}
	if q.Type == 0 {
		q.Type = dnsmessage.TypeA
	}
	return q
}

func (a ask) message(t testing.TB) []byte {
	t.Helper()
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: a.id, OpCode: a.op, RecursionDesired: !a.noRD},
		Questions: []dnsmessage.Question{a.question(t)},
	}
	if a.edns > 0 {
		var h dnsmessage.ResourceHeader
		h.SetEDNS0(a.edns, 0, false)
		m.Additionals = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.OPTResource{}}}
	}
	return must[[]byte](t)(m.Pack())
}

// give passes packets through the queue and returns those that Nebula would get.
func (l *lab) give(packets ...tio.Packet) []tio.Packet {
	l.t.Helper()
	l.device.in <- packets
	return must[[]tio.Packet](l.t)(l.queue.Read())
}

func (l *lab) giveBytes(p []byte) []tio.Packet { return l.give(tio.Packet{Bytes: p}) }

// packet returns the next packet to the phone, or nil if there is none for a moment.
func (l *lab) packet(wait time.Duration) []byte {
	select {
	case p := <-l.device.out:
		return p
	case <-time.After(wait):
		return nil
	}
}

// reply returns the next answer and checks everything in the packet that does not depend on the
// query.
func (l *lab) reply(f flow) *dnsmessage.Message {
	l.t.Helper()
	p := l.packet(patience)
	if p == nil {
		l.t.Fatal("no answer")
	}
	return parseReply(l.t, f, p)
}

func parseReply(t testing.TB, f flow, p []byte) *dnsmessage.Message {
	t.Helper()
	h, ok := parseHeader(p)
	content, whole := h.datagram(p)
	from, to := h.ports(p)
	if !ok || !whole || h.fragment || h.from != f.server.Addr() || h.to != f.client.Addr() || from != f.server.Port() || to != f.client.Port() || h.end != len(p) {
		t.Fatalf("packet %x", p[:min(len(p), 60)])
	}
	sum := uint32(17 + len(p) - h.payload)
	if h.from.Is4() {
		if fold(add(0, p[:20])) != 0xffff || !bytes.Equal(p[4:8], make([]byte, 4)) || p[8] != 64 {
			t.Errorf("header %x", p[:20])
		}
		sum = add(sum, p[12:20])
	} else {
		sum = add(sum, p[8:40])
	}
	if fold(add(sum, p[h.payload:])) != 0xffff || binary.BigEndian.Uint16(p[h.payload+6:]) == 0 {
		t.Error("wrong checksum")
	}
	m := &dnsmessage.Message{}
	if err := m.Unpack(content); err != nil {
		t.Fatalf("%v: %x", err, content)
	}
	if !m.Response || m.Authoritative || !m.RecursionAvailable && len(content) < 8000 {
		t.Errorf("header %+v", m.Header)
	}
	return m
}

// received returns the next message to the app.
func (l *lab) received() (kind byte, number uint32, content []byte) {
	l.t.Helper()
	b := make([]byte, 10000)
	n, err := unix.Read(l.app, b)
	if err != nil || n < messageHeaderLen {
		l.t.Fatalf("app: %d bytes, %v", n, err)
	}
	return b[0], binary.BigEndian.Uint32(b[1:]), b[5:n]
}

func (l *lab) appSends(kind byte, number uint32, content []byte) {
	l.t.Helper()
	b := append(binary.BigEndian.AppendUint32([]byte{kind}, number), content...)
	if _, err := unix.Write(l.app, b); err != nil {
		l.t.Fatal(err)
	}
}

// quiet checks that neither the phone nor the app has got anything.
func (l *lab) quiet(what string) {
	l.t.Helper()
	if p := l.packet(20 * time.Millisecond); p != nil {
		l.t.Errorf("%s: a packet %x", what, p)
	}
	if n, _, err := unix.Recvfrom(l.app, make([]byte, 100), unix.MSG_DONTWAIT); err != unix.EAGAIN {
		l.t.Errorf("%s: the app has got %d bytes, %v", what, n, err)
	}
}
