//go:build linux

package resolver

import (
	"errors"
	"io"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/overlay/tio"
	"golang.org/x/sys/unix"

	"github.com/tigrino/bok/internal/names"
)

// segmenting is a queue with offloads, in a device that can be woken before it is closed.
type segmenting struct {
	*testQueue
	shutdowns int
	segments  int
}

func (s *segmenting) Capabilities() tio.Capabilities { return tio.Capabilities{TSO: true, USO: true} }
func (s *segmenting) WriteGSO([]byte, []byte, [][]byte, tio.GSOProto) error {
	s.segments++
	return nil
}
func (s *segmenting) Shutdown() error                   { s.shutdowns++; return nil }
func (s *segmenting) Queues(n int) ([]tio.Queue, error) { return []tio.Queue{s, s}[:n], nil }

func TestDevice(t *testing.T) {
	l := newLab(t)
	plain := l.Wrap(newTestQueue())
	if _, ok := plain.(shutdowner); ok {
		t.Error("a device without Shutdown has it now")
	}
	if _, ok := tio.SupportsGSO(l.queue, tio.GSOProtoTCP); ok {
		t.Error("a queue without offloads has them now")
	}

	inner := &segmenting{testQueue: newTestQueue()}
	d := l.Wrap(inner)
	queues := must[[]tio.Queue](t)(d.Queues(2))
	if len(queues) != 2 {
		t.Fatal(len(queues))
	}
	w, tso := tio.SupportsGSO(queues[1], tio.GSOProtoTCP)
	if _, uso := tio.SupportsGSO(queues[1], tio.GSOProtoUDP); !tso || uso {
		t.Errorf("TCP %v, UDP %v", tso, uso)
	}
	if w.WriteGSO(nil, nil, nil, tio.GSOProtoTCP); inner.segments != 1 {
		t.Error("the segments did not arrive")
	}
	if err := d.(shutdowner).Shutdown(); err != nil || inner.shutdowns != 1 {
		t.Error(err, inner.shutdowns)
	}
	d.Close()
	d.Close()
	if inner.closes != 1 {
		t.Errorf("closed %d times", inner.closes)
	}

	// Without a server, nothing is examined.
	fds := must[[2]int](t)(unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_NONBLOCK, 0))
	defer unix.Close(fds[1])
	r := must[*Resolver](t)(New(Options{Socket: fds[0]}))
	defer r.Close()
	if r.Wrap(inner) != overlay.Device(inner) {
		t.Error("wrapped without a server")
	}
}

// slowDevice blocks in Write until it is closed, like a file of Go.
type slowDevice struct {
	*testQueue
	writing atomic.Int32
}

func (s *slowDevice) Queues(int) ([]tio.Queue, error) { return []tio.Queue{s}, nil }
func (s *slowDevice) Write([]byte) (int, error) {
	s.writing.Add(1)
	<-s.closed
	time.Sleep(20 * time.Millisecond)
	s.writing.Add(-1)
	return 0, io.ErrClosedPipe
}

func TestCloseDuringWrite(t *testing.T) {
	l := newLab(t)
	s := &slowDevice{testQueue: newTestQueue()}
	d := l.Wrap(s)
	q := must[[]tio.Queue](t)(d.Queues(1))[0]
	s.in <- []tio.Packet{{Bytes: toServer(flow4, ask{name: "nas.bok."}.message(t))}}
	go q.Read()
	for s.writing.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	d.Close()
	if n := s.writing.Load(); n != 0 {
		t.Errorf("%d writes in progress after Close", n)
	}
	l.output.write([]byte{1})
	if n := s.writing.Load(); n != 0 {
		t.Error("a write after Close")
	}
}

// wakeable writes to a plain descriptor. Shutdown ends a write that waits. A write after Close would
// go to whatever has the number of the descriptor then.
type wakeable struct {
	*slowDevice
	woken   chan struct{}
	pending atomic.Int32 // writes in progress when it was closed
}

func (w *wakeable) Queues(int) ([]tio.Queue, error) { return []tio.Queue{w}, nil }
func (w *wakeable) Shutdown() error                 { close(w.woken); return nil }
func (w *wakeable) Close() error {
	w.pending.Store(w.writing.Load())
	return w.slowDevice.Close()
}
func (w *wakeable) Write([]byte) (int, error) {
	w.writing.Add(1)
	<-w.woken
	time.Sleep(20 * time.Millisecond)
	select {
	case <-w.closed:
		w.pending.Add(100)
	default:
	}
	w.writing.Add(-1)
	return 0, io.ErrClosedPipe
}

func TestCloseWithShutdown(t *testing.T) {
	l := newLab(t)
	w := &wakeable{slowDevice: &slowDevice{testQueue: newTestQueue()}, woken: make(chan struct{})}
	d := l.Wrap(w)
	q := must[[]tio.Queue](t)(d.Queues(1))[0]
	w.in <- []tio.Packet{{Bytes: toServer(flow4, ask{name: "nas.bok."}.message(t))}}
	go q.Read()
	for w.writing.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	d.Close()
	if n := w.pending.Load(); n != 0 {
		t.Errorf("%d: closed during a write", n)
	}
	l.output.write([]byte{1})
	if n := w.pending.Load(); n != 0 {
		t.Error("a write after Close")
	}
}

func TestSocketEnds(t *testing.T) {
	fds := must[[2]int](t)(unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0))
	r := must[*Resolver](t)(New(Options{Socket: fds[0], Table: func() *names.Table { return nil }}))
	done := make(chan struct{})
	go func() {
		for range 3 {
			r.Close()
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(patience):
		t.Fatal("Close does not return")
	}
	if n, err := unix.Read(fds[1], make([]byte, 1)); n != 0 || err != nil {
		t.Errorf("the socket is still open: %d, %v", n, err)
	}
	unix.Close(fds[1])
	r.ListChanged()
	if err := r.socket.file.Close(); !errors.Is(err, os.ErrClosed) {
		t.Error(err)
	}
}

// ordinary is a batch of packets as a tun device returns it.
func ordinary() []tio.Packet {
	f := flow{client: netip.MustParseAddrPort("10.20.30.9:443"), server: client4}
	p := f.packetTo(make([]byte, 1200))
	return []tio.Packet{{Bytes: p}, {Bytes: p}, {Bytes: p}, {Bytes: p}}
}

type repeating struct {
	*testQueue
	packets []tio.Packet
}

func (r *repeating) Read() ([]tio.Packet, error)     { return r.packets, nil }
func (r *repeating) Write(p []byte) (int, error)     { return len(p), nil }
func (r *repeating) Queues(int) ([]tio.Queue, error) { return []tio.Queue{r}, nil }

func TestOrdinaryPacketsDoNotAllocate(t *testing.T) {
	l := newLab(t)
	q := must[[]tio.Queue](t)(l.Wrap(&repeating{newTestQueue(), ordinary()}).Queues(1))[0]
	p := ordinary()[0].Bytes
	if n := testing.AllocsPerRun(1000, func() { q.Read(); q.Write(p) }); n != 0 {
		t.Errorf("%v allocations", n)
	}
	if got, _ := q.Read(); len(got) != 4 || &got[0] != &must[[]tio.Packet](t)(q.(*queue).Queue.Read())[0] {
		t.Error("the packets were copied")
	}
}

// BenchmarkQueue compares the wrapped queue with the one inside. Packets to and from the DNS server,
// which is a lighthouse without the section dns, have to be looked at more closely than all others.
func BenchmarkQueue(b *testing.B) {
	l := newLab(b)
	tcp := func(f flow) []byte {
		p := f.packetTo(make([]byte, 1200))
		p[9] = 6
		return p
	}
	peer := netip.MustParseAddrPort("10.20.30.9:5201")
	server := netip.AddrPortFrom(server4.Addr(), 5201)
	for _, c := range []struct {
		name    string
		out, in []byte
	}{
		{"other", tcp(flow{client: peer, server: client4}), tcp(flow{client: client4, server: peer})},
		{"server", tcp(flow{client: server, server: client4}), tcp(flow{client: client4, server: server})},
	} {
		inner := &repeating{newTestQueue(), []tio.Packet{{Bytes: c.out}, {Bytes: c.out}, {Bytes: c.out}, {Bytes: c.out}}}
		for name, q := range map[string]tio.Queue{"unwrapped": inner, "wrapped": must[[]tio.Queue](b)(l.Wrap(inner).Queues(1))[0]} {
			b.Run(c.name+"/read4/"+name, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					q.Read()
				}
			})
			b.Run(c.name+"/write/"+name, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					q.Write(c.in)
				}
			})
		}
	}
}

func BenchmarkLookup(b *testing.B) {
	l := newLab(b)
	for _, name := range []string{"nas.bok.", "x.bok.", "example.com."} {
		p := toServer(flow4, ask{name: name}.message(b))
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			go func() {
				for range l.device.out {
				}
			}()
			for b.Loop() {
				l.take(p)
			}
		})
	}
}
