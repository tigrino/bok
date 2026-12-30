//go:build linux

package resolver

import (
	"errors"
	"sync"

	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/overlay/tio"
)

// Wrap returns a device that hands the packets to the DNS servers over to the resolver. It must be
// called at most once. Without a server it returns the device itself.
func (r *Resolver) Wrap(d overlay.Device) overlay.Device {
	if len(r.four)+len(r.six) == 0 {
		return d
	}
	w := &device{Device: d, r: r}
	if s, ok := d.(shutdowner); ok {
		return &shutdownDevice{w, s}
	}
	return w
}

// shutdowner is a device whose readers and writers can be woken before it is closed. Nebula
// looks for this method.
type shutdowner interface{ Shutdown() error }

type device struct {
	overlay.Device
	r      *Resolver
	closed sync.Once
	result error // of Close
}

type shutdownDevice struct {
	*device
	shutdowner
}

func (d *device) Queues(n int) ([]tio.Queue, error) {
	inner, err := d.Device.Queues(n)
	if err != nil || len(inner) == 0 {
		return inner, err
	}
	d.r.output.use(inner[0])
	wrapped := make([]tio.Queue, len(inner))
	for i, q := range inner {
		w := &queue{Queue: q, r: d.r}
		wrapped[i] = w
		if g, ok := q.(tio.GSOWriter); ok {
			wrapped[i] = &gsoQueue{w, g}
		}
	}
	return wrapped, nil
}

// Close closes the inner device once. No answer is being written when it returns, and none
// follows, because the number of the descriptor can then belong to another file.
func (d *device) Close() error {
	d.closed.Do(func() {
		if s, ok := d.Device.(shutdowner); ok {
			// Such a device writes to a plain descriptor. Shutdown ends a write that waits.
			err := s.Shutdown()
			d.r.output.end()
			d.result = errors.Join(err, d.Device.Close())
			return
		}
		// The others are files of Go, whose Close ends a write that waits.
		d.result = d.Device.Close()
		d.r.output.end()
	})
	return d.result
}

// output writes answers to the phone.
type output struct {
	mu    sync.RWMutex // held for reading during a write
	queue tio.Queue    // nil before the start and after the end
}

func (o *output) use(q tio.Queue) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.queue = q
}

func (o *output) end() { o.use(nil) }

func (o *output) write(packet []byte) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.queue != nil && len(packet) > 0 {
		o.queue.Write(packet) // the program asks again if this fails
	}
}

// queue has one reader, like every queue.
type queue struct {
	tio.Queue
	r    *Resolver
	kept []tio.Packet // for a Read that has taken out a packet
}

// Read is in the way of every packet that the phone sends. Usually it only compares addresses.
func (q *queue) Read() ([]tio.Packet, error) {
	packets, err := q.Queue.Read()
	for i := range packets {
		if q.r.isToServer(packets[i].Bytes) {
			return q.filter(packets, i), err
		}
	}
	return packets, err
}

// filter takes out what belongs to the resolver, from a packet on.
func (q *queue) filter(packets []tio.Packet, from int) []tio.Packet {
	q.kept = append(q.kept[:0], packets[:from]...)
	for _, p := range packets[from:] {
		if q.r.isToServer(p.Bytes) {
			q.kept = q.r.examine(p, q.kept)
		} else {
			q.kept = append(q.kept, p)
		}
	}
	return q.kept
}

// Write is in the way of every packet to the phone that is not part of a segmented one.
func (q *queue) Write(p []byte) (int, error) {
	if q.r.isFromServer(p) && q.r.isForged(p) {
		return len(p), nil
	}
	return q.Queue.Write(p)
}

// gsoQueue passes on segmented TCP. With UDP, isForged would have to look into the segments.
type gsoQueue struct {
	*queue
	gso tio.GSOWriter
}

func (q *gsoQueue) Capabilities() tio.Capabilities {
	c := q.gso.Capabilities()
	c.USO = false
	return c
}

func (q *gsoQueue) WriteGSO(hdr, transportHdr []byte, pays [][]byte, proto tio.GSOProto) error {
	return q.gso.WriteGSO(hdr, transportHdr, pays, proto)
}
