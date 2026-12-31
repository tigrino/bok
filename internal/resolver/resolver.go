//go:build linux

package resolver

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/overlay/tio"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/tigrino/bok/internal/names"
)

const (
	maxWaiting = 32  // queries that wait for a new list
	maxForeign = 256 // queries that wait for the app
)

// Options describe a Resolver. The functions, the socket and the log are required. Everything that
// belongs to the tun device stays as it is, because the device only changes with the next start.
type Options struct {
	Servers []netip.Addr // the addresses whose DNS packets are taken out
	// Section tells whether there is a section dns. Without it, all foreign names go to the app.
	Section bool
	// Match are its match_domains. An empty list means that all foreign names go to the servers.
	Match []string
	// IsOwn reports whether a name belongs to the network for which the device was made. It must not
	// leave the phone, even if Table does not know the zone any more.
	IsOwn func(name string) bool
	// Table returns nil while the names are switched off.
	Table func() *names.Table
	// Refresh renews the lists if necessary. If missing is true, a name was not found, and the
	// result is closed when it is worth to look again. It must not block.
	Refresh func(missing bool) <-chan struct{}
	Socket  int // to the app, non-blocking. It belongs to the Resolver
	Log     *slog.Logger
}

// Resolver answers DNS queries. All methods may be called concurrently, except Wrap.
type Resolver struct {
	options Options
	four    [][4]byte // the servers, for a fast comparison
	six     [][16]byte
	output  output
	socket  *socket
	failed  sync.Once   // reports a panic
	gone    atomic.Bool // the app has closed its end

	mu      sync.Mutex // protects the fields below
	closed  bool
	waiting int
	next    uint32 // number of the next foreign query
	places  [maxForeign]place

	done   chan struct{}
	active sync.WaitGroup
}

// place holds a foreign query until its answer comes.
type place struct {
	query  *query // nil if the place is free
	number uint32
}

// New begins to listen to the app. The socket is closed after an error.
func New(o Options) (*Resolver, error) {
	s, err := newSocket(o.Socket)
	if err != nil {
		return nil, err
	}
	r := &Resolver{options: o, socket: s, done: make(chan struct{})}
	for _, addr := range o.Servers {
		if addr = addr.Unmap(); addr.Is4() {
			r.four = append(r.four, addr.As4())
		} else {
			r.six = append(r.six, addr.As16())
		}
	}
	r.active.Go(r.listen)
	return r, nil
}

// ListChanged tells the app that there is a new list. If the app does not accept the message, it is
// lost.
func (r *Resolver) ListChanged() { r.socket.send(kindList, 0, nil) }

// Close closes the socket and waits until nothing is in progress. The device must be closed before.
func (r *Resolver) Close() {
	r.mu.Lock()
	first := !r.closed
	r.closed = true
	r.mu.Unlock()
	if first {
		close(r.done)
		r.socket.file.Close()
	}
	r.active.Wait()
}

// catch is to be deferred. A mistake in the handling of one packet must not end the VPN.
func (r *Resolver) catch() {
	if p := recover(); p != nil {
		r.failed.Do(func() { r.options.Log.Error("A lookup has failed", "error", fmt.Sprint(p)) })
	}
}

func (r *Resolver) isToServer(b []byte) bool { return r.isServer(b, 16, 24) }

func (r *Resolver) isFromServer(b []byte) bool { return r.isServer(b, 12, 8) }

// isServer compares the address at one of two places, depending on the version of the packet.
func (r *Resolver) isServer(b []byte, at4, at6 int) bool {
	if len(b) < headerLen4 {
		return false
	}
	if b[0]>>4 == 4 {
		for i := range r.four {
			if [4]byte(b[at4:at4+4]) == r.four[i] {
				return true
			}
		}
		return false
	}
	if b[0]>>4 == 6 && len(b) >= headerLen6 {
		for i := range r.six {
			if [16]byte(b[at6:at6+16]) == r.six[i] {
				return true
			}
		}
	}
	return false
}

// isForged reports whether a packet from a server is an answer that nobody has asked for. Without
// the section dns, no query leaves the phone.
func (r *Resolver) isForged(b []byte) bool {
	defer r.catch()
	if r.options.Section {
		return false
	}
	h, ok := parseHeader(b)
	from, _ := h.ports(b)
	return ok && h.protocol == iputil.IPProtocolUDP && from == portDNS
}

// examine handles a packet to a server and appends it to kept if Nebula has to get it.
func (r *Resolver) examine(p tio.Packet, kept []tio.Packet) []tio.Packet {
	if !p.GSO.IsSuperpacket() {
		if r.take(p.Bytes) {
			return kept
		}
		return append(kept, p)
	}
	// All segments have the same ports, and most of them are none of our business.
	if r.reactionTo(p.Bytes) == passOn {
		return append(kept, p)
	}
	tio.SegmentSuperpacket(p, func(segment []byte) error {
		if !r.take(segment) {
			// The next segment overwrites a part of this one.
			kept = append(kept, tio.Packet{Bytes: bytes.Clone(segment)})
		}
		return nil
	})
	return kept
}

type reaction int

const (
	passOn reaction = iota
	drop
	refuse
	resolve
)

// reactionTo decides by the headers.
func (r *Resolver) reactionTo(b []byte) reaction {
	h, ok := parseHeader(b)
	if !ok {
		return drop
	}
	_, port := h.ports(b)
	switch isUDP := h.protocol == iputil.IPProtocolUDP; {
	case isUDP && h.fragment:
		return drop
	case isUDP && port == portDNS:
		return resolve
	case port == portDoT, port == portDNS && !r.options.Section:
		return refuse
	}
	return passOn
}

// take returns false if Nebula has to get the packet.
func (r *Resolver) take(b []byte) (taken bool) {
	taken = true // also after a panic
	defer r.catch()
	switch r.reactionTo(b) {
	case passOn:
		return false
	case refuse:
		r.refuse(b)
	case resolve:
		h, _ := parseHeader(b)
		message, ok := h.datagram(b)
		if !ok {
			return true
		}
		client, server := h.ports(b)
		return r.answer(flow{netip.AddrPortFrom(h.from, client), netip.AddrPortFrom(h.to, server)}, message)
	}
	return true
}

func (r *Resolver) refuse(b []byte) {
	if h, _ := parseHeader(b); h.protocol == iputil.IPProtocolTCP {
		const flags, reset = 13, 0x04
		if len(b) <= h.payload+flags || b[h.payload+flags]&reset != 0 {
			return
		}
	}
	r.output.write(iputil.CreateRejectPacket(b, make([]byte, iputil.MaxRejectPacketSize)))
}

// answer handles a query. It returns false if the packet has to go to the server.
func (r *Resolver) answer(f flow, message []byte) (taken bool) {
	q, refusal := parseQuery(f, message)
	if q == nil {
		if refusal != nil {
			r.output.write(f.packetTo(refusal))
		}
		return true
	}
	result := r.lookup(q)
	if result.Kind == names.Foreign {
		if r.options.Section && (len(r.options.Match) == 0 || isWithin(q.name(), r.options.Match)) {
			return false
		}
		r.forward(q, message)
		return true
	}
	if q.question.Class != dnsmessage.ClassINET {
		r.reply(q, q.failure(dnsmessage.RCodeRefused))
		return true
	}
	if result.Kind == names.Known || !result.Retry {
		r.options.Refresh(false)
		r.resolve(q, result)
		return true
	}
	news := r.options.Refresh(true)
	if news == nil || !r.startWaiting(q, news) {
		r.resolve(q, result)
	}
	return true
}

func (r *Resolver) reply(q *query, message []byte) {
	if message != nil {
		r.output.write(q.packetTo(message))
	}
}

func (r *Resolver) lookup(q *query) names.Result {
	result := names.Result{Kind: names.Foreign}
	if table := r.options.Table(); table != nil {
		result = table.Lookup(q.name(), time.Now())
	}
	if result.Kind == names.Foreign && r.options.IsOwn(q.name()) {
		return names.Result{Kind: names.Unknown, Empty: true} // which fails
	}
	return result
}

// resolve answers a query for a name that is not a foreign one.
func (r *Resolver) resolve(q *query, result names.Result) {
	switch {
	case result.Kind == names.Known:
		r.reply(q, q.known(result))
	case result.Kind == names.Unknown && result.IsZone:
		r.reply(q, q.empty(dnsmessage.RCodeSuccess, result.Zone))
	case result.Kind == names.Unknown && !result.Empty:
		r.reply(q, q.empty(dnsmessage.RCodeNameError, result.Zone))
	default:
		r.fail(q)
	}
}

func (r *Resolver) fail(q *query) { r.reply(q, q.failure(dnsmessage.RCodeServerFailure)) }

// startWaiting returns false if too many queries are waiting already.
func (r *Resolver) startWaiting(q *query, news <-chan struct{}) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.waiting == maxWaiting {
		return false
	}
	r.waiting++
	r.active.Go(func() { r.wait(q, news) })
	return true
}

// wait looks again whenever there is news, until the name exists or nothing more is expected.
func (r *Resolver) wait(q *query, news <-chan struct{}) {
	defer r.catch()
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.waiting--
	}()
	for {
		select {
		case <-r.done:
			return
		case <-news:
		}
		result := r.lookup(q)
		if result.Kind == names.Unknown {
			if news = r.options.Refresh(true); news != nil {
				continue
			}
		}
		// If a reload has switched off the names meanwhile, this fails, and the program asks again.
		r.resolve(q, result)
		return
	}
}

// forward gives a query to the app. The oldest one has to give way if all places are in use.
// Otherwise a program could occupy them with names whose servers never answer.
func (r *Resolver) forward(q *query, message []byte) {
	if len(message) > maxQuery {
		r.fail(q)
		return
	}
	number, old := r.occupy(q)
	if old != nil {
		r.fail(old)
	}
	// Looked at only now, because listen empties the places after it has noticed the end.
	if r.gone.Load() || !r.socket.send(kindQuery, number, message) {
		if q := r.vacate(number); q != nil {
			r.fail(q)
		}
	}
}

// occupy returns the number of the query, and the one that was in its place.
func (r *Resolver) occupy(q *query) (number uint32, old *query) {
	r.mu.Lock()
	defer r.mu.Unlock()
	number = r.next
	r.next++
	p := &r.places[number%maxForeign]
	old = p.query
	*p = place{q, number}
	return number, old
}

// vacate returns nil if the query is not in its place any more.
func (r *Resolver) vacate(number uint32) *query {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := &r.places[number%maxForeign]
	if p.query == nil || p.number != number {
		return nil
	}
	q := p.query
	p.query = nil
	return q
}

// listen handles the messages of the app until it or the node ends.
func (r *Resolver) listen() {
	// One byte more, so that a message that is too long does not look like one that fits.
	buffer := make([]byte, messageHeaderLen+maxAnswer+1)
	for {
		message, ok := r.socket.receive(buffer)
		if !ok {
			break
		}
		r.handle(message)
	}
	// Nobody will answer these any more.
	r.gone.Store(true)
	for i := range r.places {
		if q := r.empty(i); q != nil {
			r.fail(q)
		}
	}
}

// empty makes a place free.
func (r *Resolver) empty(i int) *query {
	r.mu.Lock()
	defer r.mu.Unlock()
	q := r.places[i].query
	r.places[i].query = nil
	return q
}

func (r *Resolver) handle(message []byte) {
	defer r.catch()
	if len(message) < messageHeaderLen || message[0] != kindAnswer {
		return
	}
	q := r.vacate(binary.BigEndian.Uint32(message[1:]))
	if q == nil {
		return
	}
	answer := q.foreign(message[messageHeaderLen:])
	if answer == nil {
		r.fail(q)
		return
	}
	r.reply(q, answer)
}
