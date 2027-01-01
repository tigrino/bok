package node

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/slackhq/nebula"

	"github.com/tigrino/bok/internal/codec"
)

// renewFixture is a phone with tunnels that exist only here. Its clock moves only in run.
type renewFixture struct {
	t *testing.T
	*renewer
	now     time.Duration
	log     logBuffer
	hosts   []*nebula.ControlHostInfo
	indexes []uint32 // that are watched
	arrived map[uint32]bool
	unused  []nebula.ControlHostInfo
	created []string                     // seconds since the last change, address
	closed  []string                     // old and new tunnel
	asked   int                          // calls of CreateTunnel
	pending map[netip.Addr]time.Duration // end of a handshake
	isIdle  bool                         // no tunnel has had traffic in the last seconds
	next    uint32

	// onCreate is called for a new handshake. Without it, no handshake succeeds.
	onCreate func(h *nebula.ControlHostInfo)
}

const firstIndex = 100

func newRenewFixture(t *testing.T, peers ...string) *renewFixture {
	f := &renewFixture{t: t, arrived: make(map[uint32]bool), pending: make(map[netip.Addr]time.Duration), now: 50 * time.Hour, next: firstIndex}
	f.renewer = newRenewer(slog.New(slog.NewTextHandler(&f.log, nil)), f, f)
	f.uptime = func() time.Duration { return f.now }
	for _, p := range peers {
		f.hosts = append(f.hosts, &nebula.ControlHostInfo{
			VpnAddrs: []netip.Addr{netip.MustParseAddr(p)}, CurrentRemote: netip.MustParseAddrPort("192.0.2.20:4000"), LocalIndex: f.newIndex(), MessageCounter: 1000,
		})
	}
	return f
}

func (f *renewFixture) newIndex() uint32 { f.next++; return f.next - 1 }

func (f *renewFixture) ListHostmapHosts(pending bool) (all []nebula.ControlHostInfo) {
	if pending {
		f.t.Error("handshakes in progress are read")
	}
	for _, h := range f.hosts {
		for range h.VpnAddrs {
			all = append(all, *h)
		}
	}
	return all
}

// ListHostmapIndexes also returns the tunnels that are not in use.
func (f *renewFixture) ListHostmapIndexes(pending bool) []nebula.ControlHostInfo {
	return append(f.ListHostmapHosts(pending), f.unused...)
}

func (f *renewFixture) GetHostInfoByVpnAddr(addr netip.Addr, pending bool) *nebula.ControlHostInfo {
	if pending {
		f.t.Error("a handshake in progress is read")
	}
	for _, h := range f.hosts {
		if slices.Contains(h.VpnAddrs, addr) {
			c := *h
			return &c
		}
	}
	return nil
}

// CreateTunnel does nothing as long as a handshake is in progress, like that of Nebula.
func (f *renewFixture) CreateTunnel(addr netip.Addr) {
	f.asked++
	if f.uptime() < f.pending[addr] {
		return
	}
	f.pending[addr] = f.uptime() + 7*time.Second
	f.created = append(f.created, fmt.Sprintf("%.1f %s", (f.uptime()-f.changed).Seconds(), addr))
	for _, h := range f.hosts {
		if h.VpnAddrs[0] == addr && f.onCreate != nil {
			f.onCreate(h)
		}
	}
}

func (f *renewFixture) TestTunnelsInUse() {
	if !f.isIdle {
		f.sending(0)
	}
}

func (f *renewFixture) CloseTunnelThrough(index, other uint32) {
	f.closed = append(f.closed, fmt.Sprintf("%d %d", index, other))
	for _, u := range f.unused {
		for _, h := range f.hosts {
			if u.LocalIndex == other && h.LocalIndex == index {
				*h, f.unused = u, nil
			}
		}
	}
}

func (f *renewFixture) Watch(indexes []uint32) { f.indexes = slices.Clone(indexes) }

func (f *renewFixture) Heard(index uint32) bool {
	heard := f.arrived[index] && slices.Contains(f.indexes, index)
	delete(f.arrived, index)
	return heard
}

// renewed gives a peer a new tunnel.
func (f *renewFixture) renewed(h *nebula.ControlHostInfo) {
	h.LocalIndex, h.MessageCounter = f.newIndex(), 2
	delete(f.pending, h.VpnAddrs[0])
}

// change is a change of the network.
func (f *renewFixture) change() {
	f.created = nil
	f.rebind()
}

// run lets time pass. each is called before every look with the time since the change.
func (f *renewFixture) run(d time.Duration, each func(at time.Duration)) {
	for end := f.now + d; f.now < end; {
		each(f.now - f.changed)
		next, ok := f.look()
		if !ok {
			next = idleLook
		}
		f.now += next
	}
}

func (f *renewFixture) want(what string, created ...string) {
	f.t.Helper()
	if !slices.Equal(f.created, created) {
		f.t.Errorf("%s: handshakes %q, expected %q", what, f.created, created)
	}
}

func nothing(time.Duration) {}

// sending makes all peers of the fixture get packets all the time.
func (f *renewFixture) sending(time.Duration) {
	for _, h := range f.hosts {
		h.MessageCounter++
	}
}

func TestRenewSilentTunnel(t *testing.T) {
	f := newRenewFixture(t, "10.20.30.11", "10.20.30.12")
	silent, other := f.hosts[0], f.hosts[1]
	f.onCreate = f.renewed
	f.change()
	f.run(time.Minute, func(at time.Duration) {
		f.sending(at)
		f.arrived[other.LocalIndex] = true
		f.arrived[silent.LocalIndex] = silent.LocalIndex >= firstIndex+2
	})
	f.want("one tunnel is silent", "0.5 10.20.30.11")
	if !slices.Equal(f.closed, []string{"100 102"}) {
		t.Errorf("closed: %q", f.closed)
	}
	if len(f.watched) != 0 || len(f.indexes) != 0 {
		t.Error("the tunnels are watched for ever")
	}
	if log := f.log.take(); strings.Count(log, "\n") != 1 || !strings.Contains(log, `msg="The network has changed, beginning a new handshake" vpnAddr=10.20.30.11 reason=silence`) {
		t.Error(log)
	}
}

// TestRenewUnused: a tunnel that nobody uses causes nothing, and is renewed when somebody uses it at last.
func TestRenewUnused(t *testing.T) {
	f := newRenewFixture(t, "10.20.30.11")
	f.isIdle = true
	looks := 0
	f.change()
	f.run(time.Hour, func(time.Duration) { looks++ })
	f.want("unused")
	if looks > 3800 {
		t.Errorf("%d looks in an hour", looks)
	}
	f.run(2*time.Second, f.sending)
	if len(f.created) != 1 || f.now-f.changed > time.Hour+3*time.Second {
		t.Errorf("used after an hour: %q", f.created)
	}
}

// TestRenewLastPacket: one packet without an answer means nothing in a tunnel that works.
func TestRenewLastPacket(t *testing.T) {
	for name, c := range map[string]struct {
		sent, heard []int // looks
		want        []string
	}{
		"request and answer":              {[]int{3}, []int{5}, nil},
		"answer after 0.4 s":              {[]int{3}, []int{7}, nil},
		"no answer":                       {[]int{3}, nil, []string{"0.8 10.20.30.11"}},
		"last packet":                     {[]int{3, 6}, []int{5}, nil},
		"last packet at the same look":    {[]int{3, 5}, []int{5}, nil},
		"silent after the first answer":   {[]int{3, 6, 9}, []int{5}, []string{"1.1 10.20.30.11"}},
		"second packet after the silence": {[]int{3, 6, 20}, []int{5}, []string{"2.0 10.20.30.11"}},
		"only the peer sends":             {nil, []int{2, 3, 4, 5, 6, 7, 8}, nil},
	} {
		f := newRenewFixture(t, "10.20.30.11")
		f.isIdle = true
		look := 0
		f.change()
		f.run(5*time.Second, func(time.Duration) {
			if slices.Contains(c.sent, look) {
				f.hosts[0].MessageCounter++
			}
			if slices.Contains(c.heard, look) {
				f.arrived[firstIndex] = true
			}
			look++
		})
		f.want(name, c.want...)
	}
}

// TestRenewBackToOldTunnel: one of the two nodes takes the old tunnel again, see shouldSwapPrimary in Nebula.
// This needs a lost message, or a tunnel that is even older.
func TestRenewBackToOldTunnel(t *testing.T) {
	// The peer does. Its answers go nowhere until there is a new tunnel again.
	f := newRenewFixture(t, "10.20.30.11")
	h := f.hosts[0]
	f.onCreate = f.renewed
	f.change()
	f.run(time.Minute, func(at time.Duration) {
		f.sending(at)
		f.arrived[h.LocalIndex] = h.LocalIndex == firstIndex+1 && at < 3*time.Second || h.LocalIndex == firstIndex+2
	})
	f.want("the peer goes back", "0.5 10.20.30.11", "3.5 10.20.30.11")

	// The phone does.
	f = newRenewFixture(t, "10.20.30.11")
	h = f.hosts[0]
	f.onCreate = f.renewed
	isBack := false
	f.change()
	f.run(time.Minute, func(at time.Duration) {
		if at >= 3*time.Second && !isBack {
			h.LocalIndex, isBack = firstIndex, true
		}
		f.sending(at)
		f.arrived[h.LocalIndex] = h.LocalIndex != firstIndex
	})
	f.want("the phone goes back", "0.5 10.20.30.11", "3.6 10.20.30.11")
}

// TestRenewBackAtOnce: Nebula goes back before the node has looked for the new tunnel.
func TestRenewBackAtOnce(t *testing.T) {
	f := newRenewFixture(t, "10.20.30.11")
	older := *f.hosts[0]
	older.LocalIndex = 7
	f.unused = []nebula.ControlHostInfo{older} // from a time before the change
	f.onCreate = func(h *nebula.ControlHostInfo) {
		second := *h
		f.renewed(&second)
		f.unused = append(f.unused, second)
	}
	f.change()
	f.run(time.Minute, func(at time.Duration) {
		f.sending(at)
		f.arrived[f.hosts[0].LocalIndex] = f.hosts[0].LocalIndex != firstIndex
	})
	f.want("back at once", "0.5 10.20.30.11")
	if !slices.Equal(f.closed, []string{"100 101"}) {
		t.Errorf("closed: %q", f.closed)
	}
}

// TestRenewDifferentTunnels: both nodes may send through different tunnels that work.
func TestRenewDifferentTunnels(t *testing.T) {
	f := newRenewFixture(t, "10.20.30.11")
	h := f.hosts[0]
	f.onCreate = f.renewed
	f.change()
	f.run(3*time.Second, func(at time.Duration) {
		f.sending(at)
		f.arrived[h.LocalIndex] = h.LocalIndex != firstIndex
	})
	f.renewed(h) // by the peer
	f.run(time.Minute, func(at time.Duration) {
		f.sending(at)
		f.arrived[firstIndex+1] = true
	})
	f.want("answers through another tunnel", "0.5 10.20.30.11")
}

// TestRenewSlowPeer: a tunnel that was only slow is not taken for a dead one later.
func TestRenewSlowPeer(t *testing.T) {
	f := newRenewFixture(t, "10.20.30.11")
	h := f.hosts[0]
	f.change()
	f.run(time.Minute, func(at time.Duration) {
		f.sending(at)
		f.arrived[h.LocalIndex] = at > 700*time.Millisecond
	})
	f.want("slow", "0.5 10.20.30.11")
	// The handshake succeeds after the answer.
	f = newRenewFixture(t, "10.20.30.11")
	h = f.hosts[0]
	f.change()
	f.run(3*time.Second, func(at time.Duration) {
		f.sending(at)
		f.arrived[h.LocalIndex] = at > 700*time.Millisecond
		if at > time.Second && h.LocalIndex == firstIndex {
			f.renewed(h)
		}
	})
	if len(f.closed) != 0 {
		t.Errorf("a tunnel that works was closed: %q", f.closed)
	}
}

// TestRenewLimits: no peer, no network, many peers, many calls.
func TestRenewLimits(t *testing.T) {
	f := newRenewFixture(t, "10.20.30.11")
	f.change()
	f.run(time.Minute, f.sending)
	f.want("no handshake succeeds", "0.5 10.20.30.11", "7.5 10.20.30.11", "14.5 10.20.30.11", "21.5 10.20.30.11", "28.5 10.20.30.11")
	if log := f.log.take(); f.asked > 61 || strings.Count(log, "\n") != 1 {
		t.Errorf("asked %d times, log %s", f.asked, log)
	}

	f = newRenewFixture(t, "10.20.30.11")
	f.onCreate = f.renewed
	f.change()
	f.run(time.Minute, f.sending)
	if len(f.created) != 4 {
		t.Errorf("handshakes that do not help: %q", f.created)
	}

	// Nebula gives up the old tunnel and begins anew with the next packet.
	f = newRenewFixture(t, "10.20.30.11")
	f.change()
	f.run(10*time.Second, func(at time.Duration) {
		f.sending(at)
		if at > 2*time.Second {
			f.hosts = nil
		}
	})
	f.want("the tunnel is gone", "0.5 10.20.30.11")
	if len(f.watched) != 0 {
		t.Error("it is still watched")
	}

	var peers []string
	for i := range 100 {
		peers = append(peers, fmt.Sprintf("10.20.30.%d", i+1))
	}
	f = newRenewFixture(t, peers...)
	f.onCreate = f.renewed
	f.change()
	f.run(600*time.Millisecond, f.sending)
	if len(f.created) != maxAtOnce {
		t.Errorf("%d handshakes in one look", len(f.created))
	}
	works := func(at time.Duration) {
		f.sending(at)
		for _, h := range f.hosts {
			f.arrived[h.LocalIndex] = h.LocalIndex >= firstIndex+100
		}
	}
	f.run(3*time.Second, works)
	if len(f.created) != 100 {
		t.Errorf("%d handshakes for 100 peers", len(f.created))
	}

	f = newRenewFixture(t, "10.20.30.11")
	f.onCreate = f.renewed
	all := 0
	count := func(at time.Duration) {
		f.sending(at)
		f.arrived[f.hosts[0].LocalIndex] = f.hosts[0].LocalIndex != firstIndex
	}
	for range 50 { // 5 seconds
		f.change()
		f.run(100*time.Millisecond, count)
		all += len(f.created)
	}
	f.change()
	f.run(5*time.Second, count)
	if all += len(f.created); all != 1 {
		t.Errorf("%d handshakes after many calls", all)
	}
}

// TestRenewSecondCall: Android often reports the same change twice, one second apart.
func TestRenewSecondCall(t *testing.T) {
	works := func(f *renewFixture) func(time.Duration) {
		return func(at time.Duration) {
			f.sending(at)
			index := f.hosts[0].LocalIndex
			f.arrived[index] = index != firstIndex
		}
	}
	f := newRenewFixture(t, "10.20.30.11")
	f.onCreate = f.renewed
	f.change()
	f.run(time.Second, works(f))
	f.want("first call", "0.5 10.20.30.11")
	f.change()
	f.run(time.Minute, works(f))
	f.want("second call")

	// The first one came too early. Its handshake goes on, and if Nebula gives up just then, the next one
	// begins soon.
	f = newRenewFixture(t, "10.20.30.11")
	f.change()
	f.run(7*time.Second, works(f))
	f.want("too early", "0.5 10.20.30.11")
	f.change()
	f.onCreate = f.renewed
	f.run(time.Minute, works(f))
	f.want("second call after an early one", "0.5 10.20.30.11")
	if !slices.Equal(f.closed, []string{"100 101"}) {
		t.Errorf("closed: %q", f.closed)
	}
}

func TestRenewRelayed(t *testing.T) {
	f := newRenewFixture(t, "10.20.30.11")
	h := f.hosts[0]
	direct := h.CurrentRemote
	h.CurrentRemote = netip.AddrPort{}
	works := func(at time.Duration) { f.sending(at); f.arrived[h.LocalIndex] = true }
	f.isIdle = true
	f.change()
	f.run(3*time.Second, nothing)
	f.want("unused")
	f.run(2*time.Second, works)
	f.want("in use", "3.0 10.20.30.11")
	f.change()
	f.run(20*time.Second, works)
	f.want("second call")
	f.change()
	f.run(5*time.Second, works)
	f.want("call much later", "0.0 10.20.30.11")
	if log := f.log.take(); strings.Count(log, "reason=relayed") != 2 {
		t.Error(log)
	}
	h.CurrentRemote = direct
	f.now += time.Minute
	f.change()
	f.run(5*time.Second, works)
	f.want("direct")
}

// TestRenewBecomesRelayed: the relay was faster than hole punching, so there is a second attempt later.
func TestRenewBecomesRelayed(t *testing.T) {
	for name, c := range map[string]struct {
		isDirectLater bool
		secondCall    bool
		want          []string
	}{
		"direct later":         {true, false, []string{"0.5 10.20.30.11", "2.6 10.20.30.11"}},
		"never direct":         {false, false, []string{"0.5 10.20.30.11", "2.6 10.20.30.11"}},
		"never, called again":  {false, true, []string{"1.6 10.20.30.11"}}, // since the second call
		"direct, called again": {true, true, []string{"1.6 10.20.30.11"}},
	} {
		f := newRenewFixture(t, "10.20.30.11")
		h := f.hosts[0]
		direct := h.CurrentRemote
		f.onCreate = func(h *nebula.ControlHostInfo) {
			h.CurrentRemote = netip.AddrPort{}
			if c.isDirectLater && h.LocalIndex != firstIndex {
				h.CurrentRemote = direct
			}
			f.renewed(h)
		}
		works := func(at time.Duration) {
			f.sending(at)
			f.arrived[h.LocalIndex] = h.LocalIndex != firstIndex
		}
		f.change()
		if c.secondCall {
			f.run(time.Second, works)
			f.change()
		}
		f.run(time.Minute, works)
		f.want(name, c.want...)
	}
}

// TestRenewWatched: which tunnels are watched.
func TestRenewWatched(t *testing.T) {
	f := newRenewFixture(t, "10.20.30.1", "10.20.30.11", "10.20.30.12")
	f.hosts[0].CurrentRelaysThroughMe = []netip.Addr{netip.MustParseAddr("10.20.30.50")}
	f.hosts[1].VpnAddrs = append(f.hosts[1].VpnAddrs, netip.MustParseAddr("fd00::11")) // is in the list twice
	f.change()
	if want := []uint32{firstIndex + 1, firstIndex + 2}; !slices.Equal(f.indexes, want) {
		t.Errorf("watched: %d", f.indexes)
	}
	f.run(3*time.Second, f.sending)
	f.want("without the one that carries others", "0.5 10.20.30.11", "0.5 10.20.30.12")
}

// TestRenewInUse: a tunnel that was in use before the change is tested, so that it works again also if only
// the peer has something to send.
func TestRenewInUse(t *testing.T) {
	f := newRenewFixture(t, "10.20.30.11")
	f.onCreate = f.renewed
	f.change()
	f.run(time.Minute, func(time.Duration) { f.arrived[firstIndex+1] = true })
	f.want("no answer", "0.5 10.20.30.11")

	f = newRenewFixture(t, "10.20.30.11")
	f.change()
	f.arrived[firstIndex] = true
	f.run(time.Minute, nothing)
	f.want("answer")
}

// TestRenewRun: one goroutine at most, which ends, and a call while it waits for long.
func TestRenewRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRenewFixture(t, "10.20.30.11")
		f.isIdle = true
		began := time.Now()
		f.uptime = func() time.Duration { return time.Hour + time.Since(began) }
		done := make(chan bool, 1)
		begin := func(ctx context.Context) {
			if !f.rebind() {
				t.Fatal("the goroutine is not needed")
			}
			go func() { f.renewer.run(ctx); done <- true }()
		}
		ctx, cancel := context.WithCancel(t.Context())
		begin(ctx)
		time.Sleep(busyTime + 1500*time.Millisecond) // now it looks once a second
		synctest.Wait()
		f.isIdle = false
		if f.rebind() {
			t.Error("a second goroutine")
		}
		time.Sleep(700 * time.Millisecond)
		synctest.Wait()
		f.mu.Lock()
		f.want("soon after the second call", "0.6 10.20.30.11")
		f.hosts = nil
		f.mu.Unlock()
		<-done

		if f.rebind() {
			t.Error("a goroutine without a tunnel")
		}
		f.hosts = newRenewFixture(t, "10.20.30.12").hosts
		begin(ctx)
		cancel()
		<-done
	})
}

// pairOfNodes returns a lighthouse and a phone with a tunnel to it.
func pairOfNodes(t *testing.T) (lighthouse, phone *meshNode) {
	t.Helper()
	a := newAuthority(t)
	key := must[*codec.Key](t)(codec.Derive([codec.KeyLen]byte{1}))
	port := freePort(t)
	lighthouse = newMeshNode(t, a, key, "lighthouse.bok", "10.20.30.1", fmt.Sprintf("listen: {host: 127.0.0.1, port: %d}\nlighthouse: {am_lighthouse: true}\n", port))
	lighthouse.Node = lighthouse.fixture.start()
	phone = newMeshNode(t, a, key, "phone", "10.20.30.7", "listen: {host: 127.0.0.1, port: 0}\nlighthouse: {hosts: [10.20.30.1], interval: 1}\n"+
		fmt.Sprintf("static_host_map: {10.20.30.1: ['127.0.0.1:%d']}\n", port))
	phone.Node = phone.fixture.start()
	waitFor(t, "a tunnel", func() bool { return len(phone.Control().ListHostmapIndexes(false)) == 1 })
	return lighthouse, phone
}

func waitFor(t *testing.T, what string, condition func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !condition(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("no %s", what)
		}
	}
}

// TestRebindWithTunnel: between real nodes, a call without a change does no harm, and a node can stop while
// its tunnels are watched.
func TestRebindWithTunnel(t *testing.T) {
	_, phone := pairOfNodes(t)
	before := phone.Control().ListHostmapIndexes(false)[0]
	for range 3 {
		phone.Control().RebindUDPServer() // sends something, which is answered
		phone.Rebind()
		time.Sleep(time.Second)
	}
	after := phone.Control().ListHostmapIndexes(false)
	if len(after) != 1 || after[0].LocalIndex != before.LocalIndex {
		t.Error("a tunnel that works was replaced")
	}
	if len(after) == 1 && after[0].MessageCounter == before.MessageCounter {
		t.Error("the tunnel was not in use")
	}
	if log := phone.fixture.log.take(); strings.Contains(log, "The network has changed") {
		t.Error(log)
	}
}

// TestTestTunnelsInUse: the peer answers in a tunnel with traffic, and there is no packet in the others.
func TestTestTunnelsInUse(t *testing.T) {
	_, phone := pairOfNodes(t)
	sent := func() uint64 { return phone.Control().ListHostmapIndexes(false)[0].MessageCounter }
	phone.Control().RebindUDPServer() // sends something
	before := sent()
	phone.Control().TestTunnelsInUse()
	if sent() != before+1 {
		t.Errorf("%d packets in a tunnel in use", sent()-before)
	}
}

// TestCloseTunnelThrough: the old tunnel ends on both sides, and the new one stays.
func TestCloseTunnelThrough(t *testing.T) {
	lighthouse, phone := pairOfNodes(t)
	peer := netip.MustParseAddr("10.20.30.1")
	primary := func() nebula.ControlHostInfo { return *phone.Control().GetHostInfoByVpnAddr(peer, false) }
	old := primary()
	phone.Control().CreateTunnel(peer)
	waitFor(t, "second tunnel", func() bool { return primary().LocalIndex != old.LocalIndex })
	present := primary()
	for _, c := range [][2]uint32{{1, present.LocalIndex}, {old.LocalIndex, 1}, {old.LocalIndex, old.LocalIndex}} {
		phone.Control().CloseTunnelThrough(c[0], c[1])
	}
	if n := len(phone.Control().ListHostmapIndexes(false)); n != 2 {
		t.Fatalf("%d tunnels after calls that name no pair of tunnels", n)
	}
	phone.Control().CloseTunnelThrough(old.LocalIndex, present.LocalIndex)
	waitFor(t, "end at the peer", func() bool { return len(lighthouse.Control().ListHostmapIndexes(false)) == 1 })
	for name, c := range map[string]struct {
		n    *meshNode
		want uint32
	}{"phone": {phone, present.LocalIndex}, "lighthouse": {lighthouse, present.RemoteIndex}} {
		if left := c.n.Control().ListHostmapIndexes(false); len(left) != 1 || left[0].LocalIndex != c.want {
			t.Errorf("%s: %d tunnels", name, len(left))
		}
	}
	phone.fixture.stop(phone.Node)
	phone.Control().CloseTunnelThrough(present.LocalIndex, old.LocalIndex) // does nothing
	phone.Control().TestTunnelsInUse()
}
