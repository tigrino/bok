package node

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log/slog"
	mathrand "math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/slackhq/nebula/cert"

	"github.com/tigrino/bok/internal/names"
)

// phoneFixture is a nameFetcher with lighthouses made of functions. It runs in a bubble of
// synctest, in which time passes only while everybody waits.
type phoneFixture struct {
	*nameFetcher
	t       *testing.T
	log     logBuffer
	set     *names.Settings
	pool    *cert.CAPool
	hosts   []netip.Addr
	answers map[netip.Addr]func(message []byte) []byte // while it runs, only with setAnswer
	tunnels atomic.Pointer[netip.Addr]                 // the only lighthouse with a tunnel
	start   time.Time
	slept   atomic.Int64 // time during which the phone was asleep and its timers stood still
	stop    context.CancelFunc

	mu   sync.Mutex
	sent []string // each request with its time
	told int      // calls of onLists
}

var (
	one = netip.MustParseAddr("10.20.30.1")
	two = netip.MustParseAddr("10.20.30.2")
)

func newPhoneFixture(t *testing.T, a *authority, stored names.Lists, hosts ...netip.Addr) *phoneFixture {
	p := &phoneFixture{
		t: t, set: names.Default(), pool: a.pool(), hosts: hosts, start: time.Now(),
		answers: make(map[netip.Addr]func([]byte) []byte),
	}
	f := newNameFetcher(slog.New(slog.NewTextHandler(&p.log, &slog.HandlerOptions{Level: slog.LevelDebug})), stored)
	p.nameFetcher = f
	f.uptime = func() time.Duration { return time.Since(p.start) + time.Duration(p.slept.Load()) + 1000*time.Hour } // the computer runs for a while
	f.random = rand.Reader
	f.hasTunnel = func(addr netip.Addr) bool { a := p.tunnels.Load(); return a != nil && *a == addr }
	f.settings = func() *names.Settings { return p.set }
	f.requestLen = func() int { return names.RequestLen }
	f.onLists = func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.told++
	}
	f.makeTable = func(lists names.Lists) *names.Table {
		return names.NewTable(p.set, []netip.Prefix{netip.MustParsePrefix("10.20.30.7/24")}, nil, p.pool, lists)
	}
	f.send = func(to netip.Addr, message []byte) {
		p.mu.Lock()
		p.sent = append(p.sent, fmt.Sprintf("%s %v", to, time.Since(p.start).Truncate(time.Millisecond)))
		answer := p.answers[to]
		p.mu.Unlock()
		if answer != nil {
			if r := answer(message); r != nil {
				f.handle([]netip.Addr{to}, r)
			}
		}
	}
	return p
}

func (p *phoneFixture) run() {
	p.configure(p.hosts)
	ctx, cancel := context.WithCancel(p.t.Context())
	p.stop = cancel
	go p.nameFetcher.run(ctx)
	synctest.Wait()
}

func (p *phoneFixture) setAnswer(addr netip.Addr, answer func(message []byte) []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.answers[addr] = answer
}

// sleep also waits until everything that happens at the end of this time is over.
func (p *phoneFixture) sleep(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

// wait waits for the channel and returns how long it took.
func (p *phoneFixture) wait(c <-chan struct{}) time.Duration {
	p.t.Helper()
	if c == nil {
		return -1
	}
	begin := time.Now()
	<-c
	d := time.Since(begin)
	synctest.Wait()
	return d
}

func (p *phoneFixture) states() string {
	var all []string
	for _, l := range p.lighthouses() {
		all = append(all, fmt.Sprint(l.State, " ", l.Certificates))
	}
	return strings.Join(all, ", ")
}

func (p *phoneFixture) wantAsked(what string, want ...string) {
	p.t.Helper()
	if sent := p.takeSent(); !slices.Equal(sent, want) {
		p.t.Errorf("%s: %q\nwant %q", what, sent, want)
	}
}

// takeSent returns the requests since the last call.
func (p *phoneFixture) takeSent() []string {
	synctest.Wait()
	p.mu.Lock()
	defer p.mu.Unlock()
	sent := p.sent
	p.sent = nil
	return sent
}

func (p *phoneFixture) toldTimes() int {
	synctest.Wait()
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.told
}

func (p *phoneFixture) knows(name string) bool {
	table := p.table.Load()
	return table != nil && table.Lookup(name, time.Now()).Kind == names.Known
}

func listOf(t *testing.T, certificates ...cert.Certificate) *names.List {
	t.Helper()
	var data []byte
	for _, c := range certificates {
		b := must[[]byte](t)(c.Marshal())
		data = append(data, byte(c.Version()))
		data = binary.BigEndian.AppendUint16(data, uint16(len(b)))
		data = append(data, b...)
	}
	l, _, err := names.ParseList(data)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func serve(l *names.List) func([]byte) []byte {
	return func(message []byte) []byte { return names.Answer(l, message) }
}

func TestFetchFirstRound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		p := newPhoneFixture(t, a, nil, one, two)
		p.answers[one] = serve(listOf(t, a.member("nas.bok", "10.20.30.5", -1, 1)))
		p.tunnels.Store(&two) // it has version 1.0.0
		p.run()
		defer p.stop()
		p.wantAsked("start", "10.20.30.1 0s", "10.20.30.2 0s")
		if !p.knows("nas.bok") || p.states() != "current 1, asking 0" || p.toldTimes() != 1 || p.changed.Load() != 1 {
			t.Errorf("%s, told %d times", p.states(), p.toldTimes())
		}
		// The other one could know more, so a name that is missing waits, but only until 2 seconds
		// after the beginning.
		p.sleep(500 * time.Millisecond)
		if d := p.wait(p.refresh(true)); d != 1500*time.Millisecond {
			t.Errorf("waited %v", d)
		}
		if p.refresh(true) != nil {
			t.Error("a second wait")
		}
		p.sleep(20 * time.Second)
		p.wantAsked("silent", "10.20.30.2 1s", "10.20.30.2 3s")
		if p.states() != "current 1, silent 0" {
			t.Error(p.states())
		}
		if text := p.log.take(); !strings.Contains(text, `level=DEBUG msg="No list of names from a lighthouse" lighthouse=10.20.30.2 state=silent`) ||
			!strings.Contains(text, `msg="List of names changed" hosts=1 lighthouse=10.20.30.1`) {
			t.Error(text)
		}

		// Nothing happens by itself, and not before 30 seconds.
		p.sleep(7900 * time.Millisecond)
		if p.refresh(true) != nil {
			t.Error("a round after 29.9 seconds")
		}
		p.sleep(24 * time.Hour)
		p.wantAsked("later")
		// A known name renews a list that is older than one hour.
		if d := p.wait(p.refresh(false)); d != 2*time.Second {
			t.Errorf("waited %v in the second round", d)
		}
		if sent := p.takeSent(); len(sent) != 3 || p.toldTimes() != 1 {
			t.Errorf("%q, told %d times", sent, p.toldTimes())
		}
		// The silent lighthouse does not count any more.
		p.sleep(31 * time.Second)
		p.takeSent()
		if d := p.wait(p.refresh(true)); d != 0 || p.refresh(true) != nil {
			t.Errorf("waited %v for a lighthouse that never answers", d)
		}
		p.sleep(31 * time.Second)
		p.takeSent()
		if p.refresh(false) != nil {
			t.Error("a round for a list that is not old")
		}
		p.wantAsked("not old")
		p.refresh(true)
		if sent := p.takeSent(); len(sent) != 2 {
			t.Errorf("%q", sent)
		}
	})
}

// TestFetchLateTunnel: a lookup during the first second gets the name as soon as the list is there.
func TestFetchLateTunnel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		p := newPhoneFixture(t, a, nil, one)
		l := listOf(t, a.member("nas.bok", "10.20.30.5", -1, 1))
		// Nebula keeps the request until the tunnel is up.
		p.answers[one] = func(message []byte) []byte {
			message = slices.Clone(message)
			time.AfterFunc(700*time.Millisecond, func() { p.nameFetcher.handle([]netip.Addr{one}, names.Answer(l, message)) })
			return nil
		}
		p.run()
		defer p.stop()
		if d := p.wait(p.refresh(true)); d != 700*time.Millisecond || !p.knows("nas.bok") {
			t.Errorf("waited %v", d)
		}
		if p.refresh(true) != nil {
			t.Error("waits although everybody has answered")
		}
		p.sleep(time.Minute)
		p.wantAsked("one request is enough", "10.20.30.1 0s")
	})
}

// TestFetchPause: without a network, the next round may follow after 8 seconds. A lighthouse of
// version 1.0.0 has a tunnel and does not answer, so it is asked only every 30 seconds.
func TestFetchPause(t *testing.T) {
	for name, c := range map[string]struct {
		tunnel, answers bool
		want            time.Duration
	}{"no network": {false, false, 8 * time.Second}, "1.0.0": {true, false, 30 * time.Second}, "answered": {false, true, 30 * time.Second}} {
		for _, missing := range []bool{true, false} {
			synctest.Test(t, func(t *testing.T) {
				a := newAuthority(t)
				p := newPhoneFixture(t, a, nil, one, two)
				if c.answers {
					p.answers[one] = serve(listOf(t))
				}
				if c.tunnel {
					p.tunnels.Store(&two)
				}
				p.run()
				defer p.stop()
				p.sleep(c.want - time.Second)
				p.takeSent()
				p.refresh(missing)
				p.wantAsked(name + ", too early")
				p.tunnels.Store(nil) // only the round before counts
				p.sleep(time.Second)
				p.refresh(missing)
				want := 2
				if c.answers && !missing {
					want = 0 // the list is not old
				}
				if sent := p.takeSent(); len(sent) != want {
					t.Errorf("%s, missing %v: %q", name, missing, sent)
				}
				if c.tunnel {
					p.sleep(8 * time.Second)
					p.takeSent()
					if p.refresh(missing); len(p.takeSent()) != 2 {
						t.Errorf("%s, missing %v: the tunnel has ended", name, missing)
					}
				}
			})
		}
	}
}

// begins returns when rounds have begun since the last call, by the first requests to a lighthouse.
func (p *phoneFixture) begins(addr netip.Addr) (seconds []int) {
	p.t.Helper()
	last := -100 * time.Second
	for _, text := range p.takeSent() {
		to, at, _ := strings.Cut(text, " ")
		d := must[time.Duration](p.t)(time.ParseDuration(at))
		if to == addr.String() && d-last > 4*time.Second {
			seconds = append(seconds, int(d/time.Second))
			last = d
		}
	}
	return seconds
}

func (p *phoneFixture) wantBegins(what string, addr netip.Addr, want ...int) {
	p.t.Helper()
	if got := p.begins(addr); !slices.Equal(got, want) {
		p.t.Errorf("%s: rounds after %v seconds, want %v", what, got, want)
	}
}

// TestFetchWithoutLookups: the phone starts without a network, and nobody looks up a name.
func TestFetchWithoutLookups(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		p := newPhoneFixture(t, a, nil, one)
		list := serve(listOf(t, a.member("nas.bok", "10.20.30.5", -1, 1)))
		p.answers[one] = func(message []byte) []byte {
			if time.Since(p.start) < 25*time.Minute {
				return nil
			}
			return list(message)
		}
		p.run()
		defer p.stop()
		p.sleep(25*time.Minute - time.Second)
		p.wantBegins("without a network", one, 0, 8, 38, 158, 758, 1358)
		p.sleep(20 * time.Minute)
		p.wantBegins("after the first list", one, 1958)
		if !p.knows("nas.bok") {
			t.Error(p.states())
		}
	})
}

// TestFetchOldLighthouses: one of version 1.0.0 must not stop the search for a newer one, but if there
// are no others, the rounds end.
func TestFetchOldLighthouses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		p := newPhoneFixture(t, a, nil, one, two)
		p.tunnels.Store(&one)
		p.answers[two] = func(message []byte) []byte {
			if time.Since(p.start) < 3*time.Minute {
				return nil
			}
			return names.Answer(listOf(t, a.member("nas.bok", "10.20.30.5", -1, 1)), message)
		}
		p.run()
		defer p.stop()
		p.sleep(9 * time.Second)
		if d := p.wait(p.refresh(true)); d != -1 {
			t.Errorf("waited %v", d)
		}
		p.sleep(time.Hour)
		p.wantBegins("one of each version", two, 0, 30, 60, 180)
		if p.states() != "silent 0, current 1" {
			t.Error(p.states())
		}
	})
	synctest.Test(t, func(t *testing.T) {
		p := newPhoneFixture(t, newAuthority(t), nil, one)
		p.tunnels.Store(&one)
		p.run()
		defer p.stop()
		if d := p.wait(p.refresh(true)); d != 2*time.Second {
			t.Errorf("waited %v in the first round", d)
		}
		p.sleep(20 * time.Minute)
		p.wantBegins("only 1.0.0", one, 0, 30, 630)
		p.refresh(true)
		if p.refresh(true) != nil {
			t.Error("waits for a lighthouse of version 1.0.0")
		}
		p.sleep(time.Minute)
		p.takeSent()
		p.rebind()
		if sent := p.takeSent(); len(sent) != 1 {
			t.Errorf("%q", sent)
		}
		// It gets the new version.
		p.setAnswer(one, serve(listOf(t)))
		p.sleep(time.Minute)
		p.refresh(true)
		p.setAnswer(one, nil)
		p.sleep(time.Minute)
		if d := p.wait(p.refresh(true)); d != 2*time.Second || p.states() != "asking 0" {
			t.Errorf("waited %v, %s", d, p.states())
		}
	})
}

// TestFetchSearch covers all combinations of lighthouses, with a change of network after 1000 seconds.
// one was there at the start. two was there as well, or came with a reload after 10 seconds, together
// with one or in its place.
func TestFetchSearch(t *testing.T) {
	const answers, old, away = "answers", "old", "away" // old is version 1.0.0, away has no tunnel
	for _, c := range []struct {
		one, two string
		reload   string // the lighthouses after 10 seconds, or "" for no reload
		want     []int  // rounds in the first 30 minutes in which two is asked
	}{
		{answers, answers, "", []int{0}},
		{answers, old, "", []int{0}},
		{answers, away, "", []int{0}},
		{old, answers, "", []int{0}},
		{old, old, "", []int{0, 30, 630, 1000, 1030, 1630}},
		{old, away, "", []int{0, 30, 60, 180, 780, 1000, 1030, 1060, 1180, 1780}},
		{away, away, "", []int{0, 8, 38, 158, 758, 1000, 1008, 1038, 1158, 1758}},

		{answers, answers, "both", []int{10}},
		{answers, old, "both", []int{10, 40, 640, 1000, 1030, 1630}},
		{answers, away, "both", []int{10, 18, 48, 168, 768, 1000, 1008, 1038, 1158, 1758}},
		{old, answers, "both", []int{10}},
		{old, old, "both", []int{10, 40, 640, 1000, 1030, 1630}},
		{away, away, "both", []int{10, 18, 48, 168, 768, 1000, 1008, 1038, 1158, 1758}},

		{answers, answers, "two", []int{10}},
		{answers, old, "two", []int{10, 40, 640, 1000, 1030, 1630}},
		{answers, away, "two", []int{10, 18, 48, 168, 768, 1000, 1008, 1038, 1158, 1758}},
		{old, away, "two", []int{10, 18, 48, 168, 768, 1000, 1008, 1038, 1158, 1758}},
	} {
		synctest.Test(t, func(t *testing.T) {
			p := newPhoneFixture(t, newAuthority(t), nil, one)
			if c.reload == "" {
				p.hosts = []netip.Addr{one, two}
			}
			kinds := map[netip.Addr]string{one: c.one, two: c.two}
			for addr, kind := range kinds {
				if kind == answers {
					p.answers[addr] = serve(listOf(t))
				}
			}
			p.nameFetcher.hasTunnel = func(addr netip.Addr) bool { return kinds[addr] != away }
			p.run()
			defer p.stop()
			p.sleep(10 * time.Second)
			switch c.reload {
			case "both":
				p.configure([]netip.Addr{one, two})
			case "two":
				p.configure([]netip.Addr{two})
			}
			p.sleep(990 * time.Second)
			p.rebind()
			p.sleep(800 * time.Second)
			p.wantBegins(fmt.Sprintf("%s, %s, %q", c.one, c.two, c.reload), two, c.want...)
		})
	}
}

// TestFetchListRemoved: the search was over, and then a reload removes the only lighthouse with a list.
func TestFetchListRemoved(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		p := newPhoneFixture(t, a, nil, one, two)
		p.answers[one] = serve(listOf(t))
		p.run()
		defer p.stop()
		p.sleep(time.Hour)
		p.configure([]netip.Addr{two})
		p.sleep(3 * time.Second)
		p.setAnswer(two, serve(listOf(t, a.member("nas.bok", "10.20.30.5", -1, 1))))
		p.sleep(time.Minute)
		if !p.knows("nas.bok") {
			t.Error(p.states())
		}
	})
}

// TestFetchUselessData: a lighthouse sends much, but never a complete list. Its pause doubles with each
// attempt, also if somebody looks up names, and does not concern the others.
func TestFetchUselessData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		data := make([]byte, 0, 20000)
		for len(data) < 20000 {
			data = append(append(data, 9, 0x03, 0xe5), make([]byte, 997)...) // of an unknown version
		}
		l, _, err := names.ParseList(data)
		if err != nil {
			t.Fatal(err)
		}
		p := newPhoneFixture(t, newAuthority(t), nil, one)
		var isComplete atomic.Bool
		p.answers[one] = func(message []byte) []byte {
			if !isComplete.Load() && binary.BigEndian.Uint32(message[10:]) > 18000 {
				return nil
			}
			return names.Answer(l, message)
		}
		p.run()
		defer p.stop()
		// Two parts of 16 KiB: 1 minute, then twice as long each time.
		p.sleep(24 * time.Hour)
		want, at := []int{0}, 0
		for i, pause := 0, 60; ; i, pause = i+1, min(2*pause, 3600) {
			// The rounds without a cause are at least so far apart.
			at += max(pause, []int{8, 30, 120, 600}[min(i, 3)])
			if at >= 24*3600 {
				break
			}
			want = append(want, at)
		}
		p.wantBegins("nobody looks up a name", one, want...)

		p.rebind()
		p.sleep(5 * time.Minute)
		p.wantBegins("the pauses begin again", one, 24*3600, 24*3600+60, 24*3600+180)
		p.refresh(true)
		p.wantAsked("a lookup in the pause")

		isComplete.Store(true)
		p.sleep(15 * time.Minute)
		p.nameFetcher.mu.Lock()
		defer p.nameFetcher.mu.Unlock()
		if a := p.asked[0]; a.state != FetchCurrent || a.useless != 0 {
			t.Errorf("%s, useless %d", a.state, a.useless)
		}
	})
}

// TestFetchRandomSequences: whatever has happened, a phone gets the lists of all lighthouses that it is
// missing within 11 minutes after everything works, without a lookup, and does not ask too often.
func TestFetchRandomSequences(t *testing.T) {
	all := []netip.Addr{one, two, netip.MustParseAddr("10.20.30.3")}
	for seed := range uint64(400) {
		synctest.Test(t, func(t *testing.T) {
			a := newAuthority(t)
			short := serve(listOf(t, a.member("nas.bok", "10.20.30.5", -1, 10)))
			var members []cert.Certificate
			for i := range 8 {
				members = append(members, a.member(fmt.Sprint("n", i), fmt.Sprintf("10.20.30.%d", i+10), -1, 10))
			}
			long := serve(listOf(t, members...))
			r := mathrand.New(mathrand.NewPCG(seed, 1))
			var events []string
			note := func(format string, values ...any) { events = append(events, fmt.Sprintf(format, values...)) }
			var mu sync.Mutex
			answers := make(map[netip.Addr]func(message []byte) []byte)
			tunnels, requests, isOld := make(map[netip.Addr]bool), make(map[netip.Addr]int), make(map[netip.Addr]bool)
			change := func(addr netip.Addr) {
				mu.Lock()
				defer mu.Unlock()
				kind := r.IntN(5)
				tunnels[addr] = r.IntN(2) == 0
				answers[addr] = []func([]byte) []byte{
					func([]byte) []byte { return nil }, short, long,
					func(message []byte) []byte { b := short(message); b[len(b)-1]++; return b },
					func(message []byte) []byte { // breaks off after the first part
						if binary.BigEndian.Uint32(message[10:]) > 0 {
							return nil
						}
						return long(message)
					},
				}[kind]
				note("%v answers in way %d, tunnel %v", addr, kind, tunnels[addr])
			}
			choose := func() (hosts []netip.Addr) {
				for len(hosts) == 0 {
					for _, addr := range all {
						if r.IntN(2) == 0 {
							hosts = append(hosts, addr)
						}
					}
				}
				return hosts
			}
			for _, addr := range all {
				isOld[addr] = r.IntN(4) == 0
				change(addr)
			}
			hosts := choose()
			note("start with %v, old %v", hosts, isOld)
			p := newPhoneFixture(t, a, nil, hosts...)
			p.hasTunnel = func(addr netip.Addr) bool { mu.Lock(); defer mu.Unlock(); return tunnels[addr] }
			p.send = func(to netip.Addr, message []byte) {
				mu.Lock()
				requests[to]++
				answer := answers[to]
				mu.Unlock()
				if b := answer(message); b != nil && !isOld[to] {
					p.handle([]netip.Addr{to}, b)
				}
			}
			p.run()
			defer p.stop()
			for range r.IntN(9) {
				d := time.Duration(r.ExpFloat64() * float64([]time.Duration{3 * time.Second, 40 * time.Second, 10 * time.Minute}[r.IntN(3)]))
				p.sleep(d)
				note("after %v", d.Round(time.Millisecond))
				switch r.IntN(6) {
				case 0:
					change(all[r.IntN(3)])
				case 1:
					p.rebind()
					note("rebind")
				case 2:
					hosts = choose()
					p.configure(hosts)
					note("reload with %v", hosts)
				case 3:
					p.set = &names.Settings{Zone: "bok"}
					p.configure(hosts)
					p.sleep(time.Duration(r.IntN(20)) * time.Second)
					p.set = names.Default()
					p.configure(hosts)
					note("off and on")
				case 4:
					d := time.Duration(r.IntN(7200)) * time.Second
					p.slept.Add(int64(d))
					note("sleep of %v", d)
				case 5:
					p.refresh(r.IntN(2) == 0)
					note("lookup")
				}
			}
			mu.Lock()
			for _, addr := range all {
				answers[addr], tunnels[addr] = short, true
			}
			mu.Unlock()
			p.sleep(11 * time.Minute)
			p.nameFetcher.mu.Lock()
			_, hasList := p.lastList()
			isPossible := false
			for _, x := range p.asked {
				isPossible = isPossible || !isOld[x.addr]
				if x.added && !x.listed && !isOld[x.addr] {
					t.Errorf("seed %d: no list from %v, which was added: %s", seed, x.addr, strings.Join(events, "; "))
				}
			}
			p.nameFetcher.mu.Unlock()
			if isPossible && !hasList {
				t.Errorf("seed %d: no list: %s", seed, strings.Join(events, "; "))
			}
			mu.Lock()
			clear(requests)
			mu.Unlock()
			p.sleep(2 * time.Hour)
			mu.Lock()
			defer mu.Unlock()
			for addr, n := range requests {
				if n > 3*12 { // three for each round every 10 minutes
					t.Errorf("seed %d: %d requests to %v in 2 hours: %s", seed, n, addr, strings.Join(events, "; "))
				}
			}
		})
	}
}

// TestFetchUnchanged: a stored list that is still valid ends the search, and counts as renewed.
func TestFetchUnchanged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		l := listOf(t, a.member("nas.bok", "10.20.30.5", -1, 1))
		p := newPhoneFixture(t, a, names.Lists{one: l}, one)
		p.answers[one] = serve(l)
		p.run()
		defer p.stop()
		p.sleep(59 * time.Minute)
		p.refresh(false)
		p.wantAsked("within an hour", "10.20.30.1 0s")
		if p.states() != "current 1" || p.toldTimes() != 0 {
			t.Errorf("%s, told %d times", p.states(), p.toldTimes())
		}
	})
}

// TestFetchLatestList: the age of the lists is that of the latest one, whichever lighthouse sent it.
func TestFetchLatestList(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPhoneFixture(t, newAuthority(t), nil, one, two)
		p.answers[one] = serve(listOf(t))
		p.run()
		defer p.stop()
		p.sleep(50 * time.Minute)
		p.setAnswer(one, nil)
		p.setAnswer(two, serve(listOf(t)))
		p.refresh(true)
		p.sleep(15 * time.Minute)
		p.takeSent()
		p.refresh(false)
		p.wantAsked("65 minutes after the first list, 15 after the second")
		p.sleep(46 * time.Minute)
		p.refresh(false)
		p.wantAsked("61 minutes after the second", "10.20.30.1 1h51m0s", "10.20.30.2 1h51m0s")
	})
}

// TestFetchAnsweredIsNeverOld: a lighthouse that has answered does not have version 1.0.0, however long
// it is silent later. So lookups still wait for it.
func TestFetchAnsweredIsNeverOld(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPhoneFixture(t, newAuthority(t), nil, one)
		p.tunnels.Store(&one)
		p.answers[one] = serve(listOf(t))
		p.run()
		defer p.stop()
		p.setAnswer(one, nil)
		for i := range 5 {
			p.sleep(30 * time.Second)
			if d := p.wait(p.refresh(true)); d != 2*time.Second {
				t.Errorf("round %d: waited %v", i+1, d)
			}
		}
	})
}

// TestFetchFirstFree: a lighthouse that has to be left out for a while does not delay the search for the
// list of another one.
func TestFetchFirstFree(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPhoneFixture(t, newAuthority(t), nil, one, two)
		p.run()
		defer p.stop()
		p.nameFetcher.mu.Lock()
		p.asked[0].answered, p.asked[0].received = true, 4*pauseBytes // left out for 2 minutes
		p.nameFetcher.mu.Unlock()
		p.sleep(100 * time.Second)
		p.wantBegins("the other one", two, 0, 30, 60)
	})
}

// TestFetchAnsweredRests: the search for a lighthouse that was added does not bother one that has
// answered already.
func TestFetchAnsweredRests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPhoneFixture(t, newAuthority(t), nil, one)
		p.answers[one] = serve(listOf(t))
		p.run()
		defer p.stop()
		p.sleep(10 * time.Second)
		p.configure([]netip.Addr{one, two})
		p.sleep(3 * time.Minute)
		p.wantBegins("rounds after 10, 18, 48 and 168 seconds", one, 0, 48, 168)
	})
}

// TestFetchLaterRounds: lookups also wait in later rounds, as long as an answer can be expected.
func TestFetchLaterRounds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		p := newPhoneFixture(t, a, nil, one)
		p.run()
		defer p.stop()
		p.sleep(7900 * time.Millisecond)
		if p.refresh(true) != nil {
			t.Error("waits between two rounds")
		}
		p.setAnswer(one, func(message []byte) []byte {
			message = slices.Clone(message)
			time.AfterFunc(700*time.Millisecond, func() {
				p.nameFetcher.handle([]netip.Addr{one}, names.Answer(listOf(t, a.member("nas.bok", "10.20.30.5", -1, 1)), message))
			})
			return nil
		})
		p.sleep(100 * time.Millisecond)
		if d := p.wait(p.refresh(true)); d != 700*time.Millisecond || !p.knows("nas.bok") {
			t.Errorf("waited %v", d)
		}
	})
}

// TestFetchSleep: the phone sleeps in the middle of an attempt. Its timers stand still then.
func TestFetchSleep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		p := newPhoneFixture(t, a, nil, one)
		p.tunnels.Store(&one)
		p.run()
		defer p.stop()
		p.sleep(1500 * time.Millisecond)
		p.slept.Store(int64(10 * time.Minute))
		p.setAnswer(one, serve(listOf(t, a.member("nas.bok", "10.20.30.5", -1, 1))))
		p.takeSent()
		p.refresh(true)
		if synctest.Wait(); !p.knows("nas.bok") {
			t.Errorf("the first lookup after the sleep does not help: %s", p.states())
		}
	})
	// If a timer is the first to notice it, nothing follows about the version of the lighthouse.
	synctest.Test(t, func(t *testing.T) {
		p := newPhoneFixture(t, newAuthority(t), nil, one)
		p.tunnels.Store(&one)
		p.run()
		defer p.stop()
		p.sleep(1500 * time.Millisecond)
		p.slept.Store(int64(10 * time.Minute))
		p.tunnels.Store(nil)
		p.begins(one)
		p.sleep(time.Minute)
		p.wantBegins("after the sleep", one, 2, 32)
	})
	// Not after several times either.
	synctest.Test(t, func(t *testing.T) {
		p := newPhoneFixture(t, newAuthority(t), nil, one)
		p.tunnels.Store(&one)
		p.run()
		defer p.stop()
		for range 3 {
			p.sleep(1500 * time.Millisecond)
			p.slept.Add(int64(10 * time.Minute))
			p.sleep(time.Second) // a timer notices it, and the next round begins
		}
		if p.states() != "asking 0" || p.refresh(true) == nil {
			t.Errorf("%s, or a lookup does not wait for the lighthouse any more", p.states())
		}
	})
}

// TestFetchNewLighthouse: a reload with a lighthouse that was never asked begins a round.
func TestFetchNewLighthouse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		p := newPhoneFixture(t, a, nil, one)
		p.answers[one] = serve(listOf(t))
		p.answers[two] = serve(listOf(t, a.member("nas.bok", "10.20.30.5", -1, 1)))
		p.run()
		defer p.stop()
		p.sleep(time.Second)
		p.takeSent()
		p.configure([]netip.Addr{two})
		p.wantAsked("new", "10.20.30.2 1s")
		if !p.knows("nas.bok") {
			t.Error(p.states())
		}
		p.configure([]netip.Addr{two})
		p.wantAsked("the same")
	})
	// No rounds follow if the names are switched off before the first list.
	synctest.Test(t, func(t *testing.T) {
		p := newPhoneFixture(t, newAuthority(t), nil, one)
		p.run()
		defer p.stop()
		p.sleep(10 * time.Second)
		p.takeSent()
		p.set = &names.Settings{Zone: "bok"}
		p.configure(p.hosts)
		p.sleep(time.Hour)
		p.wantAsked("switched off")
	})
}

// TestFetchRebind: the network changes while the phone has no list.
func TestFetchRebind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPhoneFixture(t, newAuthority(t), nil, one)
		p.run()
		defer p.stop()
		p.sleep(3 * time.Second)
		p.rebind()
		p.rebind()
		p.sleep(97 * time.Second)
		p.wantBegins("in the first pause", one, 0, 8, 16, 46)
		p.rebind()
		p.wantAsked("at once", "10.20.30.1 1m40s")
		p.sleep(9 * time.Second)
		p.wantBegins("then from the beginning", one, 101, 108) // the first one is a repetition
	})
	// It is not lost if it comes in the pause, also after two silent attempts.
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		p := newPhoneFixture(t, a, nil, one)
		p.tunnels.Store(&one)
		p.run()
		defer p.stop()
		p.sleep(38 * time.Second)
		p.setAnswer(one, serve(listOf(t, a.member("nas.bok", "10.20.30.5", -1, 1))))
		p.rebind()
		p.sleep(23 * time.Second)
		p.wantBegins("in the long pause", one, 0, 30, 38)
		if !p.knows("nas.bok") {
			t.Error(p.states())
		}

		// The same with a list that is old: the network was away during the last round.
		p.sleep(2 * time.Hour)
		p.setAnswer(one, nil)
		p.refresh(true)
		p.sleep(8 * time.Second)
		p.takeSent()
		p.setAnswer(one, serve(listOf(t)))
		p.rebind()
		p.sleep(time.Minute)
		p.wantAsked("with an old list", "10.20.30.1 2h1m31s")

		// Also if the lighthouse has to be left out, because it has sent much before the transfer broke
		// off.
		p.nameFetcher.mu.Lock()
		p.asked[0].listed, p.asked[0].received = false, 3*pauseBytes
		p.nameFetcher.mu.Unlock()
		p.rebind()
		p.sleep(time.Minute)
		p.wantAsked("left out", "10.20.30.1 2h3m1s")
	})
	// Requests of an attempt in progress do not count after it, unless they are sent again.
	synctest.Test(t, func(t *testing.T) {
		p := newPhoneFixture(t, newAuthority(t), nil, one)
		p.tunnels.Store(&one)
		p.run()
		defer p.stop()
		p.sleep(4 * time.Second)
		p.rebind()
		p.sleep(3500 * time.Millisecond)
		p.nameFetcher.mu.Lock()
		defer p.nameFetcher.mu.Unlock()
		if a := p.asked[0]; a.state != FetchSilent || a.silent != 0 {
			t.Errorf("%s, silent %d", a.state, a.silent)
		}
	})
	// With a list, it is renewed only if it is old.
	synctest.Test(t, func(t *testing.T) {
		p := newPhoneFixture(t, newAuthority(t), nil, one)
		p.answers[one] = serve(listOf(t))
		p.run()
		defer p.stop()
		p.sleep(time.Hour)
		p.takeSent()
		p.rebind()
		p.wantAsked("not old")
		p.sleep(time.Minute)
		p.rebind()
		p.wantAsked("old", "10.20.30.1 1h1m0s")
	})
}

// TestFetchFirstList: a query looks again as soon as there is a new list, although another lighthouse
// has not answered yet.
func TestFetchFirstList(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		p := newPhoneFixture(t, a, nil, one, two)
		l := listOf(t, a.member("nas.bok", "10.20.30.5", -1, 1))
		p.answers[one] = func(message []byte) []byte {
			message = slices.Clone(message)
			time.AfterFunc(700*time.Millisecond, func() { p.nameFetcher.handle([]netip.Addr{one}, names.Answer(l, message)) })
			return nil
		}
		p.run()
		defer p.stop()
		if d := p.wait(p.refresh(true)); d != 700*time.Millisecond || p.states() != "current 1, asking 0" {
			t.Errorf("waited %v, %s", d, p.states())
		}
	})
}

// TestFetchKeepsAttempt: a new round asks the other lighthouses, but does not begin a slow transfer
// again. Otherwise it would never end while somebody looks up names.
func TestFetchKeepsAttempt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		var all []cert.Certificate
		for i := range 45 {
			all = append(all, a.member(fmt.Sprint("n", i), fmt.Sprintf("10.20.30.%d", i+1), -1, 1))
		}
		l := listOf(t, all...)
		p := newPhoneFixture(t, a, nil, one, two)
		var beginnings atomic.Int32
		p.answers[one] = func(message []byte) []byte {
			if binary.BigEndian.Uint32(message[10:]) == 0 {
				beginnings.Add(1)
			}
			message = slices.Clone(message)
			time.AfterFunc(6*time.Second, func() { p.nameFetcher.handle([]netip.Addr{one}, names.Answer(l, message)) })
			return nil
		}
		p.run()
		defer p.stop()
		p.sleep(29 * time.Second)
		p.takeSent()
		first := beginnings.Load() // with its repetitions
		p.sleep(500 * time.Millisecond)
		p.takeSent()
		p.sleep(500 * time.Millisecond)
		p.refresh(true)
		if sent := p.takeSent(); p.states() != "asking 0, asking 0" || !slices.Contains(sent, "10.20.30.2 30s") {
			t.Errorf("%s, %q", p.states(), sent)
		}
		p.sleep(65 * time.Second)
		if p.states() != "current 45, silent 0" || beginnings.Load() != first {
			t.Errorf("%s, begun again %d times", p.states(), beginnings.Load()-first)
		}
	})
}

// TestFetchTwoAddresses: one lighthouse has two addresses in lighthouse.hosts, and Nebula names both
// with each message.
func TestFetchTwoAddresses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		var all []cert.Certificate
		for i := range 30 {
			all = append(all, a.member(fmt.Sprint("n", i), fmt.Sprintf("10.20.30.%d", i+1), -1, 1))
		}
		l := listOf(t, all...)
		six := netip.MustParseAddr("2001:db8:1::1")
		p := newPhoneFixture(t, a, nil, one, six)
		sent := make(map[string]bool)
		for _, addr := range p.hosts {
			p.answers[addr] = func(message []byte) []byte {
				message = slices.Clone(message)
				if number := string(message[2:10]); sent[number] {
					t.Error("a reply was lost")
				} else {
					sent[number] = true
				}
				time.AfterFunc(200*time.Millisecond, func() { p.nameFetcher.handle(p.hosts, names.Answer(l, message)) })
				return nil
			}
		}
		p.run()
		defer p.stop()
		p.sleep(3 * time.Second)
		if p.states() != "current 30, current 30" {
			t.Error(p.states())
		}
	})
}

// TestFetchStrangers: messages of other members do not take the places of replies.
func TestFetchStrangers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		p := newPhoneFixture(t, a, nil, one)
		l := listOf(t, a.member("nas.bok", "10.20.30.5", -1, 1))
		p.answers[one] = func(message []byte) []byte {
			for range 100 {
				p.nameFetcher.handle([]netip.Addr{two}, message)
			}
			return names.Answer(l, message)
		}
		p.run()
		defer p.stop()
		p.wantAsked("one request is enough", "10.20.30.1 0s")
		if !p.knows("nas.bok") {
			t.Error(p.states())
		}
		// After the end of the attempt, the lighthouse does not take places either.
		p.nameFetcher.handle([]netip.Addr{one}, nil)
		if len(p.replies) != 0 {
			t.Error("a message is waiting")
		}
	})
}

// TestFetchMuchData: the next round comes later if the last one brought much data.
func TestFetchMuchData(t *testing.T) {
	for name, c := range map[string]struct {
		nodes  int
		broken bool // the hash is wrong, so there is no list
		want   time.Duration
	}{
		"one node": {1, false, 30 * time.Second}, "100 nodes": {100, false, time.Minute}, "330 nodes": {330, false, 2 * time.Minute},
		"650 nodes": {650, false, 4 * time.Minute}, "650 nodes, wrong hash": {650, true, 4 * time.Minute},
	} {
		synctest.Test(t, func(t *testing.T) {
			a := newAuthority(t)
			lists := make([]*names.List, 2)
			for i := range lists {
				var all []cert.Certificate
				for j := range c.nodes - i {
					all = append(all, a.member(fmt.Sprintf("node%04d.bok", j), fmt.Sprintf("10.20.%d.%d", 100+j/250, j%250+1), -1, 1))
				}
				lists[i] = listOf(t, all...)
			}
			t.Log(name, len(lists[0].Bytes()), "bytes")
			p := newPhoneFixture(t, a, nil, one)
			var present atomic.Pointer[names.List]
			present.Store(lists[0])
			p.answers[one] = func(message []byte) []byte {
				if !c.broken {
					return names.Answer(present.Load(), message)
				}
				// The lighthouse announces another hash than that of its list.
				const offset, hash = 10, 14
				message = slices.Clone(message)
				if good := lists[0].Hash(); binary.BigEndian.Uint32(message[offset:]) > 0 {
					copy(message[hash:], good[:])
				}
				r := slices.Clone(names.Answer(lists[0], message))
				r[hash]++
				return r
			}
			p.run()
			defer p.stop()
			p.takeSent()
			present.Store(lists[1])
			p.sleep(c.want - time.Second)
			p.refresh(true)
			p.wantAsked(name + ", too early")
			p.sleep(time.Second)
			p.refresh(true)
			if sent := p.takeSent(); len(sent) == 0 {
				t.Errorf("%s: no round, %s", name, p.states())
			}
			if want := map[bool]string{true: "failed 0", false: fmt.Sprint("current ", c.nodes-1)}[c.broken]; p.states() != want {
				t.Errorf("%s: %s", name, p.states())
			}
			if c.broken {
				return
			}
			// Then the list stays the same.
			p.sleep(c.want)
			p.refresh(true)
			p.wantAsked(name+", unchanged", fmt.Sprint("10.20.30.1 ", 2*c.want))
			p.sleep(30 * time.Second)
			p.refresh(true)
			p.wantAsked(name+", soon again", fmt.Sprint("10.20.30.1 ", 2*c.want+30*time.Second))
		})
	}
	for received, want := range map[int]time.Duration{0: 0, 16384: 0, 16385: time.Minute, 163840: 5 * time.Minute, 1 << 30: 5 * time.Minute} {
		a := &attempt{asked: time.Hour, received: received}
		if want > 0 && !a.isLeftOut(time.Hour+want-1) || a.isLeftOut(time.Hour+want) {
			t.Errorf("%d bytes: not left out for %v", received, want)
		}
	}
}

// TestFetchUselessBytes: replies that are of no use count for the longer pause as well.
func TestFetchUselessBytes(t *testing.T) {
	for _, state := range []names.FetchState{names.FetchMore, names.FetchFailed, names.FetchDone, names.FetchUnchanged} {
		f := newNameFetcher(slog.New(slog.DiscardHandler), nil)
		f.uptime = func() time.Duration { return time.Hour }
		a := &attempt{asked: time.Hour, received: pauseBytes}
		f.record(a, state, 1)
		if a.rest() != time.Minute {
			t.Errorf("state %d: left out for %v", state, a.rest())
		}
	}
}

// TestFetchLeftOut: a lighthouse that sends much data does not delay the questions to the others.
func TestFetchLeftOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		p := newPhoneFixture(t, a, nil, one, two)
		var all []cert.Certificate
		for i := range 330 {
			all = append(all, a.member(fmt.Sprintf("node%04d.bok", i), fmt.Sprintf("10.20.%d.%d", 100+i/250, i%250+1), -1, 1))
		}
		p.answers[one] = serve(listOf(t, all...))
		p.answers[two] = serve(listOf(t))
		p.run()
		defer p.stop()
		p.takeSent()
		for seconds := 30; seconds <= 240; seconds += 30 {
			p.sleep(30 * time.Second)
			p.refresh(true)
			// The list is unchanged in the round after 120 seconds, so nothing is left out any more.
			want := []string{"10.20.30.1 " + fmt.Sprint(time.Duration(seconds)*time.Second), "10.20.30.2 " + fmt.Sprint(time.Duration(seconds)*time.Second)}
			if seconds < 120 {
				want = want[1:]
			}
			p.wantAsked(fmt.Sprint(seconds, " seconds"), want...)
		}
	})
}

// TestFetchBrokenTransfer: the first part of a list arrives, and then the network is bad. The search
// must go on, and an old list must not count as renewed.
func TestFetchBrokenTransfer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		var all []cert.Certificate
		for i := range 30 {
			all = append(all, a.member(fmt.Sprint("n", i), fmt.Sprintf("10.20.30.%d", i+1), -1, 1))
		}
		l := listOf(t, all...)
		p := newPhoneFixture(t, a, nil, one)
		p.tunnels.Store(&one)
		var isBroken atomic.Bool
		isBroken.Store(true)
		p.answers[one] = func(message []byte) []byte {
			if isBroken.Load() && binary.BigEndian.Uint32(message[10:]) > 0 {
				return nil
			}
			return names.Answer(l, message)
		}
		p.run()
		defer p.stop()
		p.sleep(100 * time.Second)
		p.wantBegins("broken off", one, 0, 30, 60)
		isBroken.Store(false)
		p.sleep(2 * time.Hour)
		p.wantBegins("complete", one, 180)
		if p.states() != "current 30" {
			t.Fatal(p.states())
		}

		// The renewal after an hour breaks off, too.
		l = listOf(t, all[:20]...)
		isBroken.Store(true)
		p.refresh(false)
		p.sleep(20 * time.Second)
		p.takeSent()
		isBroken.Store(false)
		p.refresh(false)
		p.wantAsked("in the pause")
		p.sleep(10 * time.Second)
		p.refresh(false)
		p.sleep(time.Second)
		if p.states() != "current 20" {
			t.Errorf("not renewed: %s", p.states())
		}
	})
}

// TestFetchBadStart: there is a tunnel, but the packets of the next seconds are lost. This must not
// end the rounds without a cause.
func TestFetchBadStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		p := newPhoneFixture(t, a, nil, one)
		p.tunnels.Store(&one)
		list := serve(listOf(t, a.member("nas.bok", "10.20.30.5", -1, 1)))
		p.answers[one] = func(message []byte) []byte {
			if time.Since(p.start) < 5*time.Second {
				return nil
			}
			return list(message)
		}
		p.run()
		defer p.stop()
		p.sleep(time.Hour)
		p.wantBegins("bad start", one, 0, 30)
		if !p.knows("nas.bok") {
			t.Error(p.states())
		}
	})
}

// TestFetchSilentInARow: only silent attempts in a row count, and only in the same network.
func TestFetchSilentInARow(t *testing.T) {
	isOld := func(p *phoneFixture) bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.nameFetcher.mu.Lock()
		defer p.nameFetcher.mu.Unlock()
		return p.asked[0].isOld()
	}
	for name, c := range map[string]struct {
		rounds  int // until the lighthouse is old
		between func(p *phoneFixture)
	}{
		"nothing": {2, func(*phoneFixture) {}},
		"rebind":  {3, func(p *phoneFixture) { p.rebind() }},
		"nonsense": {4, func(p *phoneFixture) {
			p.setAnswer(one, func(message []byte) []byte {
				r := names.Answer(listOf(p.t), message)
				r[46] = 0xff
				return r
			})
			p.sleep(30 * time.Second)
			p.setAnswer(one, nil)
		}},
		"no tunnel": {4, func(p *phoneFixture) {
			p.tunnels.Store(nil)
			p.sleep(30 * time.Second)
			p.tunnels.Store(&one)
		}},
	} {
		synctest.Test(t, func(t *testing.T) {
			p := newPhoneFixture(t, newAuthority(t), nil, one)
			p.tunnels.Store(&one)
			p.run()
			defer p.stop()
			p.sleep(10 * time.Second)
			if isOld(p) {
				t.Errorf("%s: old after one attempt", name)
			}
			c.between(p)
			for !isOld(p) {
				if p.sleep(time.Second); time.Since(p.start) > time.Hour {
					t.Fatalf("%s: never old", name)
				}
			}
			if rounds := len(p.begins(one)); rounds != c.rounds {
				t.Errorf("%s: old after %d rounds, want %d", name, rounds, c.rounds)
			}
		})
	}
}

func TestFetchLongList(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		var all []cert.Certificate
		for i := range 40 {
			all = append(all, a.member(fmt.Sprintf("n%d", i), fmt.Sprintf("10.20.30.%d", i+10), -1, 1))
		}
		l := listOf(t, all...)
		p := newPhoneFixture(t, a, nil, one)
		delay := 250 * time.Millisecond
		p.answers[one] = func(message []byte) []byte {
			message = slices.Clone(message)
			time.AfterFunc(delay, func() { p.nameFetcher.handle([]netip.Addr{one}, names.Answer(l, message)) })
			return nil
		}
		p.run()
		defer p.stop()
		least, most := (len(l.Bytes())+1049)/1050, 1+(len(l.Bytes())-250+549)/550
		p.sleep(time.Duration(most)*delay + time.Millisecond)
		if sent := p.takeSent(); p.states() != "current 40" || len(sent) < least || len(sent) > most {
			t.Errorf("%s after %d requests", p.states(), len(sent))
		}

		// Nobody can draw it out for longer than 120 seconds.
		p.takeSent()
		delay = 6900 * time.Millisecond
		for i := range 100 {
			all = append(all, a.member(fmt.Sprintf("m%d", i), fmt.Sprintf("10.20.30.%d", i+100), -1, 1))
		}
		l = listOf(t, all...)
		p.sleep(time.Minute)
		p.refresh(true)
		p.sleep(119 * time.Second)
		if p.states() != "asking 40" {
			t.Errorf("%s after 119 seconds", p.states())
		}
		p.sleep(1100 * time.Millisecond)
		if p.states() != "failed 40" {
			t.Errorf("%s after 120 seconds", p.states())
		}
	})
}

func TestFetchBadLighthouse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		stored := names.Lists{one: listOf(t, a.member("nas.bok", "10.20.30.5", -1, 1)), two: listOf(t), netip.MustParseAddr("10.20.30.9"): listOf(t)}
		p := newPhoneFixture(t, a, stored, one, two)
		p.answers[one] = func(message []byte) []byte {
			r := names.Answer(listOf(t), message)
			r[46] = 0xff // the length
			return r
		}
		p.answers[two] = func(message []byte) []byte {
			// Replies of others, and with another number.
			good := names.Answer(stored[one], message)
			p.nameFetcher.handle([]netip.Addr{one, netip.MustParseAddr("10.20.30.3")}, good)
			good = slices.Clone(good)
			good[5]++
			return good
		}
		if p.table.Load() != nil {
			t.Error("a table before the start")
		}
		p.run()
		defer p.stop()
		if p.states() != "failed 1, asking 0" || !p.knows("nas.bok") || p.toldTimes() != 0 || len(p.copyLists()) != 2 {
			t.Errorf("%s, told %d times, %d lists", p.states(), p.toldTimes(), len(p.copyLists()))
		}
		p.sleep(10 * time.Second)
		if p.states() != "failed 1, silent 0" {
			t.Error(p.states())
		}
		// Neither has ever sent something useful, so the next round begins after the pause.
		p.takeSent()
		p.sleep(19 * time.Second)
		p.wantAsked("in the pause")
		p.sleep(time.Second)
		p.wantAsked("after the pause", "10.20.30.1 30s", "10.20.30.2 30s")
	})
}

func TestFetchReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		nas := a.member("nas.bok", "10.20.30.5", -1, 1)
		p := newPhoneFixture(t, a, nil, one, two)
		p.answers[one], p.answers[two] = serve(listOf(t, nas)), serve(listOf(t, a.member("b.bok", "10.20.30.6", -1, 1)))
		p.run()
		defer p.stop()
		if !p.knows("nas.bok") || !p.knows("b.bok") {
			t.Fatal(p.states())
		}
		p.takeSent()

		// A lighthouse disappears, and its list with it.
		p.configure([]netip.Addr{one})
		if !p.knows("nas.bok") || p.knows("b.bok") || p.states() != "current 1" {
			t.Error(p.states())
		}
		// The block list counts at once.
		p.pool = a.pool()
		p.pool.BlocklistFingerprint(must[string](t)(nas.Fingerprint()))
		p.configure([]netip.Addr{one})
		if p.knows("nas.bok") {
			t.Error("still known")
		}
		p.pool = a.pool()
		p.set = &names.Settings{Zone: "bok"}
		p.configure([]netip.Addr{one})
		if p.table.Load() != nil || p.refresh(true) != nil || len(p.copyLists()) != 1 {
			t.Error("not switched off")
		}
		p.wantAsked("reloads")
		p.sleep(time.Second)
		p.set = &names.Settings{Enabled: true, Zone: "lab"}
		p.configure([]netip.Addr{one, two})
		if p.knows("nas.bok") || p.table.Load() == nil {
			t.Error("the new zone does not count")
		}
		p.wantAsked("switched on again", "10.20.30.1 1s", "10.20.30.2 1s")
		if p.states() != "current 1, current 1" || p.toldTimes() != 3 {
			t.Errorf("%s, told %d times", p.states(), p.toldTimes())
		}
	})
}

// TestFetchReloadDuringRound: a reload lets those look again who wait, and may remove the
// lighthouse that is being asked.
func TestFetchReloadDuringRound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		p := newPhoneFixture(t, a, nil, one, two)
		var last []byte
		p.answers[one] = func(message []byte) []byte { last = slices.Clone(message); return nil }
		p.run()
		c := p.refresh(true)
		p.configure([]netip.Addr{two})
		if d := p.wait(c); d != 0 {
			t.Errorf("waited %v", d)
		}
		p.nameFetcher.handle([]netip.Addr{one}, names.Answer(listOf(t, a.member("nas.bok", "10.20.30.5", -1, 1)), last))
		synctest.Wait()
		if p.states() != "asking 0" || p.toldTimes() != 0 {
			t.Error(p.states())
		}
		// The reload can also come while the list is being read.
		removed := &attempt{addr: one, state: FetchAsking}
		if p.replaceList(removed, listOf(t)) || len(p.copyLists()) != 0 {
			t.Error("the list of a lighthouse that is gone was stored")
		}
		// The end of the node.
		c = p.refresh(true)
		p.stop()
		if d := p.wait(c); d != 0 || p.refresh(true) != nil {
			t.Errorf("waited %v", d)
		}
	})
}

func TestFetchPanic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		p := newPhoneFixture(t, a, names.Lists{one: listOf(t, a.member("nas.bok", "10.20.30.5", -1, 1))}, one)
		p.answers[one] = func([]byte) []byte { time.Sleep(time.Second); panic("intended") }
		p.run()
		defer p.stop()
		if d := p.wait(p.refresh(true)); d != time.Second || p.refresh(true) != nil || !p.knows("nas.bok") {
			t.Errorf("waited %v", d)
		}
		if text := p.log.take(); !strings.Contains(text, `level=ERROR msg="Names are no longer renewed" error=intended`) {
			t.Error(text)
		}
		p.sleep(time.Hour)
		if p.refresh(true) != nil {
			t.Error("a new round")
		}
	})
}

// TestFetchFlood: too many replies are dropped, and the round goes on.
func TestFetchFlood(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuthority(t)
		p := newPhoneFixture(t, a, nil, one)
		count := 0
		p.answers[one] = func(message []byte) []byte {
			for range 1000 {
				p.nameFetcher.handle([]netip.Addr{one}, make([]byte, 1100))
			}
			if count++; count == 3 {
				p.nameFetcher.replies = make(chan reply, 16)
				return names.Answer(listOf(t), message)
			}
			return nil
		}
		p.run()
		defer p.stop()
		p.sleep(3 * time.Second)
		if p.states() != "current 0" {
			t.Error(p.states())
		}
	})
}
