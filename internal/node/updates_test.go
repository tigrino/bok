package node

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	mathrand "math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"

	"github.com/tigrino/bok/internal/codec"
	bokconfig "github.com/tigrino/bok/internal/config"
	"github.com/tigrino/bok/internal/enroll"
	"github.com/tigrino/bok/internal/names"
)

// target is a phone that gets updates.
type target struct {
	crt cert.Certificate
	key []byte
}

func (a *authority) target(name, address string) target {
	c, key := a.sign(name, address+"/24", -5, 90)
	return target{c, key}
}

// reissue signs a certificate for the same phone with another CA.
func (a *authority) reissue(p target) target {
	a.t.Helper()
	return target{must[cert.Certificate](a.t)((&cert.TBSCertificate{
		Version: cert.Version2, Name: p.crt.Name(), Networks: p.crt.Networks(), PublicKey: p.crt.PublicKey(),
		NotBefore: p.crt.NotBefore(), NotAfter: p.crt.NotAfter(),
	}).Sign(a.crt, cert.Curve_CURVE25519, a.key)), p.key}
}

func (p target) nodeKey() nodeKey { return nodeKey(p.crt.PublicKey()) }

func (a *authority) pack(p target, created time.Time, config string) []byte {
	a.t.Helper()
	return must[[]byte](a.t)(enroll.SealUpdate(&enroll.Reply{
		Created: created, CAs: []cert.Certificate{a.crt}, Cert: p.crt, NetworkKeys: [][32]byte{{1}}, Config: config,
	}, p.crt, a.key))
}

func newUpdateFixture(t *testing.T, a *authority) (*updateService, *logBuffer) {
	log := &logBuffer{}
	n := &Node{log: slog.New(slog.NewTextHandler(log, nil))}
	s := &updateService{log: n.log, pool: a.pool, now: time.Now, since: time.Unix(1798588800, 0), asked: make(map[nodeKey]*question)}
	s.present.Store(&offers{})
	return s, log
}

func (s *updateService) problems() string {
	var all []string
	for _, f := range s.present.Load().unusable {
		all = append(all, filepath.Base(f.name)+": "+f.problem)
	}
	return strings.Join(all, "\n")
}

func TestUpdateDirectory(t *testing.T) {
	a, foreign := newAuthority(t), newAuthority(t)
	s, log := newUpdateFixture(t, a)
	directory := t.TempDir()
	put := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(directory, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if !s.load("") || !s.load(directory) || log.take() == "" {
		t.Error("an empty directory is no problem")
	}
	one, two, three := a.target("one", "10.20.30.7"), a.target("two", "10.20.30.8"), a.target("three", "10.20.30.9")
	now := time.Now().Truncate(time.Second)
	put("a.update", a.pack(one, now, ""))
	put("b.update", a.pack(two, now, ""))
	put("c.update.tmp", []byte("x"))
	put("notes.txt", []byte("x"))
	os.Mkdir(filepath.Join(directory, "d.update"), 0o700)
	if !s.load(directory) || len(s.present.Load().packages) != 2 {
		t.Fatalf("%s", s.problems())
	}

	// Each file that cannot be used, and all others are still there.
	makePipe(t, filepath.Join(directory, "0pipe.update"))
	put("1damaged.update", a.pack(three, now, "")[:300])
	put("2foreign.update", foreign.pack(foreign.reissue(three), now, ""))
	put("3future.update", a.pack(three, now.Add(25*time.Hour), ""))
	put("4large.update", make([]byte, enroll.MaxUpdate+1))
	put("5empty.update", nil)
	put("a2.update", a.pack(one, now, "x"))                // the same time, so the first one counts
	put("b0.update", a.pack(two, now.Add(-time.Hour), "")) // behind b.update
	put("b1.update", a.pack(two, now.Add(time.Hour), ""))
	put("z.update", a.pack(three, now.Add(23*time.Hour), ""))
	if s.load(directory) {
		t.Error("no problem was noticed")
	}
	want := `1damaged.update: damaged
2foreign.update: not signed by a CA of this network
3future.update: made more than a day in the future
4large.update: larger than 64 KiB
5empty.update: damaged
a2.update: another file for the same node has the same time
b0.update: another file for the same node is newer
b.update: another file for the same node is newer`
	if got := s.problems(); got != want && got != "0pipe.update: not a regular file\n"+want {
		t.Errorf("%s\nwant\n%s", got, want)
	}
	packages := s.present.Load().packages
	if len(packages) != 3 || int64(packages[two.nodeKey()].created) != now.Add(time.Hour).Unix() || packages[one.nodeKey()] == nil {
		t.Errorf("%d packages", len(packages))
	}
	if text := log.take(); !strings.Contains(text, `level=WARN msg="A file with an update cannot be used" file=`+filepath.Join(directory, "1damaged.update")+" error=damaged") ||
		!strings.Contains(text, `level=INFO msg="Updates are handed out" packages=3 directory=`+directory) {
		t.Error(text)
	}

	// The directory itself is missing.
	if s.load(filepath.Join(directory, "x")) || !strings.HasPrefix(s.problems(), "x: ") || len(s.present.Load().packages) != 0 {
		t.Error(s.problems())
	}
}

func TestUpdateLimits(t *testing.T) {
	a := newAuthority(t)
	s, log := newUpdateFixture(t, a)
	directory := t.TempDir()
	for i := range maxUpdateFiles + 3 {
		if err := os.WriteFile(filepath.Join(directory, fmt.Sprintf("%05d.update", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s.load(directory)
	files := s.present.Load().unusable
	if len(files) != maxUpdateFiles+3 || files[maxUpdateFiles].problem != "more than 4096 files" || files[maxUpdateFiles-1].problem != "damaged" {
		t.Errorf("%d files", len(files))
	}
	if text := log.take(); strings.Count(text, "\n") != maxLoggedFiles+2 || !strings.Contains(text, `"More files with updates cannot be used" count=4083`) {
		t.Errorf("%d lines", strings.Count(text, "\n"))
	}

	// All packages together.
	directory = t.TempDir()
	config := strings.Repeat("#", 60000)
	for i := range 285 {
		p := a.target("n", fmt.Sprintf("10.20.30.%d", i%250+1))
		if err := os.WriteFile(filepath.Join(directory, fmt.Sprintf("%05d.update", i)), a.pack(p, time.Now(), config), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s.load(directory)
	total := 0
	for _, o := range s.present.Load().packages {
		total += o.size
	}
	files = s.present.Load().unusable
	if total > maxUpdateBytes || total < maxUpdateBytes-enroll.MaxUpdate || len(files) == 0 || files[0].problem != "all files together have more than 16 MiB" {
		t.Errorf("%d bytes, %d files", total, len(files))
	}
}

func peerOf(t *testing.T, a *authority, c cert.Certificate) *cert.CachedCertificate {
	return must[*cert.CachedCertificate](t)(a.pool().VerifyCertificate(time.Now(), c))
}

func TestUpdateReport(t *testing.T) {
	a := newAuthority(t)
	s, _ := newUpdateFixture(t, a)
	clock := time.Date(2026, 12, 31, 21, 40, 12, 0, time.UTC)
	directory := t.TempDir()
	one, two, silent := a.target("phone1.bok", "10.20.30.7"), a.target("a b\x1b[2J", "10.20.30.8"), a.target("silent", "10.20.30.9")
	made := time.Now().Truncate(time.Second)
	for i, p := range []target{one, silent} {
		os.WriteFile(filepath.Join(directory, fmt.Sprint(i, ".update")), a.pack(p, made, "x"), 0o600)
	}
	os.WriteFile(filepath.Join(directory, "bad.update"), nil, 0o600)
	s.load(directory)
	s.now = func() time.Time { return clock }

	ask := func(p target, q names.Question) []byte {
		return s.answer(peerOf(t, a, p.crt), names.NewUpdateFetch(q, names.RequestLen, rand.Reader).Request())
	}
	created := uint32(made.Unix())
	empty := make([]byte, 40)
	if m := ask(one, names.Question{Seen: created - 1}); len(m) < 126 {
		t.Errorf("no package: %x", m)
	}
	for _, m := range [][]byte{ask(one, names.Question{Seen: created}), ask(two, names.Question{}), ask(one, names.Question{Seen: 1<<32 - 1})} {
		if len(m) != 50 || !bytes.Equal(m[10:], empty) {
			t.Errorf("not \"nothing new\": %x", m)
		}
	}
	ask(one, names.Question{Used: created, Seen: created})
	ask(two, names.Question{Problem: 99, ProblemWith: created})
	if s.answer(nil, make([]byte, 200)) != nil || s.answer(peerOf(t, a, one.crt), make([]byte, 200)) != nil {
		t.Error("something else was answered")
	}

	n := &Node{updateService: s}
	b := must[[]byte](t)(json.Marshal(n.updatesStatus()))
	at := utc(made)
	entry := func(p target, name, rest string) string {
		return fmt.Sprintf(`{"key":"%x","name":%s,"addrs":%s`, p.crt.PublicKey(), name, rest)
	}
	want := `{"since":"2026-12-30T00:00:00Z","directory":"` + directory + `","nodes":[` +
		entry(silent, "null", `[],"fingerprint":null,"expires":null,"offered":"`+at+`","used":null,"problem":null,"problem_with":null,"asked":null},`) +
		entry(two, `"a b�[2J"`, fmt.Sprintf(`["10.20.30.8"],"fingerprint":"%s","expires":"%s","offered":null,"used":null,"problem":"code 99","problem_with":"%s","asked":"2026-12-31T21:40:12Z"},`,
			fingerprintOf(t, two.crt), utc(two.crt.NotAfter()), at)) +
		entry(one, `"phone1.bok"`, fmt.Sprintf(`["10.20.30.7"],"fingerprint":"%s","expires":"%s","offered":"%s","used":"%s","problem":null,"problem_with":null,"asked":"2026-12-31T21:40:12Z"}],`,
			fingerprintOf(t, one.crt), utc(one.crt.NotAfter()), at, at)) +
		`"files":[{"file":"bad.update","problem":"damaged"}]}`
	if string(b) != want {
		t.Errorf("%s\nwant\n%s", b, want)
	}
	var out strings.Builder
	printUpdates(n.updatesStatus(), &out)
	wantText := fmt.Sprintf("packages: 2 in %s, questions since 2026-12-30T00:00:00Z\n", directory) +
		fmt.Sprintf("-  -  offered %s  key %x\n", at, silent.crt.PublicKey()) +
		fmt.Sprintf("\"a b\\ufffd[2J\"  10.20.30.8  until %s  asked 2026-12-31T21:40:12Z  problem code 99  with %s\n", utc(two.crt.NotAfter()), at) +
		fmt.Sprintf("phone1.bok  10.20.30.7  until %s  offered %s  used %s  asked 2026-12-31T21:40:12Z\n", utc(one.crt.NotAfter()), at, at) +
		"file \"bad.update\"  problem damaged\n"
	if out.String() != wantText {
		t.Errorf("%s\nwant\n%s", out.String(), wantText)
	}

	// With the certificates that the lighthouse has stored, a phone that never asked has a name.
	store := &names.Store{}
	store.Add(silent.crt, a.pool())
	n.service = &nameService{store: store}
	if nodes := n.updatesStatus().Nodes; !slices.ContainsFunc(nodes, func(u updatedNode) bool { return orEmpty(u.Name) == "silent" && u.Expires == nil && len(u.Addrs) == 1 }) {
		t.Errorf("%+v", nodes)
	}

	s.load("")
	out.Reset()
	printUpdates(n.updatesStatus(), &out)
	if !strings.HasPrefix(out.String(), "packages: no directory, questions since 2026-12-30T00:00:00Z\n") || !strings.Contains(string(must[[]byte](t)(json.Marshal(n.updatesStatus()))), `"directory":null`) {
		t.Error(out.String())
	}
	none := &Node{}
	out.Reset()
	printUpdates(none.updatesStatus(), &out)
	if b := must[[]byte](t)(json.Marshal(none.updatesStatus())); string(b) != `{"since":null,"directory":null,"nodes":[],"files":[]}` || out.String() != "updates: this node is no lighthouse\n" {
		t.Errorf("%s, %s", b, out.String())
	}
}

func fingerprintOf(t *testing.T, c cert.Certificate) string { return must[string](t)(c.Fingerprint()) }

func TestUpdatesWarnings(t *testing.T) {
	for _, c := range []struct {
		settings     bokconfig.Updates
		isLighthouse bool
		want         int
	}{{bokconfig.Updates{}, false, 0}, {bokconfig.Updates{Fetch: true}, true, 1}, {bokconfig.Updates{Directory: "/x"}, true, 0}, {bokconfig.Updates{Fetch: true, Directory: "/x"}, false, 2}} {
		if got := updatesWarnings(&c.settings, c.isLighthouse); len(got) != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

// updaterFixture is an updater without a node and goroutine. Lighthouses answer at once, or never.
type updaterFixture struct {
	*updater
	t       *testing.T
	a       *authority
	phone   target
	log     logBuffer
	at      time.Duration
	clock   time.Time
	answers map[netip.Addr]func(message []byte) []byte
	sent    []string // "seconds address" of each first question of an attempt
	asked   []names.Question
	got     []*enroll.Opened
	problem uint8 // what Offer returns
	contact int
}

func newUpdaterFixture(t *testing.T, a *authority, lighthouses ...netip.Addr) *updaterFixture {
	f := &updaterFixture{t: t, a: a, phone: a.target("phone", "10.20.30.7"), clock: time.Now(), answers: make(map[netip.Addr]func([]byte) []byte)}
	f.updater = &updater{
		log: slog.New(slog.NewTextHandler(&f.log, nil)), uptime: func() time.Duration { return f.at }, now: func() time.Time { return f.clock.Add(f.at) },
		random: rand.Reader, requestLen: func() int { return names.RequestLen }, pool: a.pool,
		replies: make(chan reply, 16), kick: make(chan struct{}, 1),
		options: UpdateOptions{
			Identity: func() (string, cert.Certificate) {
				return string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, f.phone.key)), f.phone.crt
			},
			Offer: func(o *enroll.Opened) uint8 {
				if f.problem == 255 {
					panic("intended")
				}
				if f.problem == 0 {
					f.got = append(f.got, o)
				}
				return f.problem
			},
			Reached: func() { f.contact++ },
		},
	}
	f.configure(lighthouses)
	return f
}

// run lets the time pass in steps of a second.
func (f *updaterFixture) run(d time.Duration) {
	f.t.Helper()
	for end := f.at + d; f.at < end; f.at += time.Second {
		for {
			questions, _ := f.due()
			answered := false
			for _, q := range questions {
				i := slices.IndexFunc(f.updater.asked, func(a *updateAttempt) bool { return a.addr == q.to })
				if a := f.updater.asked[i]; a.sent == 1 && a.bytes == 0 {
					f.sent = append(f.sent, fmt.Sprint(int(f.at.Seconds()), " ", q.to.As4()[3]))
					question, _ := names.ReadQuestion(q.message)
					f.asked = append(f.asked, question)
				}
				if answer := f.answers[q.to]; answer != nil {
					if m := answer(q.message); m != nil {
						f.receive(reply{[]netip.Addr{q.to}, m})
						answered = true
					}
				}
			}
			if !answered {
				break
			}
		}
	}
}

func (f *updaterFixture) wantSent(what string, want ...string) {
	f.t.Helper()
	if !slices.Equal(f.sent, want) {
		f.t.Errorf("%s: asked at %q, want %q", what, f.sent, want)
	}
	f.sent, f.asked = nil, nil
}

func offering(data []byte) func([]byte) []byte {
	var p *names.Package
	if data != nil {
		p = names.NewPackage(data)
	}
	return func(m []byte) []byte { return names.AnswerUpdate(p, m) }
}

// honest answers like a lighthouse.
func honest(data []byte) func([]byte) []byte {
	return func(m []byte) []byte {
		q, _ := names.ReadQuestion(m)
		h, _ := enroll.ReadUpdateHeader(data)
		if uint32(h.Created.Unix()) <= q.Seen {
			return names.AnswerUpdate(nil, m)
		}
		return offering(data)(m)
	}
}

// TestUpdaterSilence: the times of the questions until somebody answers.
func TestUpdaterSilence(t *testing.T) {
	f := newUpdaterFixture(t, newAuthority(t), one)
	f.run(time.Minute)
	f.wantSent("before the app has called")
	f.at = 0
	f.begin(UpdateState{Allowed: true})
	f.run(31 * time.Minute)
	f.wantSent("silence", "0 1", "10 1", "30 1", "90 1", "150 1", "210 1", "270 1", "330 1", "390 1", "450 1", "510 1", "570 1", "630 1", "1230 1", "1830 1")
	// A new network, and an answer.
	f.answers[one] = offering(nil)
	f.rebind()
	f.run(time.Second)
	f.wantSent("rebind", "1860 1")
	if f.contact != 1 {
		t.Errorf("%d contacts", f.contact)
	}
	// Now it asks once in 60 to 75 minutes.
	last := 1860
	for range 5 {
		f.run(76 * time.Minute)
		var at int
		if len(f.sent) != 1 {
			t.Fatalf("%q", f.sent)
		}
		fmt.Sscan(f.sent[0], &at)
		if d := at - last; d < 3600 || d > 4501 {
			t.Errorf("after %d seconds", d)
		}
		last, f.sent = at, nil
		f.at = time.Duration(at+1) * time.Second
	}
	// The network changes again and again.
	f.rebind()
	f.run(time.Minute)
	f.wantSent("rebind soon after an answer")
	f.at += 10 * time.Minute
	f.rebind()
	f.run(time.Second)
	if len(f.sent) != 1 || f.contact != 1 {
		t.Errorf("rebind later: %q", f.sent)
	}
}

// TestUpdaterSleep: the clock goes on while the phone sleeps, the timers do not.
func TestUpdaterSleep(t *testing.T) {
	f := newUpdaterFixture(t, newAuthority(t), one)
	f.answers[one] = offering(nil)
	f.begin(UpdateState{Allowed: true})
	f.run(time.Second)
	f.sent = nil
	if _, next := f.due(); next > updateLook {
		t.Errorf("looks after %v", next)
	}
	f.at += 5 * time.Hour
	f.run(time.Second)
	if len(f.sent) != 1 {
		t.Errorf("%q", f.sent)
	}
}

func TestUpdaterFetch(t *testing.T) {
	a := newAuthority(t)
	f := newUpdaterFixture(t, a, one, two)
	made := f.clock.Truncate(time.Second)
	first, second := a.pack(f.phone, made, "first"), a.pack(f.phone, made.Add(time.Hour), "second")
	f.answers[one], f.answers[two] = honest(first), honest(second)
	f.begin(UpdateState{Allowed: true, Used: 5, Problem: ProblemAsking, ProblemWith: 4})
	f.run(2 * time.Second)
	if q := f.asked[0]; q != (names.Question{Used: 5, Seen: 5}) {
		t.Errorf("%+v", q) // the problem is older than what is in use
	}
	if n := len(f.got); n == 0 || f.got[n-1].Config != "second" {
		t.Fatalf("%d updates", len(f.got))
	}
	// Nothing is fetched twice, and older ones are of no interest.
	f.got, f.sent, f.asked = nil, nil, nil
	f.answers[one] = offering(first) // a lighthouse that does not look at the question
	f.run(80 * time.Minute)
	if len(f.got) != 0 || len(f.asked) < 2 || f.asked[0].Seen != uint32(made.Add(time.Hour).Unix()) || f.asked[0].Problem != 0 {
		t.Errorf("%d updates, %+v", len(f.got), f.asked)
	}
}

// TestUpdaterRefused: what follows from each kind of package that cannot be used.
func TestUpdaterRefused(t *testing.T) {
	a, foreign := newAuthority(t), newAuthority(t)
	other := a.target("other", "10.20.30.9")
	for name, c := range map[string]struct {
		data    func(f *updaterFixture, made time.Time) []byte
		offer   uint8 // the problem of the last step
		problem uint8 // that this lighthouse gets to know
		all     bool  // the others as well
		rests   bool
	}{
		"foreign CA":       {func(f *updaterFixture, m time.Time) []byte { return foreign.pack(foreign.reissue(f.phone), m, "") }, 0, ProblemOtherCA, false, false},
		"signature":        {func(f *updaterFixture, m time.Time) []byte { d := a.pack(f.phone, m, ""); d[len(d)-1]++; return d }, 0, ProblemDamaged, false, true},
		"another receiver": {func(f *updaterFixture, m time.Time) []byte { return a.pack(other, m, "") }, 0, ProblemDamaged, false, true},
		"garbage":          {func(f *updaterFixture, m time.Time) []byte { return make([]byte, 5000) }, 0, ProblemDamaged, false, true},
		"too long":         {func(f *updaterFixture, m time.Time) []byte { return make([]byte, enroll.MaxUpdate+1) }, 0, ProblemDamaged, false, true},
		"settings":         {func(f *updaterFixture, m time.Time) []byte { return a.pack(f.phone, m, "") }, ProblemSettings, ProblemSettings, true, false},
		"panic":            {func(f *updaterFixture, m time.Time) []byte { return a.pack(f.phone, m, "") }, 255, ProblemContent, true, false},
		"too far ahead":    {func(f *updaterFixture, m time.Time) []byte { return a.pack(f.phone, m.Add(26*time.Hour), "") }, 0, 0, false, false},
		"before NotBefore": {func(f *updaterFixture, m time.Time) []byte {
			return a.pack(f.phone, f.phone.crt.NotBefore().Add(-time.Second), "")
		}, 0, 0, false, false},
	} {
		f := newUpdaterFixture(t, a, one, two)
		made := f.clock.Truncate(time.Second)
		f.answers[one], f.answers[two] = offering(c.data(f, made)), offering(nil)
		f.problem = c.offer
		f.begin(UpdateState{Allowed: true})
		f.run(2 * time.Second)
		f.sent, f.asked = nil, nil
		f.problem = 0
		good := a.pack(f.phone, made.Add(time.Minute), "good")
		f.answers[two] = honest(good)
		f.run(80 * time.Minute)
		if len(f.got) != 1 || f.got[0].Config != "good" {
			t.Errorf("%s: %d updates, the other lighthouse is not used", name, len(f.got))
		}
		bySender := map[bool]names.Question{}
		for i, q := range f.asked {
			bySender[strings.HasSuffix(f.sent[i], " 1")] = q
		}
		_, isAsked := bySender[true]
		if isAsked == c.rests || isAsked && bySender[true].Problem != c.problem {
			t.Errorf("%s: %+v", name, bySender)
		}
		q := bySender[false]
		if c.all && (q.Problem != c.problem || q.ProblemWith != uint32(made.Unix()) || q.Seen != uint32(made.Unix())) || !c.all && q != (names.Question{}) {
			t.Errorf("%s: the other lighthouse hears %+v", name, q)
		}
		if c.rests {
			f.run(22 * time.Hour)
			f.sent, f.asked = nil, nil
			f.run(3 * time.Hour)
			i := slices.IndexFunc(f.sent, func(s string) bool { return strings.HasSuffix(s, " 1") })
			if i < 0 || f.asked[i].Problem != c.problem || f.asked[i].ProblemWith != 0 {
				t.Errorf("%s: a day later %q %+v", name, f.sent, f.asked)
			}
		}
	}
}

// TestUpdaterFalseTime: a hacked lighthouse with a time from the far future stops nobody.
func TestUpdaterFalseTime(t *testing.T) {
	a := newAuthority(t)
	f := newUpdaterFixture(t, a, one, two)
	made := f.clock.Truncate(time.Second)
	forged := a.pack(f.phone, made.Add(time.Hour), "")
	copy(forged[40:44], []byte{255, 255, 255, 255})
	f.answers[one] = offering(forged)
	f.answers[two] = honest(a.pack(f.phone, made, "good"))
	f.begin(UpdateState{Allowed: true})
	f.run(2 * time.Second)
	if len(f.got) != 1 || f.seen() != uint32(made.Unix()) {
		t.Errorf("%d updates, seen %d", len(f.got), f.seen())
	}
	// One hour ahead is possible, but then the signature counts.
	forged = a.pack(f.phone, made, "")
	binary.BigEndian.PutUint32(forged[40:], uint32(made.Add(time.Hour).Unix()))
	f.answers[one] = offering(forged)
	f.run(80 * time.Minute)
	if f.seen() != uint32(made.Unix()) || f.asked[len(f.asked)-1].Seen > uint32(made.Unix()) {
		t.Errorf("seen %d", f.seen())
	}
}

// TestUpdaterFuture: a package that is too far ahead is taken when its time has come.
func TestUpdaterFuture(t *testing.T) {
	a := newAuthority(t)
	f := newUpdaterFixture(t, a, one)
	f.answers[one] = honest(a.pack(f.phone, f.clock.Add(26*time.Hour), "x"))
	f.begin(UpdateState{Allowed: true})
	f.run(time.Hour)
	if len(f.got) != 0 {
		t.Error("taken too early")
	}
	f.run(3 * time.Hour)
	if len(f.got) != 1 {
		t.Errorf("%d updates", len(f.got))
	}
}

func TestUpdaterPermission(t *testing.T) {
	a := newAuthority(t)
	f := newUpdaterFixture(t, a, one)
	f.answers[one] = honest(a.pack(f.phone, f.clock, "x"))
	// The request for the list of names was answered first.
	f.noteNames()
	f.begin(UpdateState{Problem: ProblemDeclined, ProblemWith: 9})
	f.run(3 * time.Hour)
	if len(f.asked) != 1 || f.asked[0] != (names.Question{Problem: ProblemOff}) || len(f.got) != 0 || f.contact != 1 {
		t.Errorf("%+v, %d updates", f.asked, len(f.got))
	}
	f.sent, f.asked = nil, nil
	f.begin(UpdateState{Allowed: true, Problem: ProblemDeclined, ProblemWith: 9})
	f.run(time.Second)
	if len(f.asked) != 1 || f.asked[0] != (names.Question{Problem: ProblemDeclined, ProblemWith: 9}) || len(f.got) != 1 {
		t.Errorf("%+v, %d updates", f.asked, len(f.got))
	}
	// A later call never lowers Seen, and does not ask.
	f.sent = nil
	f.begin(UpdateState{Allowed: true, Seen: 7})
	f.begin(UpdateState{Allowed: true, Seen: 3})
	f.run(time.Minute)
	if len(f.sent) != 0 || f.updater.state.Seen != 7 {
		t.Errorf("%q, seen %d", f.sent, f.updater.state.Seen)
	}
}

// TestUpdaterStrangers: messages from others never reach the goroutine.
func TestUpdaterStrangers(t *testing.T) {
	f := newUpdaterFixture(t, newAuthority(t), one)
	f.begin(UpdateState{Allowed: true})
	questions, _ := f.due()
	m := names.AnswerUpdate(nil, questions[0].message)
	f.handle([]netip.Addr{two}, m)
	if len(f.replies) != 0 {
		t.Error("a message of another node")
	}
	f.receive(reply{[]netip.Addr{two}, m})
	if f.contact != 0 {
		t.Error("another node counts as lighthouse")
	}
	for range 30 {
		f.handle([]netip.Addr{one}, m)
	}
	if len(f.replies) != 16 {
		t.Errorf("%d messages", len(f.replies))
	}
	f.receive(<-f.replies)
	if f.contact != 1 {
		t.Error("no contact")
	}
}

// TestUpdaterEarlyAnswer: the list of names arrives between the call of the app and the first question,
// which must not be put off for an hour then.
func TestUpdaterEarlyAnswer(t *testing.T) {
	f := newUpdaterFixture(t, newAuthority(t), one)
	f.at = 5 * time.Second
	f.begin(UpdateState{Allowed: true})
	f.noteNames()
	f.run(time.Second)
	f.wantSent("after the start", "5 1")

	f = newUpdaterFixture(t, newAuthority(t), one)
	f.begin(UpdateState{})
	f.run(5 * time.Second)
	f.sent = nil
	f.begin(UpdateState{Allowed: true})
	f.noteNames()
	f.run(time.Second)
	f.wantSent("allowed later, during the first attempt", "5 1")
}

// TestUpdaterClock: a time far ahead counts as unknown, but only as long as the clock says so.
func TestUpdaterClock(t *testing.T) {
	a := newAuthority(t)
	f := newUpdaterFixture(t, a, one)
	right := f.clock
	recent := uint32(right.Add(-time.Hour).Unix())
	f.clock = time.Unix(0, 0) // the battery was empty
	f.begin(UpdateState{Allowed: true, Used: recent, Seen: recent})
	f.run(time.Second)
	if q := f.asked[0]; q.Used != 0 || q.Seen != 0 {
		t.Errorf("%+v", q)
	}
	// The clock is right once there is a connection. An older package is of no interest then.
	f.clock = right
	f.answers[one] = offering(a.pack(f.phone, right.Add(-72*time.Hour), "old"))
	f.run(time.Minute)
	if len(f.got) != 0 || f.contact != 1 || f.seen() != recent {
		t.Errorf("%d updates, seen %d", len(f.got), f.seen())
	}
	// A time from a computer with a wrong clock does not stop the updates.
	f = newUpdaterFixture(t, a, one)
	f.answers[one] = honest(a.pack(f.phone, right, "new"))
	f.begin(UpdateState{Allowed: true, Used: uint32(right.Add(1000 * time.Hour).Unix())})
	f.begin(UpdateState{Allowed: true, Used: uint32(right.Add(1000 * time.Hour).Unix()), Seen: 5})
	f.run(2 * time.Second)
	if len(f.got) != 1 || f.asked[0].Seen != 5 {
		t.Errorf("%d updates, %+v", len(f.got), f.asked[0])
	}
}

// TestUpdaterChangingContent: a lighthouse that changes the content until its header is of no interest
// rests like one with a damaged package. One that has a newer package now does not.
func TestUpdaterChangingContent(t *testing.T) {
	a := newAuthority(t)
	for name, c := range map[string]struct {
		last  func(f *updaterFixture) []byte
		rests bool
		got   int
	}{
		"old header":    {func(f *updaterFixture) []byte { return a.pack(f.phone, f.clock.Add(-9*time.Hour), "x") }, true, 0},
		"newer package": {func(f *updaterFixture) []byte { return a.pack(f.phone, f.clock.Add(time.Hour), "x") }, false, 1},
	} {
		f := newUpdaterFixture(t, a, one)
		first, last := offering(a.pack(f.phone, f.clock, strings.Repeat("#", 5000))), offering(c.last(f))
		number := 0
		f.answers[one] = func(m []byte) []byte {
			if number++; number == 1 {
				return first(m)
			}
			return last(m)
		}
		f.begin(UpdateState{Allowed: true, Used: uint32(f.clock.Add(-time.Hour).Unix())})
		f.run(2 * time.Second)
		if u := f.updater.asked[0]; len(f.got) != c.got || (u.rests > 0) != c.rests || (u.problem == ProblemDamaged) != c.rests {
			t.Errorf("%s: %d updates, rests until %v, problem %d", name, len(f.got), u.rests, u.problem)
		}
	}
	// Two lighthouses with the same package: the slower one is no liar.
	f := newUpdaterFixture(t, a, one, two)
	data := a.pack(f.phone, f.clock, strings.Repeat("#", 5000))
	f.answers[one], f.answers[two] = offering(data), offering(data)
	f.begin(UpdateState{Allowed: true})
	f.run(2 * time.Second)
	if len(f.got) != 1 || f.updater.asked[0].problem != 0 || f.updater.asked[1].problem != 0 {
		t.Errorf("%d updates, problems %d and %d", len(f.got), f.updater.asked[0].problem, f.updater.asked[1].problem)
	}
}

// updaterStates bring an updater into each of its states. The lighthouses are silent afterwards.
var updaterStates = []struct {
	name string
	make func(f *updaterFixture)
}{
	{"before the call of the app", func(f *updaterFixture) {}},
	{"first question on its way", func(f *updaterFixture) { f.allow(); f.run(time.Second) }},
	{"first question lost", func(f *updaterFixture) { f.allow(); f.run(4 * time.Second) }},
	{"first question without an answer", func(f *updaterFixture) { f.allow(); f.run(5 * time.Second) }},
	{"first question lost, names answered", func(f *updaterFixture) {
		f.allow()
		f.due()
		f.noteNames()
		f.run(4 * time.Second)
	}},
	{"between two questions", func(f *updaterFixture) { f.allow(); f.run(45 * time.Second) }},
	{"late in the search", func(f *updaterFixture) { f.allow(); f.run(20 * time.Minute) }},
	{"answered", func(f *updaterFixture) { f.answered(time.Minute) }},
	{"answered long ago", func(f *updaterFixture) { f.answered(30 * time.Minute) }},
	{"next question without an answer", func(f *updaterFixture) {
		f.answered(time.Minute)
		f.at += 5 * time.Hour // asleep
		f.run(5 * time.Second)
	}},
	{"transfer stuck", func(f *updaterFixture) { f.stuck(5 * time.Second) }},
	{"transfer broken off", func(f *updaterFixture) { f.stuck(20 * time.Second) }},
	{"not allowed, no answer", func(f *updaterFixture) { f.begin(UpdateState{}); f.run(5 * time.Second) }},
	{"not allowed, answered", func(f *updaterFixture) {
		f.answers[one] = offering(nil)
		f.begin(UpdateState{})
		f.run(time.Second)
		f.answers[one] = nil
		f.run(time.Minute)
	}},
	{"only names answered", func(f *updaterFixture) { f.allow(); f.noteNames(); f.run(30 * time.Minute) }},
	{"not allowed, only names answered", func(f *updaterFixture) {
		f.begin(UpdateState{})
		f.noteNames()
		f.run(30 * time.Minute)
	}},
	{"lighthouse left out", func(f *updaterFixture) {
		f.answers[one] = offering(make([]byte, 5000))
		f.allow()
		f.run(time.Second)
		f.answers[one] = nil
		f.run(time.Minute)
	}},
}

func (f *updaterFixture) allow() { f.begin(UpdateState{Allowed: true}) }

func (f *updaterFixture) answered(d time.Duration) {
	f.answers[one] = offering(nil)
	f.allow()
	f.run(time.Second)
	f.answers[one] = nil
	f.run(d)
}

// stuck leaves a transfer after its first part.
func (f *updaterFixture) stuck(d time.Duration) {
	whole := offering(f.a.pack(f.phone, f.clock, strings.Repeat("#", 5000)))
	number := 0
	f.answers[one] = func(m []byte) []byte {
		if number++; number > 1 {
			return nil
		}
		return whole(m)
	}
	f.allow()
	f.run(d)
}

var updaterEvents = []struct {
	name string
	do   func(f *updaterFixture)
}{
	{"nothing", func(f *updaterFixture) {}},
	{"names answered", func(f *updaterFixture) { f.noteNames() }},
	{"new network", func(f *updaterFixture) { f.rebind() }},
	{"call to allow", func(f *updaterFixture) { f.allow() }},
	{"call with a problem", func(f *updaterFixture) {
		f.begin(UpdateState{Allowed: f.updater.state.Allowed, Problem: ProblemAsking, ProblemWith: 9})
	}},
	{"reload", func(f *updaterFixture) { f.configure([]netip.Addr{one}) }},
	{"new lighthouse", func(f *updaterFixture) { f.configure([]netip.Addr{one, two}) }},
}

// TestUpdaterStates: how long a package takes to arrive for each event in each state, if the lighthouses
// answer from then on. A question that is lost must never be put off by an hour.
func TestUpdaterStates(t *testing.T) {
	const (
		now   = 3 * time.Second  // asked at once, or the repetition of a question on its way
		step  = 8 * time.Second  // the question after 10 seconds
		soon  = 65 * time.Second // within the search
		later = 11 * time.Minute // late in the search, or after a broken transfer
		hour  = 76 * time.Minute
		day   = 25*time.Hour + 16*time.Minute // left out
		never = 30 * time.Hour
	)
	// In the order of updaterEvents.
	want := map[string][]time.Duration{
		"before the call of the app":          {never, never, never, now, never, never, never},
		"first question on its way":           {now, now, now, now, now, now, now},
		"first question lost":                 {step, now, now, step, step, step, now},
		"first question without an answer":    {step, now, now, step, step, step, now},
		"first question lost, names answered": {step, step, now, step, step, step, now},
		"between two questions":               {soon, now, now, soon, soon, soon, now},
		"late in the search":                  {later, now, now, later, later, later, now},
		"answered":                            {hour, hour, hour, hour, hour, hour, now},
		"answered long ago":                   {hour, hour, now, hour, hour, hour, now},
		"next question without an answer":     {soon, soon, now, soon, soon, soon, now},
		"transfer stuck":                      {later, later, now, later, later, later, now},
		"transfer broken off":                 {later, later, now, later, later, later, now},
		"not allowed, no answer":              {never, never, never, now, never, never, never},
		"not allowed, answered":               {never, never, never, now, never, never, never},
		"only names answered":                 {hour, hour, now, hour, hour, hour, now},
		"not allowed, only names answered":    {never, never, never, now, never, never, never},
		"lighthouse left out":                 {day, day, day, day, day, day, now},
	}
	a := newAuthority(t)
	for _, state := range updaterStates {
		for i, event := range updaterEvents {
			f := newUpdaterFixture(t, a, one)
			state.make(f)
			whole := honest(a.pack(f.phone, f.clock.Add(time.Hour), "new"))
			event.do(f)
			f.answers[one], f.answers[two] = whole, whole
			start := f.at
			for len(f.got) == 0 && f.at-start < never {
				f.run(time.Second)
			}
			took, limit := f.at-start, want[state.name][i]
			if took > limit || limit == never && len(f.got) != 0 {
				t.Errorf("%s, %s: after %v, want at most %v", state.name, event.name, took, limit)
			}
		}
	}
}

// TestUpdaterRandom: whatever happens while there is no network, the phone asks at once when a new one is
// there, and within minutes if nobody tells it. Only lighthouses that seem to know no updates are asked
// once in an hour.
func TestUpdaterRandom(t *testing.T) {
	a := newAuthority(t)
	for seed := range uint64(400) {
		r := mathrand.New(mathrand.NewPCG(seed, 1))
		f := newUpdaterFixture(t, a, one)
		f.allow()
		var steps []string
		for range 1 + r.IntN(12) {
			switch n := r.IntN(6); n {
			case 0:
				f.answers[one] = nil
			case 1:
				f.answers[one] = offering(nil)
			case 2:
				f.at += time.Duration(r.IntN(7200)) * time.Second // asleep
			default:
				updaterEvents[n-2].do(f)
			}
			f.run(time.Duration(r.IntN(90)) * time.Second)
			steps = append(steps, fmt.Sprint(f.at))
		}
		// The network is gone long enough for each answer to be old.
		f.answers[one] = nil
		f.run(80 * time.Minute)
		f.answers[one] = honest(a.pack(f.phone, f.clock.Add(f.at), "new"))
		limit := 11 * time.Minute
		if f.knowsNone() {
			limit = 76 * time.Minute // it looks like a lighthouse of version 1.2.0
		}
		if seed%2 == 0 {
			f.rebind()
			limit = 3 * time.Second
		}
		if f.run(limit); len(f.got) != 1 {
			t.Fatalf("seed %d: no package within %v after %q", seed, limit, steps)
		}
	}
}

// TestUpdaterOldLighthouse: one that knows only names is asked often for 10 minutes, then once in an hour. The
// 10 minutes count from its first answer, because without a network before it nothing could be answered.
func TestUpdaterOldLighthouse(t *testing.T) {
	a := newAuthority(t)
	f := newUpdaterFixture(t, a, one)
	f.allow()
	f.run(15 * time.Minute)
	f.sent = nil
	f.noteNames()
	f.run(40 * time.Minute)
	f.wantSent("after the first answer", "900 1", "910 1", "930 1", "990 1", "1050 1", "1110 1", "1170 1", "1230 1", "1290 1", "1350 1", "1410 1", "1470 1", "1530 1")
	f.run(4 * time.Hour)
	if n := len(f.sent); n < 3 || n > 4 {
		t.Errorf("%d questions in 4 hours", n)
	}
	// A new network begins a new search.
	f.sent = nil
	start := int(f.at.Seconds())
	f.rebind()
	f.run(45 * time.Second)
	f.wantSent("new network", fmt.Sprint(start, " 1"), fmt.Sprint(start+10, " 1"), fmt.Sprint(start+30, " 1"))
	f.run(time.Hour)

	// Without permission, the search ends for good, but not for a new network.
	off := newUpdaterFixture(t, a, one)
	off.begin(UpdateState{})
	off.noteNames()
	off.run(20 * time.Minute)
	off.sent = nil
	off.run(3 * time.Hour)
	off.wantSent("not allowed, after the search")
	off.rebind()
	off.run(time.Second)
	off.wantSent("not allowed, new network", "12000 1")

	// The lighthouse has got a new version. From now on, silence leads to a search again.
	f.answers[one] = offering(nil)
	f.run(76 * time.Minute)
	f.answers[one], f.sent = nil, nil
	if f.run(3 * time.Hour); len(f.sent) < 20 {
		t.Errorf("%d questions after updates were answered", len(f.sent))
	}
}

// TestUpdaterSteps: an answer about names or a new network while the first question is on its way does not use
// up a step of the search.
func TestUpdaterSteps(t *testing.T) {
	for name, do := range map[string]func(f *updaterFixture){
		"names answered": func(f *updaterFixture) { f.noteNames() },
		"new network":    func(f *updaterFixture) { f.rebind() },
	} {
		f := newUpdaterFixture(t, newAuthority(t), one)
		f.allow()
		f.due() // the first question, 0 s
		do(f)
		f.at += time.Second
		f.run(40 * time.Second)
		f.wantSent(name, "10 1", "30 1")
	}
}

// TestUpdaterMeanwhile: the app allows updates while an answer is handled. Whatever comes first, the
// search that this begins must not be ended by the answer to the question before.
func TestUpdaterMeanwhile(t *testing.T) {
	a := newAuthority(t)
	for range 5000 {
		f := newUpdaterFixture(t, a, one)
		f.begin(UpdateState{})
		questions, _ := f.due()
		answer := reply{[]netip.Addr{one}, names.AnswerUpdate(nil, questions[0].message)}
		var both sync.WaitGroup
		both.Go(func() { f.receive(answer) })
		both.Go(f.allow)
		both.Wait()
		if !f.searching {
			t.Fatal("the search has ended")
		}
	}
}

// TestUpdaterTraffic: the search does not become a flood.
func TestUpdaterTraffic(t *testing.T) {
	a := newAuthority(t)
	for name, c := range map[string]struct {
		answer func(f *updaterFixture) func([]byte) []byte
		names  bool
		off    bool // not allowed
		least  int
		most   int
	}{
		"honest":                  {func(*updaterFixture) func([]byte) []byte { return offering(nil) }, true, false, 19, 25},
		"only names":              {func(*updaterFixture) func([]byte) []byte { return nil }, true, false, 30, 37},
		"only names, not allowed": {func(*updaterFixture) func([]byte) []byte { return nil }, true, true, 13, 16},
		"silent":                  {func(*updaterFixture) func([]byte) []byte { return nil }, false, false, 150, 160},
		"silent, not allowed":     {func(*updaterFixture) func([]byte) []byte { return nil }, false, true, 150, 160},
		"breaks off each time": {func(f *updaterFixture) func([]byte) []byte {
			whole := offering(a.pack(f.phone, f.clock, strings.Repeat("#", 5000)))
			return func(m []byte) []byte {
				if binary.BigEndian.Uint32(m[10:]) > 0 {
					return nil
				}
				return whole(m)
			}
		}, true, false, 19, 26},
	} {
		f := newUpdaterFixture(t, a, one)
		f.answers[one] = c.answer(f)
		f.begin(UpdateState{Allowed: !c.off})
		for range 24 * 60 {
			f.run(time.Minute)
			if c.names {
				f.noteNames()
			}
		}
		if n := len(f.sent); n > c.most || n < c.least {
			t.Errorf("%s: %d questions in a day", name, n)
		}
	}
}

// TestUpdaterWired: the node passes on what the updater has to know.
func TestUpdaterWired(t *testing.T) {
	a := newAuthority(t)
	f := newUpdaterFixture(t, a, one)
	f.answered(time.Hour / 2)
	n := &Node{updater: f.updater}
	n.Rebind()
	f.sent = nil
	if f.run(time.Second); len(f.sent) != 1 {
		t.Error("a new network does not reach the updater")
	}

	// The list of names counts as contact, also before the app has called.
	var secret [codec.KeyLen]byte
	rand.Read(secret[:])
	key := must[*codec.Key](t)(codec.Derive(secret))
	port := freePort(t)
	lighthouse := newMeshNode(t, a, key, "lighthouse.bok", "10.20.30.1", fmt.Sprintf("listen: {host: 127.0.0.1, port: %d}\nlighthouse: {am_lighthouse: true}\n", port))
	lighthouse.Node = lighthouse.fixture.start()
	phone := newMeshNode(t, a, key, "phone", "10.20.30.7", "listen: {host: 127.0.0.1, port: 0}\nlighthouse: {hosts: [10.20.30.1], interval: 1}\n"+
		fmt.Sprintf("static_host_map: {10.20.30.1: ['127.0.0.1:%d']}\n", port))
	reached := make(chan struct{}, 2)
	phone.fixture.options.Fetch = true
	phone.fixture.options.Updates = &UpdateOptions{Reached: func() { reached <- struct{}{} }}
	phone.Node = phone.fixture.start()
	select {
	case <-reached:
	case <-time.After(20 * time.Second):
		t.Error("no contact")
	}
}

// TestUpdaterProblems: which problem a question names.
func TestUpdaterProblems(t *testing.T) {
	f := newUpdaterFixture(t, newAuthority(t), one)
	at := uint32(f.clock.Unix())
	for name, c := range map[string]struct {
		app, own uint32 // times of the problems asking and settings, 0 for none
		used     uint32
		lies     uint8 // with the last package of this lighthouse
		allowed  bool
		want     names.Question
	}{
		"none":              {0, 0, 0, 0, true, names.Question{}},
		"the app":           {at - 5, 0, 0, 0, true, names.Question{Problem: ProblemAsking, ProblemWith: at - 5}},
		"the library":       {0, at - 5, 0, 0, true, names.Question{Problem: ProblemSettings, ProblemWith: at - 5}},
		"newer one of both": {at - 5, at - 4, 0, 0, true, names.Question{Problem: ProblemSettings, ProblemWith: at - 4}},
		"older one of both": {at - 4, at - 5, 0, 0, true, names.Question{Problem: ProblemAsking, ProblemWith: at - 4}},
		"over":              {at - 5, at - 4, at - 4, 0, true, names.Question{Used: at - 4, Seen: at - 4}},
		"off":               {at - 5, at - 4, 0, 0, false, names.Question{Problem: ProblemOff}},
		"this lighthouse":   {at - 5, at - 4, 0, ProblemOtherCA, false, names.Question{Problem: ProblemOtherCA}},
	} {
		f.updater.state = UpdateState{Allowed: c.allowed, Used: c.used}
		if c.app != 0 {
			f.updater.state.Problem, f.updater.state.ProblemWith = ProblemAsking, c.app
		}
		f.refused, f.with = 0, 0
		if c.own != 0 {
			f.refused, f.with = ProblemSettings, c.own
		}
		if got := f.question(&updateAttempt{problem: c.lies}); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

// TestUpdaterNonsense: a lighthouse that sends nonsense after more than 1 KB is left out.
func TestUpdaterNonsense(t *testing.T) {
	a := newAuthority(t)
	for size, rests := range map[int]bool{100: false, 5000: true} {
		f := newUpdaterFixture(t, a, one)
		whole := offering(a.pack(f.phone, f.clock, strings.Repeat("#", 9000)))
		sent := 0
		f.answers[one] = func(m []byte) []byte {
			m = whole(m)
			if sent += len(m); sent > size {
				return m[:len(m)-1] // a part that is too short
			}
			return m
		}
		f.allow()
		f.run(3 * time.Second)
		if got := f.updater.asked[0].rests > 0; got != rests || len(f.got) != 0 {
			t.Errorf("after %d bytes: left out %v", size, got)
		}
	}
}

// TestUpdateReplacedSize: a package that was replaced by a newer one does not count for the limit.
func TestUpdateReplacedSize(t *testing.T) {
	a := newAuthority(t)
	s, _ := newUpdateFixture(t, a)
	directory := t.TempDir()
	config := strings.Repeat("#", 60000)
	p := a.target("n", "10.20.30.7")
	for i := range 300 { // 18 MB
		data := a.pack(p, time.Now().Add(time.Duration(i)*time.Second), config)
		if err := os.WriteFile(filepath.Join(directory, fmt.Sprintf("%03d.update", i)), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s.load(directory)
	if present := s.present.Load(); len(present.packages) != 1 || len(present.unusable) != 299 || strings.Contains(s.problems(), "MiB") {
		t.Errorf("%d packages, %d problems", len(present.packages), len(present.unusable))
	}
}
