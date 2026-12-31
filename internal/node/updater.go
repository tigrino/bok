package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/slackhq/nebula/cert"

	"github.com/tigrino/bok/internal/enroll"
	"github.com/tigrino/bok/internal/names"
	"github.com/tigrino/bok/internal/transport"
)

const (
	// A phone asks again after a random time between these two.
	minUpdatePause = 60 * time.Minute
	maxUpdatePause = 75 * time.Minute
	// earlyUpdates is how long a phone asks every minute if nobody answers, because a slow handshake must
	// not look like broken settings. After that, it asks every latePause, or less if there is an answer about
	// names, see plan.
	earlyUpdates = 10 * time.Minute
	latePause    = 10 * time.Minute
	// updateLook is how often a phone that is awake compares the clock. The timers of Go stand still
	// while it sleeps, so a longer one would never end.
	updateLook = time.Minute
	// freshAnswer is how old the last answer may be so that a change of the network is no reason to ask.
	freshAnswer = 10 * time.Minute
	// badPause is how long a lighthouse with a package that cannot be used is left out. A hacked one
	// could otherwise cause much traffic.
	badPause = 24 * time.Hour
	// smallLoss is how many bytes of an exchange that ends with nonsense do not matter.
	smallLoss = 1 << 10
	// staleAfter is how long a question has to wait for an answer until it is given up for a better reason to
	// ask, such as a new network. A younger one may still be on its way.
	staleAfter = time.Second
)

// firstQuestions are the times after the beginning of a search at which a phone asks.
var firstQuestions = []time.Duration{0, 10 * time.Second, 30 * time.Second}

// UpdateOptions make a node ask its lighthouses for updates (DESIGN 17.9). The functions are called in
// one goroutine, except for Reached. None of them may wait for the end of the node.
type UpdateOptions struct {
	// Identity returns the private key of the node as PEM text and its certificate in use.
	Identity func() (nodeKey string, present cert.Certificate)
	// Offer gets an update that has passed all checks of a package. It returns 0 if it takes it, or the
	// number of a problem. It can take a while.
	Offer func(o *enroll.Opened) (problem uint8)
	// Reached is called once, when a lighthouse has answered for the first time, whatever the question
	// was. It must not block.
	Reached func()
}

// UpdateState is what the user of the node knows about its settings and the last updates. Times are Unix
// times in seconds, 0 if they are not known.
type UpdateState struct {
	Used        uint32 // time of the settings in use
	Seen        uint32 // greatest time that needs no attention any more
	Allowed     bool   // updates are taken
	Problem     uint8  // why the update of the time ProblemWith is not in use, or 0
	ProblemWith uint32
}

// updater asks the lighthouses for updates. One goroutine does all the work.
type updater struct {
	log        *slog.Logger
	uptime     func() time.Duration
	now        func() time.Time
	random     io.Reader
	send       func(to netip.Addr, message []byte) // can wait while the node stops
	requestLen func() int
	pool       func() *cert.CAPool
	options    UpdateOptions

	replies chan reply
	kick    chan struct{} // there may be something to do

	mu       sync.Mutex // protects everything below
	asked    []*updateAttempt
	began    bool // the state is there
	state    UpdateState
	passed   uint32        // greatest time of a package in this run whose signature was right
	refused  uint8         // problem with the last package that was signed correctly, or 0
	with     uint32        // its time
	reached  bool          // a lighthouse has answered in this run, whatever the question was
	fed      bool          // a lighthouse has answered a question for an update in this run
	answered time.Duration // the last such answer

	// searching is true until a lighthouse has answered a question for an update. Only such an answer puts the
	// next question off by an hour at once. Everything else could be lost: a question that was sent before
	// there was a network, or an answer about names. The exception are lighthouses that know no updates, see
	// plan.
	searching bool
	first     time.Duration // when the search began
	next      time.Duration // when to ask again
}

// updateAttempt is one lighthouse and the last attempt to get an update from it.
type updateAttempt struct {
	addr  netip.Addr
	fetch *names.UpdateFetch // nil if none is in progress
	began time.Duration
	since time.Duration // of the present question
	sent  int           // how often the present question was sent

	bytes   int           // in its answers
	header  []byte        // of the package after the first part, if it is wanted
	problem uint8         // with its last package, if its signature was not right. Only it gets to know this
	rests   time.Duration // is not asked before this time
	broken  bool          // the last transfer broke off, and it was asked again soon for that reason
}

// isStale reports whether the present question has waited so long that it is probably lost.
func (a *updateAttempt) isStale(now time.Duration) bool {
	return a.fetch != nil && now-a.since > staleAfter
}

func (a *updateAttempt) isOver(now time.Duration) bool {
	return now-a.began >= attemptEnd || now-a.since >= silentEnd
}

func (n *Node) newUpdater() *updater {
	return &updater{
		log:        n.log,
		uptime:     transport.SystemClock().Uptime,
		now:        time.Now,
		random:     rand.Reader,
		send:       n.control.SendBok,
		requestLen: n.requestLen,
		pool:       n.control.CAPool,
		options:    *n.options.Updates,
		replies:    make(chan reply, 16),
		kick:       make(chan struct{}, 1),
	}
}

// configure sets the lighthouses, at the start and at the end of a reload.
func (u *updater) configure(asked []netip.Addr) {
	u.mu.Lock()
	defer u.mu.Unlock()
	var attempts []*updateAttempt
	isNew := false
	for _, addr := range asked {
		if i := slices.IndexFunc(u.asked, func(a *updateAttempt) bool { return a.addr == addr }); i >= 0 {
			attempts = append(attempts, u.asked[i])
		} else {
			attempts = append(attempts, &updateAttempt{addr: addr})
			isNew = true
		}
	}
	u.asked = attempts
	if isNew && u.began {
		u.search()
	}
}

// begin is called after the start with the state of the settings, and again when it has changed. The
// first call asks at once, and so does one that allows updates, because the user expects that something
// happens then. All others change only the next question.
func (u *updater) begin(state UpdateState) {
	u.mu.Lock()
	defer u.mu.Unlock()
	// Never lower than before, unless the time before is unknown.
	if u.known(u.state.Seen) > state.Seen {
		state.Seen = u.state.Seen
	}
	isAllowedNow := u.began && state.Allowed && !u.state.Allowed
	u.state = state
	if isAllowedNow {
		// Questions on their way have said that nothing is wanted.
		for _, a := range u.asked {
			a.fetch = nil
		}
	}
	if isAllowedNow || !u.began {
		u.began = true
		u.search()
	}
}

// search asks now, and again and again until a lighthouse answers. It needs mu.
func (u *updater) search() {
	u.searching, u.first = true, u.uptime()
	u.askAgain()
}

// askAgain asks now, also those lighthouses that do not answer the present question. It needs mu.
func (u *updater) askAgain() {
	now := u.uptime()
	for _, a := range u.asked {
		if a.isStale(now) {
			a.fetch = nil
		}
	}
	u.next = now
	select {
	case u.kick <- struct{}{}:
	default:
	}
}

// rebind is called when the network of the phone has changed.
func (u *updater) rebind() {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := u.uptime()
	isStuck := slices.ContainsFunc(u.asked, func(a *updateAttempt) bool { return a.isStale(now) || a.broken })
	switch {
	case !u.began:
	case u.searching:
		u.askAgain()
	case u.knowsNone(), u.state.Allowed && (isStuck || now-u.answered > freshAnswer):
		u.search()
	}
}

// noteNames notes that a lighthouse has answered a request for the list of names. The first time, this shows
// that there is a tunnel now, so it is a good moment to ask. The search begins anew, because its time without
// a network says nothing about the lighthouse.
func (u *updater) noteNames() {
	u.mu.Lock()
	if !u.reached && u.searching {
		u.search()
	}
	u.mu.Unlock()
	u.noteReached()
}

// noteReached reports the first answer of a lighthouse. It must not change the search: the lock was free
// since the answer was handled, and a new search may have begun meanwhile.
func (u *updater) noteReached() {
	u.mu.Lock()
	before := u.reached
	u.reached = true
	u.mu.Unlock()
	if !before {
		u.log.Info("A lighthouse has answered")
		if u.options.Reached != nil {
			u.options.Reached()
		}
	}
}

// knowsNone reports whether the lighthouses seem to know no updates, as those of version 1.2.0 and older:
// they have answered about names, but never about updates. It needs mu.
func (u *updater) knowsNone() bool { return u.reached && !u.fed }

// plan sets the time of the next questions. It needs mu.
func (u *updater) plan(now time.Duration) {
	// Without this, a phone would ask lighthouses that know no updates every 10 minutes for ever. Without
	// permission, it only wanted to know whether one answers.
	if u.searching && now-u.first >= earlyUpdates && (u.knowsNone() || u.reached && !u.state.Allowed) {
		u.searching = false
	}
	if !u.searching {
		var random [4]byte
		io.ReadFull(u.random, random[:]) // the random numbers of the system never fail
		spread := uint32((maxUpdatePause - minUpdatePause) / time.Second)
		u.next = now + minUpdatePause + time.Duration(binary.BigEndian.Uint32(random[:])%(spread+1))*time.Second
		return
	}
	// The time decides, not the number of questions. One that is asked early, or falls together with one on
	// its way, must not take the place of the next.
	i := slices.IndexFunc(firstQuestions, func(d time.Duration) bool { return u.first+d > now })
	switch {
	case i >= 0:
		u.next = u.first + firstQuestions[i]
	case now-u.first < earlyUpdates:
		u.next = now + updateLook
	default:
		u.next = now + latePause
	}
}

// handle takes an answer over from the goroutine that reads the socket. If too many are waiting, it is
// lost, and the question will be repeated.
func (u *updater) handle(from []netip.Addr, message []byte) {
	u.mu.Lock()
	expected := slices.ContainsFunc(u.asked, func(a *updateAttempt) bool { return a.fetch != nil && slices.Contains(from, a.addr) })
	u.mu.Unlock()
	if !expected {
		return
	}
	select {
	case u.replies <- reply{from, bytes.Clone(message)}:
	default:
	}
}

// run does the work until the node ends.
func (u *updater) run(ctx context.Context) {
	defer func() {
		if p := recover(); p != nil {
			u.log.Error("Updates are no longer fetched", "error", fmt.Sprint(p))
		}
	}()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for ctx.Err() == nil {
		questions, next := u.due()
		for _, q := range questions {
			u.send(q.to, q.message)
		}
		timer.Stop()
		if next > 0 {
			timer.Reset(next)
		}
		select {
		case <-ctx.Done():
		case <-u.kick:
		case r := <-u.replies:
			u.receive(r)
		case <-timer.C:
		}
	}
}

// due ends the attempts whose time is over, begins new ones if it is time, and returns the questions that
// have to be sent now. next is the time until the next call, 0 if there is nothing to do.
func (u *updater) due() (questions []request, next time.Duration) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.began {
		return nil, 0
	}
	now := u.uptime()
	for _, a := range u.asked {
		if a.fetch == nil || !a.isOver(now) {
			continue
		}
		a.fetch = nil // silent
		// Without this, a package would come an hour later because of a gap in the network. Only once, because a
		// hacked lighthouse can do it each time.
		if a.bytes > 0 && !a.broken {
			a.broken = true
			u.next = min(u.next, now+latePause)
		}
	}
	if u.mayAsk() && now >= u.next {
		if !u.searching && !u.knowsNone() {
			u.searching, u.first = true, now
		}
		for _, a := range u.asked {
			if a.fetch == nil && now >= a.rests {
				a.fetch = names.NewUpdateFetch(u.question(a), u.requestLen(), u.random)
				a.began, a.since, a.sent, a.bytes, a.header = now, now, 0, 0, nil
			}
		}
		u.plan(now)
	}

	at := func(t time.Duration) {
		if d := max(t-now, time.Millisecond); next == 0 || d < next {
			next = d
		}
	}
	for _, a := range u.asked {
		if a.fetch == nil {
			continue
		}
		at(min(a.began+attemptEnd, a.since+silentEnd))
		if a.sent == 0 || a.sent <= len(repeats) && now-a.since >= repeats[a.sent-1] {
			a.sent++
			questions = append(questions, request{to: a.addr, message: a.fetch.Request()})
		}
		if a.sent <= len(repeats) {
			at(a.since + repeats[a.sent-1])
		}
	}
	if u.mayAsk() {
		at(min(u.next, now+updateLook))
	}
	return questions, next
}

// mayAsk reports whether there will be more questions. Without permission, the phone only wants to know
// whether a lighthouse answers, and to say that it takes no updates. It needs mu.
func (u *updater) mayAsk() bool { return u.state.Allowed || u.searching }

// question returns what the phone says to a lighthouse. It needs mu.
func (u *updater) question(a *updateAttempt) names.Question {
	used := u.known(u.state.Used)
	q := names.Question{Used: used, Seen: u.seen()}
	switch {
	case a.problem != 0:
		q.Problem = a.problem // its time is not certain
	case !u.state.Allowed:
		q.Problem = ProblemOff
	default:
		q.Problem, q.ProblemWith = u.state.Problem, u.state.ProblemWith
		if u.refused != 0 && u.with > q.ProblemWith {
			q.Problem, q.ProblemWith = u.refused, u.with
		}
		if q.ProblemWith <= used {
			q.Problem, q.ProblemWith = 0, 0
		}
	}
	return q
}

// seen needs mu.
func (u *updater) seen() uint32 {
	return max(u.known(u.state.Used), u.known(u.state.Seen), u.known(u.passed))
}

// known returns 0 for a time that lies more than a day ahead. It was made by a computer with a wrong
// clock, and no update would be newer. The clock of this moment counts: that of the phone can be wrong
// at the start as well, and is right once it reaches a lighthouse.
func (u *updater) known(seconds uint32) uint32 {
	if time.Unix(int64(seconds), 0).After(u.now().Add(maxAhead)) {
		return 0
	}
	return seconds
}

// receive handles one answer. Everything that takes time happens without mu.
func (u *updater) receive(r reply) {
	u.mu.Lock()
	i := slices.IndexFunc(u.asked, func(a *updateAttempt) bool {
		return a.fetch != nil && a.fetch.IsAnsweredBy(r.message) && slices.Contains(r.from, a.addr)
	})
	if i < 0 {
		u.mu.Unlock()
		return
	}
	a := u.asked[i]
	fetch := a.fetch // begin can remove it
	state := fetch.Reply(r.message)
	now := u.uptime()
	a.since, a.sent = now, 0
	a.bytes += len(r.message)
	u.fed, u.answered = true, now
	if u.searching {
		u.searching = false
		u.plan(now)
	}
	data, allowed := fetch.Received(), u.state.Allowed
	u.mu.Unlock()
	u.noteReached()

	if !allowed {
		u.finish(a, 0)
		return
	}
	switch state {
	case names.FetchUnchanged:
		u.finish(a, 0)
	case names.FetchFailed:
		if fetch.IsTooLong() || a.bytes > smallLoss {
			u.finish(a, ProblemDamaged)
		} else {
			u.finish(a, 0)
		}
	case names.FetchMore:
		if a.header != nil {
			return
		}
		if problem, wanted := u.checkHeader(data); !wanted {
			u.finish(a, problem)
			return
		}
		a.header = bytes.Clone(data[:enroll.UpdateHeaderLen])
	case names.FetchDone:
		// With another header at the end than at the beginning, a hacked lighthouse could cause much traffic
		// without a pause. If another lighthouse has been faster with the same package, the header is the same.
		if a.header != nil && !bytes.HasPrefix(data, a.header) {
			if _, wanted := u.checkHeader(data); !wanted {
				u.finish(a, ProblemDamaged)
				return
			}
		}
		u.finish(a, u.examine(a.addr, data))
	}
}

// finish ends an attempt. problem concerns only this lighthouse.
func (u *updater) finish(a *updateAttempt, problem uint8) {
	u.mu.Lock()
	defer u.mu.Unlock()
	a.fetch, a.problem, a.broken = nil, problem, false
	if problem == ProblemDamaged {
		a.rests = u.uptime() + badPause
	}
	if problem != 0 {
		u.log.Warn("An update was refused", "lighthouse", a.addr, "problem", problemWord(problem))
	}
}

// checkHeader makes steps 1 to 4 of DESIGN 17.3, so that nobody fetches a package in vain. problem is 0 if
// it is only of no interest.
func (u *updater) checkHeader(data []byte) (problem uint8, wanted bool) {
	h, err := enroll.ReadUpdateHeader(data)
	if err != nil {
		return ProblemDamaged, false
	}
	_, present := u.options.Identity()
	if present == nil || !bytes.Equal(h.NodeKey[:], present.PublicKey()) {
		return ProblemDamaged, false
	}
	u.mu.Lock()
	seen := u.seen()
	u.mu.Unlock()
	if h.Created.Unix() <= int64(seen) || h.Created.Before(present.NotBefore()) || h.Created.After(u.now().Add(maxAhead)) {
		return 0, false
	}
	if _, err := h.FindSigner(u.pool()); err != nil {
		return ProblemOtherCA, false
	}
	return 0, true
}

// examine checks a whole package and offers it. The result is a problem that concerns only the lighthouse
// that has sent it. Everything behind the signature concerns the package, and all of them get to know it.
func (u *updater) examine(from netip.Addr, data []byte) (problem uint8) {
	if problem, wanted := u.checkHeader(data); !wanted {
		return problem
	}
	p, err := enroll.ReadUpdate(data)
	if err == nil {
		err = p.Verify(u.pool())
	}
	if err != nil {
		return problemOf(err)
	}
	created := uint32(p.Created.Unix())
	u.mu.Lock()
	u.passed = max(u.passed, created)
	u.mu.Unlock()

	refused := u.open(p)
	if refused == 0 {
		u.log.Info("An update is available", "created", p.Created, "lighthouse", from)
		return 0
	}
	u.log.Warn("An update was refused", "created", p.Created, "lighthouse", from, "problem", problemWord(refused))
	u.mu.Lock()
	defer u.mu.Unlock()
	u.refused, u.with = refused, created
	return 0
}

// open makes the other steps. A package that causes a panic must not end the node, because it would be
// there again after the next start.
func (u *updater) open(p *enroll.Update) (problem uint8) {
	defer func() {
		if recover() != nil {
			problem = ProblemContent
		}
	}()
	key, present := u.options.Identity()
	opened, err := p.Open(key, present)
	if err != nil {
		return problemOf(err)
	}
	return u.options.Offer(opened)
}

// problemOf returns the number for an error of package enroll.
func problemOf(err error) uint8 {
	if e, ok := errors.AsType[*enroll.Error](err); ok {
		switch e.Code {
		case enroll.CodeDamaged:
			return ProblemDamaged
		case enroll.CodeOtherCA:
			return ProblemOtherCA
		case enroll.CodeCertificate:
			return ProblemCertificate
		}
	}
	return ProblemContent
}

// BeginUpdates tells a node that was made with Options.Updates which settings it uses, and lets it ask for
// updates from now on.
func (n *Node) BeginUpdates(state UpdateState) {
	if n.updater != nil {
		n.updater.begin(state)
	}
}
