//go:build linux

package libbok

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"

	"github.com/tigrino/bok/internal/enroll"
	"github.com/tigrino/bok/internal/node"
)

// updateVersion tells the app that the library fetches updates.
const updateVersion = 1

// updateRun is what a run knows about updates (DESIGN 17.11). The app gets the events from it, one after
// the other.
type updateRun struct {
	mu        sync.Mutex
	changed   *sync.Cond // on mu, after each change of the fields below
	began     bool       // the app has called UpdateBegin
	reached   bool       // a lighthouse has answered
	told      bool       // the app knows that
	available string     // the last update as JSON, if nobody has fetched it yet
	ended     bool
	waiting   int // calls of UpdateWait
}

func newUpdateRun() *updateRun {
	u := &updateRun{}
	u.changed = sync.NewCond(&u.mu)
	return u
}

// change changes a field and wakes everybody who waits.
func (u *updateRun) change(f func()) {
	u.mu.Lock()
	defer u.mu.Unlock()
	f()
	u.changed.Broadcast()
}

// wait returns the next event, or an empty text when the run ends.
func (u *updateRun) wait() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.waiting++
	defer func() {
		u.waiting--
		u.changed.Broadcast()
	}()
	for !u.ended {
		switch {
		case !u.began:
		case u.reached && !u.told:
			u.told = true
			return toJSON(struct {
				Event string `json:"event"`
			}{"reached"})
		case u.told && u.available != "":
			event := u.available
			u.available = ""
			return event
		}
		u.changed.Wait()
	}
	return ""
}

// end lets all calls of wait return, and waits until they have.
func (u *updateRun) end() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.ended, u.available = true, ""
	u.changed.Broadcast()
	for u.waiting > 0 {
		u.changed.Wait()
	}
}

// identityOfRun is what the check of an update compares with. It is protected by Library.mu.
type identityOfRun struct {
	key         string // private, PEM
	present     cert.Certificate
	cas         []string // fingerprints, sorted
	lighthouses string   // with their addresses, see waysToLighthouses
}

func identityOf(n *checked) (identityOfRun, error) {
	c := config.NewC(nil)
	c.Settings = n.settings
	pool, err := cert.NewCAPoolFromPEM([]byte(c.GetString("pki.ca", "")))
	if pool == nil {
		return identityOfRun{}, coded(codeCA, fmt.Errorf("pki.ca: %w", err))
	}
	return identityOfRun{
		key:         c.GetString("pki.key", ""),
		present:     n.certificate,
		cas:         slices.Sorted(maps.Keys(pool.CAs)),
		lighthouses: waysToLighthouses(c),
	}, nil
}

// waysToLighthouses describes lighthouse.hosts and their entries in static_host_map. The order does not
// matter.
func waysToLighthouses(c *config.C) string {
	ways := make(map[netip.Addr]any)
	for key, value := range c.GetMap("static_host_map", nil) {
		if addr, err := netip.ParseAddr(key); err == nil {
			ways[addr.Unmap()] = value
		}
	}
	var all []string
	for _, host := range c.GetStringSlice("lighthouse.hosts", nil) {
		addr, err := netip.ParseAddr(host)
		if err != nil {
			continue
		}
		var entries []string
		switch value := ways[addr.Unmap()].(type) {
		case nil:
		case []any:
			for _, entry := range value {
				entries = append(entries, fmt.Sprint(entry))
			}
		default:
			entries = append(entries, fmt.Sprint(value))
		}
		slices.Sort(entries)
		all = append(all, addr.Unmap().String()+" "+strings.Join(entries, " "))
	}
	slices.Sort(all)
	return strings.Join(slices.Compact(all), "\n")
}

// options lets the node of a run ask for updates.
func (u *updateRun) options(l *Library, r *run) *node.UpdateOptions {
	return &node.UpdateOptions{
		Identity: func() (string, cert.Certificate) {
			l.mu.Lock()
			defer l.mu.Unlock()
			return r.identity.key, r.identity.present
		},
		Offer: func(o *enroll.Opened) uint8 {
			event, problem := l.updateEvent(r, o)
			if problem == 0 {
				u.change(func() { u.available = event })
			}
			return problem
		},
		Reached: func() { u.change(func() { u.reached = true }) },
	}
}

// updateEvent makes the last step of DESIGN 17.3 and returns the event for the app, or the number of a
// problem.
func (l *Library) updateEvent(r *run, o *enroll.Opened) (event string, problem uint8) {
	texts, err := textsOf(o)
	if err != nil {
		return "", node.ProblemContent
	}
	n, err := check(arguments{texts.Config, texts.Keys, toJSON(texts.PKI)})
	if err == nil {
		err = n.test(true)
	}
	if err != nil {
		switch codeOf(err) {
		case codeCert, codeExpired, codeNotYetValid:
			return "", node.ProblemCertificate
		}
		return "", node.ProblemSettings
	}
	// The app would write more into its log than the user has agreed to. The section cannot be left out,
	// because the settings go to the app as they are.
	if _, ok := n.settings["logging"]; ok {
		return "", node.ProblemSettings
	}
	next, err := identityOf(n)
	if err != nil {
		return "", node.ProblemSettings
	}
	l.mu.Lock()
	present := r.identity
	l.mu.Unlock()
	changed := []string{}
	if !slices.Equal(present.cas, next.cas) {
		changed = append(changed, "ca")
	}
	if present.lighthouses != next.lighthouses {
		changed = append(changed, "lighthouses")
	}
	return toJSON(struct {
		Event   string   `json:"event"`
		Created string   `json:"created"`
		Changed []string `json:"changed"`
		openedTexts
	}{"update", utc(o.Created), changed, *texts}), 0
}

// UpdateBegin tells the running node which settings it uses, and lets it ask for updates. The times are
// texts as in the results, or empty. problem says why the update of the time problemWith is not in use,
// or is empty.
func (l *Library) UpdateBegin(used, seen string, ask bool, problem, problemWith string) (result string) {
	defer catch(func(text string) { result = text })
	now := time.Now()
	state := node.UpdateState{Allowed: ask}
	var err error
	if state.Used, err = readTime("used", used, now); err != nil {
		return err.Error()
	}
	if state.Seen, err = readTime("seen", seen, now); err != nil {
		return err.Error()
	}
	if problem != "" {
		var ok bool
		if state.Problem, ok = node.AppProblem(problem); !ok {
			return "problem: unknown"
		}
		if problemWith == "" {
			return "problem: needs a time"
		}
	}
	if with, err := parseTime(problemWith); err != nil {
		return "problem_with: not a time"
	} else if problem != "" {
		state.ProblemWith = with
	}

	const notRunning = "no node with names is running"
	r := l.running()
	if r == nil || r.updates == nil {
		return notRunning
	}
	l.mu.Lock()
	state.Allowed = state.Allowed && r.fetchUpdates
	l.mu.Unlock()
	if !r.node.BeginUpdates(state) {
		return notRunning
	}
	r.updates.change(func() { r.updates.began = true })
	return ""
}

// UpdateWait waits for the next event of the node and returns it as JSON. The result is empty when the
// node ends, and at once without a node that was started by StartNames.
func (l *Library) UpdateWait() (result string) {
	defer catch(func(string) { result = "" })
	l.mu.Lock()
	r := l.current
	l.mu.Unlock()
	if r == nil || r.updates == nil {
		return ""
	}
	return r.updates.wait()
}

// readTime returns 0 for a time that lies more than a day ahead. It was made by a computer with a wrong
// clock, and no update would be newer.
func readTime(name, text string, now time.Time) (uint32, error) {
	seconds, err := parseTime(text)
	if err != nil {
		return 0, errors.New(name + ": not a time")
	}
	if time.Unix(int64(seconds), 0).After(now.Add(24 * time.Hour)) {
		return 0, nil
	}
	return seconds, nil
}

// parseTime returns 0 for an empty text.
func parseTime(text string) (uint32, error) {
	if text == "" {
		return 0, nil
	}
	t, err := time.Parse(time.RFC3339, text)
	if err != nil || t.Unix() < 0 || t.Unix() > 1<<32-1 {
		return 0, errors.New("not a time")
	}
	return uint32(t.Unix()), nil
}
