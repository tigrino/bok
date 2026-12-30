package node

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"

	"github.com/tigrino/bok/internal/names"
)

// collectInterval is how often a lighthouse looks for new certificates.
const collectInterval = 10 * time.Second

// nameService collects the certificates of all nodes on a lighthouse and hands them out
// (DESIGN 15.8). Nothing in it may end the node.
type nameService struct {
	log      *slog.Logger
	networks []netip.Prefix // of this node

	settings     func() *names.Settings
	certificates func() []cert.Certificate
	pool         func() *cert.CAPool
	now          func() time.Time

	// present is what is handed out, nil while the names are switched off.
	present atomic.Pointer[handout]

	failed atomic.Bool   // the list is not renewed any more
	ended  chan struct{} // closed when run has ended

	mu       sync.Mutex // protects the fields below, and is not held while a file is used
	store    *names.Store
	dirty    bool              // the store has changed since it was written
	tooMany  map[string]bool   // fingerprints of certificates without room that are in the log
	equal    map[string]string // ambiguous names in the log, with their fingerprints
	compared time.Time         // when names were compared the last time
	compare  time.Time         // when that is necessary again, zero for never

	file nameFile
}

// handout is never changed.
type handout struct {
	list     *names.List
	table    *names.Table
	settings *names.Settings
	pool     *cert.CAPool
}

func (n *Node) newNameService() *nameService {
	return &nameService{
		log:          n.log,
		networks:     n.networks,
		settings:     n.names.Load,
		certificates: n.certificates,
		pool:         n.control.CAPool,
		now:          time.Now,
		ended:        make(chan struct{}),
		tooMany:      make(map[string]bool),
		equal:        make(map[string]string),
		file:         newNameFile(n.options.StateDir, n.log),
	}
}

// certificates returns those of all tunnels and that of this node. Nebula keeps only the version
// that a peer has used.
func (n *Node) certificates() []cert.Certificate {
	var all []cert.Certificate
	for _, host := range n.control.ListHostmapHosts(false) {
		all = append(all, host.Cert)
	}
	if len(n.networks) > 0 {
		all = append(all, n.control.GetCertByVpnIp(n.networks[0].Addr()))
	}
	return all
}

// answer answers a request of another node.
func (s *nameService) answer(message []byte) []byte {
	// After a reload, the setting counts at once.
	present := s.present.Load()
	if present == nil || !s.settings().Enabled {
		return nil
	}
	return names.Answer(present.list, message)
}

// guard runs f. A panic must not end a node that is needed for more than names.
func (s *nameService) guard(f func()) (ok bool) {
	defer func() {
		if p := recover(); p != nil {
			s.failed.Store(true)
			s.log.Error("Names are no longer renewed", "error", fmt.Sprint(p))
		}
	}()
	f()
	return true
}

// load reads the file at the start of the node.
func (s *nameService) load() {
	store := s.file.read()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store = store
}

// run renews the list until the node ends.
func (s *nameService) run(ctx context.Context) {
	defer close(s.ended)
	// A reload may have collected something just before the end.
	defer s.guard(s.save)
	ticker := time.NewTicker(collectInterval)
	defer ticker.Stop()
	for s.guard(s.save) {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if !s.guard(s.update) {
			return
		}
	}
}

// update collects the certificates and makes a new list if anything has changed. It is also
// called at the end of each reload, when the new CAs and block list are in force.
func (s *nameService) update() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store == nil {
		return // a reload before the start
	}
	settings := s.settings()
	if !settings.Enabled {
		s.present.Store(nil)
		return
	}
	old, pool, now := s.present.Load(), s.pool(), s.now()
	for _, c := range s.certificates() {
		changed, removed := s.store.Add(c, pool)
		s.dirty = s.dirty || changed
		s.warnTooMany(removed)
	}

	list, left := s.store.List(pool, now)
	s.warnTooMany(left)
	present := old
	if old == nil || old.list.Hash() != list.Hash() || old.settings != settings || old.pool != pool {
		// The address only separates the lists of several lighthouses.
		lists := names.Lists{netip.Addr{}: list}
		present = &handout{list, names.NewTable(settings, s.networks, nil, pool, lists), settings, pool}
		s.present.Store(present)
		s.compare = now
	}
	switch {
	case old == nil:
		s.log.Info("Names are handed out", "hosts", list.Len(), "file", s.file.path)
	case old.list.Hash() != list.Hash():
		s.log.Info("List of names changed", "hosts", list.Len())
	}
	// Without a new table, the result only changes when a certificate begins or ends, or if
	// somebody has set the clock back.
	if !s.compare.IsZero() && !now.Before(s.compare) || now.Before(s.compared) {
		s.warnAmbiguous(present.table.Hosts(now))
		s.compared = now
		s.compare, _ = present.table.NextChange(now)
	}
}

func (s *nameService) warnTooMany(certificates []cert.Certificate) {
	for _, c := range certificates {
		if fingerprint, err := c.Fingerprint(); err == nil && !s.tooMany[fingerprint] {
			s.tooMany[fingerprint] = true
			s.log.Warn("A certificate does not fit into the list of names", "name", c.Name(), "fingerprint", fingerprint)
		}
	}
}

const (
	// adviceAddress and adviceHosts are the two ways out if two certificates have the same name.
	// Blocking the wrong one would take a computer off the network.
	adviceAddress = "If a host got a new address, put the fingerprint of its old certificate into pki.blocklist on every lighthouse."
	adviceHosts   = "If two hosts have the same name, sign a new certificate with another name for one of them, install it, and then block its old one in the same way."
)

// warnAmbiguous reports each ambiguous name with all of its certificates, also expired ones, and
// again if these have changed.
func (s *nameService) warnAmbiguous(entries []names.Entry) {
	equal := make(map[string]string)
	for _, group := range ambiguous(entries) {
		fingerprints := make([]string, len(group))
		for i, e := range group {
			fingerprints[i] = e.Fingerprint
		}
		name := group[0].Answered
		equal[name] = strings.Join(fingerprints, " ")
		if s.equal[name] != equal[name] {
			s.log.Warn("Two certificates have the same name, it is not answered",
				"name", name, "fingerprints", fingerprints, "advice", adviceAddress+" "+adviceHosts)
		}
	}
	s.equal = equal
}

// ambiguous returns the certificates of each ambiguous name together, the newest one first.
func ambiguous(entries []names.Entry) [][]names.Entry {
	byName := make(map[string][]names.Entry)
	for _, e := range entries {
		if e.Ambiguous {
			byName[e.Answered] = append(byName[e.Answered], e)
		}
	}
	var groups [][]names.Entry
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		slices.SortStableFunc(byName[name], func(a, b names.Entry) int { return b.Begins.Compare(a.Begins) })
		groups = append(groups, byName[name])
	}
	return groups
}

// save writes the store if it has changed. After an error, the next call tries it again.
func (s *nameService) save() {
	if data, ok := s.takeChange(); ok && !s.file.write(data) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.dirty = true
	}
}

// takeChange returns the new content of the file, if there is one.
func (s *nameService) takeChange() (data []byte, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty || s.file.path == "" {
		return nil, false
	}
	s.dirty = false
	return s.store.Bytes(), true
}

// loadNames reads the settings at the start.
func (n *Node) loadNames(c *config.C) error {
	if n.options.LoadNames == nil {
		return nil
	}
	settings, err := n.options.LoadNames(c)
	if err == nil {
		n.names.Store(settings)
	}
	return err
}

// NamesWarnings describes settings that work but could surprise the users of the network.
func NamesWarnings(s *names.Settings) []string {
	if warn, _ := names.CheckZone(s.Zone); warn {
		return []string{fmt.Sprintf("bok_names.zone: names in %s are never looked up on the Internet", s.Zone)}
	}
	return nil
}

func (n *Node) logNamesWarnings() {
	if s := n.names.Load(); s != nil {
		for _, w := range NamesWarnings(s) {
			n.log.Warn(w)
		}
	}
}
