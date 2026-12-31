package node

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"

	bokconfig "github.com/tigrino/bok/internal/config"
	"github.com/tigrino/bok/internal/enroll"
	"github.com/tigrino/bok/internal/names"
)

const (
	updateEnding   = ".update"
	maxUpdateFiles = 4096
	maxUpdateBytes = 16 << 20 // of all packages together
	maxAskedNodes  = 4096     // that a lighthouse remembers
	// maxLoggedFiles keeps the log short if a whole directory cannot be used.
	maxLoggedFiles = 16

	// maxAhead is how far the time of a package may be ahead of the clock. Such a package comes from a
	// computer with a wrong clock, and would use up all times until then.
	maxAhead = 24 * time.Hour
)

// updateService hands out the packages that the administrator has put into a directory
// (DESIGN 17.7). It signs nothing and cannot read them.
type updateService struct {
	log   *slog.Logger
	pool  func() *cert.CAPool
	now   func() time.Time
	since time.Time // when the node has started

	present atomic.Pointer[offers] // never nil

	mu    sync.Mutex // held only for a moment, because questions arrive in the goroutine of the socket
	asked map[nodeKey]*question
}

// nodeKey is the public key of a node.
type nodeKey [32]byte

// offers is the content of the directory. It is never changed.
type offers struct {
	directory string // empty without one
	packages  map[nodeKey]*offer
	unusable  []unusableFile
}

type offer struct {
	created uint32
	size    int
	content *names.Package
}

// unusableFile has the name of a file without the directory, or the directory itself.
type unusableFile struct{ name, problem string }

// question is what a node has said last.
type question struct {
	names.Question
	peer *cert.CachedCertificate // of the tunnel. It must not be changed
	at   time.Time
}

func (n *Node) newUpdateService() *updateService {
	s := &updateService{log: n.log, pool: n.control.CAPool, now: time.Now, asked: make(map[nodeKey]*question)}
	s.since = s.now()
	s.present.Store(&offers{})
	return s
}

// load reads the directory, at the start and at the end of each reload, when the new CAs are in force.
// It returns false if something in it cannot be used. Everything else is handed out.
func (s *updateService) load(directory string) (ok bool) {
	next := &offers{directory: directory}
	if directory != "" {
		next.read(s.pool(), s.now())
	}
	s.present.Store(next)
	for i, file := range next.unusable {
		if i == maxLoggedFiles {
			s.log.Warn("More files with updates cannot be used", "count", len(next.unusable)-i)
			break
		}
		path := file.name
		if path != directory {
			path = filepath.Join(directory, file.name)
		}
		s.log.Warn("A file with an update cannot be used", "file", path, "error", file.problem)
	}
	if directory != "" {
		s.log.Info("Updates are handed out", "packages", len(next.packages), "directory", directory)
	}
	return len(next.unusable) == 0
}

func (o *offers) read(cas *cert.CAPool, now time.Time) {
	o.packages = make(map[nodeKey]*offer)
	refuse := func(name string, err error) {
		o.unusable = append(o.unusable, unusableFile{name, withoutPath(err).Error()})
	}
	entries, err := os.ReadDir(o.directory) // sorted by name
	if err != nil {
		refuse(o.directory, err)
		return
	}
	files := make(map[nodeKey]string)
	number, total := 0, 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, updateEnding) || entry.IsDir() {
			continue
		}
		if number++; number > maxUpdateFiles {
			refuse(name, fmt.Errorf("more than %d files", maxUpdateFiles))
			continue
		}
		key, found, err := readOffer(filepath.Join(o.directory, name), cas, now)
		if err != nil {
			refuse(name, err)
			continue
		}
		before := o.packages[key]
		switch {
		case before != nil && before.created == found.created:
			refuse(name, errors.New("another file for the same node has the same time"))
			continue
		case before != nil && before.created > found.created:
			refuse(name, errOlder)
			continue
		}
		if before != nil {
			total -= before.size
		}
		if total+found.size > maxUpdateBytes {
			if before != nil {
				total += before.size
			}
			refuse(name, fmt.Errorf("all files together have more than %d MiB", maxUpdateBytes>>20))
			continue
		}
		if before != nil {
			refuse(files[key], errOlder)
		}
		total += found.size
		o.packages[key], files[key] = found, name
	}
}

var errOlder = errors.New("another file for the same node is newer")

// readOffer checks what everybody can check without the private key of the node.
func readOffer(path string, cas *cert.CAPool, now time.Time) (key nodeKey, o *offer, err error) {
	data, err := readUpdateFile(path)
	if err != nil {
		return key, nil, err
	}
	u, err := enroll.ReadUpdate(data)
	if err != nil {
		return key, nil, err
	}
	if err := u.Verify(cas); err != nil {
		return key, nil, err
	}
	if u.Created.After(now.Add(maxAhead)) {
		return key, nil, errors.New("made more than a day in the future")
	}
	return u.NodeKey, &offer{uint32(u.Created.Unix()), len(data), names.NewPackage(data)}, nil
}

func readUpdateFile(path string) ([]byte, error) {
	// Neither a link nor a named pipe may do any harm.
	f, err := os.OpenFile(path, os.O_RDONLY|openFlags, 0)
	if isLink(err) {
		return nil, errNotRegular
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errNotRegular
	}
	data, err := io.ReadAll(io.LimitReader(f, enroll.MaxUpdate+1))
	if err != nil {
		return nil, err
	}
	if len(data) > enroll.MaxUpdate {
		return nil, fmt.Errorf("larger than %d KiB", enroll.MaxUpdate>>10)
	}
	return data, nil
}

// answer answers the question of a node. The key in its certificate decides what it gets, so nobody can
// ask for others. "Nothing new" is an answer as well, because it shows a phone that it was reached.
func (s *updateService) answer(peer *cert.CachedCertificate, message []byte) []byte {
	q, ok := names.ReadQuestion(message)
	if !ok || peer == nil {
		return nil
	}
	public := peer.Certificate.PublicKey()
	if len(public) != len(nodeKey{}) {
		return names.AnswerUpdate(nil, message) // the curve P256, for which there are no packages
	}
	key := nodeKey(public)
	s.note(key, &question{q, peer, s.now()})
	o := s.present.Load().packages[key]
	if o == nil || o.created <= q.Seen {
		return names.AnswerUpdate(nil, message)
	}
	return names.AnswerUpdate(o.content, message)
}

func (s *updateService) note(key nodeKey, q *question) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.asked[key] != nil || len(s.asked) < maxAskedNodes {
		s.asked[key] = q
	}
}

// loadUpdates reads the settings of the section bok_updates.
func (n *Node) loadUpdates(c *config.C) error {
	if n.options.LoadUpdates == nil {
		return nil
	}
	settings, err := n.options.LoadUpdates(c)
	if err == nil {
		n.updates.Store(settings)
	}
	return err
}

// logUpdatesWarnings is for the program. The library has warnings of its own.
func (n *Node) logUpdatesWarnings(c *config.C) {
	settings := n.updates.Load()
	if settings == nil || n.options.Updates != nil {
		return
	}
	for _, w := range updatesWarnings(settings, c.GetBool("lighthouse.am_lighthouse", false)) {
		n.log.Warn(w)
	}
}

func updatesWarnings(settings *bokconfig.Updates, isLighthouse bool) (warnings []string) {
	if settings.Fetch {
		warnings = append(warnings, "bok_updates.fetch is ignored, only the library fetches updates")
	}
	if settings.Directory != "" && !isLighthouse {
		warnings = append(warnings, "bok_updates.directory is ignored, this node is no lighthouse")
	}
	return warnings
}
