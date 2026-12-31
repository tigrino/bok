package names

import (
	"bytes"
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/slackhq/nebula/cert"
)

// Store is what a lighthouse has seen. It is used by one goroutine.
type Store struct {
	entries []*stored
	size    int // of all entries together

	// pool is the one for which the results in the entries are valid, and refused.
	pool    *cert.CAPool
	refused map[string]bool // fingerprints of certificates without room
}

type stored struct {
	signed
	data    []byte // the entry in a list
	checked bool   // accepts is the result for Store.pool
	accepts bool
}

// ParseStore reads what Bytes has returned. skipped is as for ParseList. Such entries are not
// kept.
func ParseStore(data []byte) (s *Store, skipped int, err error) {
	if len(data) > MaxStore {
		return nil, 0, errTooLarge
	}
	if err := checkEntries(data); err != nil {
		return nil, 0, err
	}
	s = &Store{}
	seen := make(map[string]bool)
	for c := range entries(data) {
		e := newStored(c)
		if e == nil {
			skipped++
		} else if !seen[e.fingerprint] {
			seen[e.fingerprint] = true
			s.entries = append(s.entries, e)
		}
	}
	s.size = sizeOf(s.entries)
	return s, skipped, nil
}

// newStored returns nil for everything that ParseStore would not read again.
func newStored(c cert.Certificate) *stored {
	if c == nil || c.IsCA() {
		return nil
	}
	data := appendEntry(nil, c)
	if data == nil {
		return nil
	}
	// The entry has a copy of its own.
	version, binary, _, _ := nextEntry(data)
	if c = parseCertificate(version, binary); c == nil {
		return nil
	}
	fingerprint, err := c.Fingerprint()
	if err != nil {
		return nil
	}
	return &stored{signed: signed{c, fingerprint}, data: data}
}

func sizeOf(entries []*stored) int {
	size := 0
	for _, e := range entries {
		size += len(e.data)
	}
	return size
}

// Bytes returns the form for storage.
func (s *Store) Bytes() []byte { return joined(s.entries) }

// Certificates returns everything in the store, also what is no longer usable. The certificates
// must not be changed.
func (s *Store) Certificates() []cert.Certificate { return certificatesOf(s.entries) }

func joined(entries []*stored) []byte {
	var data []byte
	for _, e := range entries {
		data = append(data, e.data...)
	}
	return data
}

// Add adds a certificate, and removes those that it replaces. removed contains the certificates
// for which there is no room, possibly the new one. pool are the present CAs with the block list.
// They can be wrong for a while, so nothing is removed because the pool does not accept it. But such
// a certificate must not keep out or remove another one either: a node that goes back to its earlier
// certificate, because the later one was stolen and blocked, would be missing for ever.
func (s *Store) Add(c cert.Certificate, pool *cert.CAPool) (changed bool, removed []cert.Certificate) {
	if c == nil {
		return false, nil
	}
	s.use(pool)
	fingerprint, err := c.Fingerprint()
	if err != nil || s.refused[fingerprint] ||
		slices.ContainsFunc(s.entries, func(e *stored) bool { return e.fingerprint == fingerprint }) {
		return false, nil
	}
	added := newStored(c)
	if added == nil {
		if c.IsCA() || !isTooLarge(c) {
			return false, nil
		}
		s.refuse(fingerprint)
		return false, []cert.Certificate{c}
	}
	if slices.ContainsFunc(s.entries, func(e *stored) bool { return s.isAccepted(e) && e.replaces(added) }) {
		return false, nil
	}

	replaced := func(e *stored) bool { return s.isAccepted(added) && added.replaces(e) }
	size := s.size + len(added.data)
	var out []*stored
	if size > MaxStore {
		candidates := slices.DeleteFunc(slices.Clone(s.entries), replaced)
		candidates = append(candidates, added)
		size = sizeOf(candidates)
		slices.SortFunc(candidates, func(a, b *stored) int {
			if x, y := s.isAccepted(a), s.isAccepted(b); x != y {
				if y {
					return -1
				}
				return 1
			}
			return endsEarlier(a, b)
		})
		for size > MaxStore {
			first := candidates[0]
			if first == added {
				// If the others went first, certificates of different sizes could take turns.
				s.refuse(fingerprint)
				return false, []cert.Certificate{added.crt}
			}
			out, candidates = append(out, first), candidates[1:]
			size -= len(first.data)
		}
	}
	s.entries = slices.DeleteFunc(s.entries, func(e *stored) bool { return replaced(e) || slices.Contains(out, e) })
	s.entries = append(s.entries, added)
	s.size = sizeOf(s.entries)
	for _, e := range out {
		s.refuse(e.fingerprint)
	}
	return true, certificatesOf(out)
}

// maxRefused limits the memory for certificates without room.
const maxRefused = 10000

// refuse remembers a certificate for which there is no room. Otherwise it would come back with the
// next collection, which costs time and can drive out others again.
func (s *Store) refuse(fingerprint string) {
	if s.refused == nil {
		s.refused = make(map[string]bool)
	}
	if len(s.refused) < maxRefused {
		s.refused[fingerprint] = true
	}
}

// use forgets what depends on another pool.
func (s *Store) use(pool *cert.CAPool) {
	if s.pool == pool {
		return
	}
	s.pool, s.refused = pool, nil
	for _, e := range s.entries {
		e.checked = false
	}
}

// isAccepted needs use before. The check of a signature takes time, so the result is kept.
func (s *Store) isAccepted(e *stored) bool {
	if !e.checked {
		e.checked, e.accepts = true, accepts(s.pool, e.crt)
	}
	return e.accepts
}

// replaces reports whether e is a newer certificate for the same host as old. If it ends earlier, both
// are needed: the host can go back to the old one.
func (e *stored) replaces(old *stored) bool {
	return isNewer(e.signed, old.signed) && !e.crt.NotAfter().Before(old.crt.NotAfter()) && lower(e.crt.Name()) == lower(old.crt.Name()) &&
		!slices.ContainsFunc(old.crt.Networks(), func(n netip.Prefix) bool { return !hasAddr(e.crt, n.Addr()) })
}

func hasAddr(c cert.Certificate, addr netip.Addr) bool {
	return slices.ContainsFunc(c.Networks(), func(n netip.Prefix) bool { return n.Addr() == addr })
}

// endsEarlier is the order in which entries have to go if there is no room. It is the same on all
// lighthouses.
func endsEarlier(a, b *stored) int {
	return cmp.Or(a.crt.NotAfter().Compare(b.crt.NotAfter()), bytes.Compare(a.data, b.data))
}

func certificatesOf(entries []*stored) []cert.Certificate {
	var all []cert.Certificate
	for _, e := range entries {
		all = append(all, e.crt)
	}
	return all
}

// List returns the certificates to hand out: those that the pool accepts and whose end is not
// longer ago than Grace. left contains those for which there is no room.
func (s *Store) List(pool *cert.CAPool, now time.Time) (l *List, left []cert.Certificate) {
	s.use(pool)
	var usable []*stored
	for _, e := range s.entries {
		if s.isAccepted(e) && !isForgotten(e.crt, now) {
			usable = append(usable, e)
		}
	}
	if size := sizeOf(usable); size > MaxList {
		slices.SortFunc(usable, endsEarlier)
		out := 0
		for ; size > MaxList; out++ {
			size -= len(usable[out].data)
		}
		left, usable = certificatesOf(usable[:out]), usable[out:]
	}
	slices.SortFunc(usable, func(a, b *stored) int { return bytes.Compare(a.data, b.data) })
	return newList(joined(usable), len(usable), 0), left
}

// accepts checks signature, CA, its limits and the block list, but not the present time.
func accepts(pool *cert.CAPool, c cert.Certificate) bool {
	if pool == nil {
		return false
	}
	_, err := pool.VerifyCertificate(c.NotBefore(), c)
	return err == nil
}

// isForgotten reports whether a certificate has been expired for longer than Grace.
func isForgotten(c cert.Certificate, now time.Time) bool {
	return now.Add(-Grace).After(c.NotAfter())
}
