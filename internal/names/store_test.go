package names

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
)

func namesIn(certificates []cert.Certificate) string {
	var all []string
	for _, c := range certificates {
		all = append(all, c.Name())
	}
	slices.Sort(all)
	return strings.Join(all, " ")
}

func TestStoreAdd(t *testing.T) {
	ca, other := newCA(t), newCA(t)
	pool := ca.pool()
	must[struct{}](t)(struct{}{}, pool.AddCA(other.crt))
	s := &Store{}
	add := func(what string, c cert.Certificate, want bool, all string) {
		t.Helper()
		if changed, removed := s.Add(c, pool); changed != want || len(removed) != 0 {
			t.Errorf("%s: changed %v, %d removed", what, changed, len(removed))
		}
		if got := namesIn(s.Certificates()); got != all {
			t.Errorf("%s: %s", what, got)
		}
		if s.size != len(s.Bytes()) {
			t.Errorf("%s: size %d of %d", what, s.size, len(s.Bytes()))
		}
	}
	old := ca.sign("nas", "10.20.30.5/24", -10, 1)
	add("first", old, true, "nas")
	add("the same", old, false, "nas")
	add("nothing", nil, false, "nas")
	add("a CA", ca.crt, false, "nas")
	add("another name with the same address", ca.sign("guest", "10.20.30.5/24", -1, 1), true, "guest nas")
	add("an older one", ca.sign("NAS", "10.20.30.5/24", -11, 1), false, "guest nas")
	add("the same name, another address", ca.sign("nas", "10.20.30.6/24", -5, 1), true, "guest nas nas")
	// The new one contains only one of the two addresses.
	add("one of two addresses", ca.sign("Nas", "10.20.30.5/24", -4, 1), true, "Nas guest nas")
	add("both addresses", ca.sign("NAS", "10.20.30.5/24 10.20.30.6/24", -3, 1), true, "NAS guest")
	// The clock does not matter here.
	add("another CA", other.sign("nas", "10.20.30.7/24", -900, -800), true, "NAS guest nas")
	large := ca.sign("big", "10.20.30.8/24", -1, 1, func(tbs *cert.TBSCertificate) { tbs.Groups = []string{strings.Repeat("x", 4096)} })
	if changed, removed := s.Add(large, pool); changed || namesIn(removed) != "big" {
		t.Errorf("too large: %v, %s", changed, namesIn(removed))
	}
	add("too large again", large, false, "NAS guest nas")

	again, skipped, err := ParseStore(s.Bytes())
	if err != nil || skipped != 0 || !bytes.Equal(again.Bytes(), s.Bytes()) || again.size != s.size {
		t.Errorf("read again: %d skipped, %v", skipped, err)
	}
}

func TestParseStore(t *testing.T) {
	a := entryOf(t, newCA(t).sign("a", "10.20.30.5/24", 0, 1))
	s, skipped, err := ParseStore(slices.Concat(a, []byte{7, 0, 1, 0}, a))
	if err != nil || skipped != 1 || !bytes.Equal(s.Bytes(), a) {
		t.Errorf("%d skipped, %v", skipped, err)
	}
	largest := bytes.Repeat([]byte{9, 0, 1, 0}, MaxStore/4)
	if _, _, err := ParseStore(largest); err != nil {
		t.Error(err)
	}
	for _, data := range [][]byte{append(largest, 9, 0, 1, 0), a[:20], {1, 0, 0}} {
		if _, _, err := ParseStore(data); err == nil {
			t.Errorf("%d bytes accepted", len(data))
		}
	}
}

// big makes an entry of about 4 KB.
func big(tbs *cert.TBSCertificate) { tbs.Groups = []string{strings.Repeat("x", 3800)} }

func TestStoreIsFull(t *testing.T) {
	ca := newCA(t)
	s, pool := &Store{}, ca.pool()
	number := 0
	for ; ; number++ {
		c := ca.sign(fmt.Sprintf("n%03d", number), fmt.Sprintf("10.20.%d.%d/16", number/250, number%250+1), -1, float64(100+number), big)
		if s.size+len(entryOf(t, c)) > MaxStore {
			break
		}
		if changed, removed := s.Add(c, pool); !changed || len(removed) != 0 {
			t.Fatal(number, changed, removed)
		}
	}
	before := s.Bytes()

	// The new one ends first, so it has to go itself, and is not tried again.
	early := ca.sign("early", "10.20.99.1/16", -1, 50, big)
	for _, want := range []string{"early", "", ""} {
		if changed, removed := s.Add(early, pool); changed || namesIn(removed) != want || !bytes.Equal(s.Bytes(), before) {
			t.Errorf("early: %v, %s", changed, namesIn(removed))
		}
	}
	// It ends later than the first two.
	c := ca.sign("late", "10.20.99.2/16", -1, 101.5, big)
	if changed, removed := s.Add(c, pool); !changed || namesIn(removed) != "n000" {
		t.Errorf("late: %v, %s", changed, namesIn(removed))
	}
	if s.size > MaxStore || s.size != len(s.Bytes()) {
		t.Errorf("size %d", s.size)
	}
	// A renewal makes room itself.
	c = ca.sign("n001", "10.20.0.2/16", 0, 101, big)
	if changed, removed := s.Add(c, pool); !changed || len(removed) != 0 {
		t.Errorf("renewal: %v, %s", changed, namesIn(removed))
	}

	// The node of one that had to go is still connected, but this is reported only once.
	_, removed := s.Add(ca.sign("later", "10.20.99.5/16", -1, 103.5, big), pool)
	if len(removed) != 1 {
		t.Fatalf("later: %s", namesIn(removed))
	}
	if changed, again := s.Add(removed[0], pool); changed || len(again) != 0 {
		t.Errorf("%s again: %v, %s", namesIn(removed), changed, namesIn(again))
	}

	// Two small ones must not take turns with a large one.
	small, large := ca.sign("small", "10.20.99.3/16", -1, 40), ca.sign("large", "10.20.99.4/16", -1, 60, big)
	s.Add(large, pool)
	s.Add(small, pool)
	rest := s.Bytes()
	for range 3 {
		s.Add(large, pool)
		s.Add(small, pool)
	}
	if !bytes.Equal(s.Bytes(), rest) {
		t.Error("the store does not come to rest")
	}

	// Only half of it fits into the list, those that end last.
	l, left := s.List(pool, start)
	if len(l.Bytes()) > MaxList || len(l.Bytes()) < MaxList-4096 || l.Len()+len(left) != len(s.entries) {
		t.Errorf("%d bytes, %d certificates, %d left out", len(l.Bytes()), l.Len(), len(left))
	}
	for _, out := range left {
		for _, in := range l.Certificates() {
			if in.NotAfter().Before(out.NotAfter()) {
				t.Fatalf("%s is in the list, %s is not", in.Name(), out.Name())
			}
		}
	}
}

func TestStoreList(t *testing.T) {
	ca, other := newCA(t), newCA(t)
	all := []cert.Certificate{
		ca.sign("valid", "10.20.30.1/24", -1, 1),
		ca.sign("later", "10.20.30.2/24", 1, 2),
		ca.sign("expired29", "10.20.30.3/24", -40, -29),
		ca.sign("expired31", "10.20.30.4/24", -40, -31),
		ca.sign("blocked", "10.20.30.5/24", -1, 1),
		ca.sign("one", "10.20.30.7/24", -1, 1, version1),
		other.sign("foreign", "10.20.30.6/24", -1, 1),
	}
	pool := ca.pool()
	pool.BlocklistFingerprint(fingerprintOf(t, all[4]))
	var want []byte
	for i := range len(all) {
		s := &Store{}
		for n := range all {
			s.Add(all[(i+n)%len(all)], pool)
		}
		l, left := s.List(pool, start)
		if got := namesIn(l.Certificates()); got != "expired29 later one valid" || len(left) != 0 {
			t.Fatalf("%s, %d left out", got, len(left))
		}
		if want == nil {
			want = l.Bytes()
		}
		if !bytes.Equal(l.Bytes(), want) {
			t.Error("the order of the certificates has an effect")
		}
	}
	for rest := want; len(rest) > 0; {
		_, _, next, _ := nextEntry(rest)
		if len(next) > 0 && bytes.Compare(rest[:len(rest)-len(next)], next) >= 0 {
			t.Error("not sorted")
		}
		rest = next
	}
}

// TestStoreSurvives: a wrong clock, a missing CA and a wrong entry in the block list change the
// list, but not what is stored, also with a restart in between.
func TestStoreSurvives(t *testing.T) {
	ca, other := newCA(t), newCA(t)
	pool := ca.pool()
	must[struct{}](t)(struct{}{}, pool.AddCA(other.crt))
	s := &Store{}
	nas := ca.sign("nas", "10.20.30.5/24", -1, 1)
	for _, c := range []cert.Certificate{nas, other.sign("b", "10.20.30.6/24", -1, 1), ca.sign("c", "10.20.30.7/24", -20, -10)} {
		s.Add(c, pool)
	}
	want, _ := s.List(pool, start)
	if want.Len() != 3 {
		t.Fatal(want.Len())
	}
	blocked := ca.pool()
	must[struct{}](t)(struct{}{}, blocked.AddCA(other.crt))
	blocked.BlocklistFingerprint(fingerprintOf(t, nas))
	for name, c := range map[string]struct {
		pool *cert.CAPool
		now  time.Time
		want int
	}{
		"200 hours behind": {pool, start.Add(-200 * time.Hour), 3},
		"10 years ahead":   {pool, start.Add(3650 * day), 0},
		"CA missing":       {ca.pool(), start, 2},
		"no CA":            {cert.NewCAPool(), start, 0},
		"blocked":          {blocked, start, 2},
	} {
		if l, _ := s.List(c.pool, c.now); l.Len() != c.want {
			t.Errorf("%s: %d certificates", name, l.Len())
		}
		again, _, err := ParseStore(s.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		s = again
		if l, _ := s.List(pool, start); l.Hash() != want.Hash() {
			t.Errorf("%s: the list is not the same afterwards", name)
		}
	}
}

// TestStoreBlockedRenewal: a renewed certificate was stolen and blocked, and the node goes back to
// the one before. The same with the CA of the renewed one.
func TestStoreBlockedRenewal(t *testing.T) {
	ca, other := newCA(t), newCA(t)
	old := ca.sign("nas", "10.20.30.5/24", -10, 10)
	stolen, foreign := ca.sign("nas", "10.20.30.5/24", -1, 20), other.sign("nas", "10.20.30.5/24", -1, 20)
	both := func(blocked ...cert.Certificate) *cert.CAPool {
		pool := ca.pool()
		must[struct{}](t)(struct{}{}, pool.AddCA(other.crt))
		for _, c := range blocked {
			pool.BlocklistFingerprint(fingerprintOf(t, c))
		}
		return pool
	}
	for name, c := range map[string]struct {
		later cert.Certificate
		pool  *cert.CAPool
	}{"blocked": {stolen, both(stolen)}, "CA removed": {foreign, ca.pool()}} {
		s := &Store{}
		s.Add(old, both())
		if changed, _ := s.Add(c.later, both()); !changed || len(s.entries) != 1 {
			t.Fatal(name, len(s.entries))
		}
		for _, restart := range []bool{false, true} {
			if restart {
				s, _, _ = ParseStore(s.Bytes())
			}
			s.Add(old, c.pool)
			l, _ := s.List(c.pool, start)
			if all := l.Certificates(); len(all) != 1 || fingerprintOf(t, all[0]) != fingerprintOf(t, old) {
				t.Errorf("%s: %d certificates", name, len(all))
			}
		}
		// Neither is lost if it was a mistake, and the newest one wins.
		all := both()
		l, _ := s.List(all, start)
		table := NewTable(Default(), phone, nil, all, Lists{phone[0].Addr(): l})
		if hosts := table.Hosts(start); l.Len() != 2 || len(hosts) != 1 || hosts[0].Fingerprint != fingerprintOf(t, c.later) {
			t.Errorf("%s: %d certificates, %+v", name, l.Len(), hosts)
		}
	}
	// One that is not accepted must not remove another one either.
	s := &Store{}
	s.Add(old, both(stolen))
	if s.Add(stolen, both(stolen)); len(s.entries) != 2 {
		t.Errorf("%d certificates", len(s.entries))
	}
}

// TestStoreRemovedCA: the certificates of a CA that was removed do not fill the store.
func TestStoreRemovedCA(t *testing.T) {
	ca, stolen := newCA(t), newCA(t)
	before := ca.pool()
	must[struct{}](t)(struct{}{}, before.AddCA(stolen.crt))
	s := &Store{}
	for i := range 80 {
		s.Add(stolen.sign(fmt.Sprintf("x%d", i), fmt.Sprintf("10.20.40.%d/16", i+1), -1, 1000, big), before)
	}
	after := ca.pool()
	for i := range 50 {
		if changed, _ := s.Add(ca.sign(fmt.Sprintf("n%d", i), fmt.Sprintf("10.20.30.%d/16", i+1), -1, 10), after); !changed {
			t.Fatalf("no room for number %d", i)
		}
	}
	if l, _ := s.List(after, start); l.Len() != 50 || s.size > MaxStore {
		t.Errorf("%d of 50 nodes, %d bytes", l.Len(), s.size)
	}
}

// TestStoreRests: a node that uses two certificates in turns does not change a full store with every
// collection.
func TestStoreRests(t *testing.T) {
	ca := newCA(t)
	pool := ca.pool()
	var nodes []cert.Certificate
	size := 0
	for i := 0; size < MaxStore+5000; i++ {
		nodes = append(nodes, ca.sign(fmt.Sprintf("n%d", i), fmt.Sprintf("10.20.%d.%d/16", 50+i/250, i%250+1), -1, float64(100+i)))
		size += len(entryOf(t, nodes[i]))
	}
	long, short := ca.sign("turns", "10.20.40.1/16", -2, 900, big), ca.sign("turns", "10.20.40.1/16", -1, 50)
	s := &Store{}
	changes := 0
	for round := range 12 {
		connected := append(slices.Clone(nodes), []cert.Certificate{long, short}[round%2])
		for _, c := range connected {
			if changed, _ := s.Add(c, pool); changed && round >= 4 {
				changes++
			}
		}
	}
	if changes != 0 {
		t.Errorf("%d changes", changes)
	}
	// New CAs or another block list can make room.
	refused := len(s.refused)
	if refused == 0 {
		t.Fatal("nothing was refused")
	}
	empty := cert.NewCAPool()
	if _, removed := s.Add(nodes[0], empty); len(s.refused) >= refused && len(removed) == 0 {
		t.Error("the refused ones are not tried again")
	}
	for range maxRefused + 10 {
		s.refuse(fmt.Sprint(len(s.refused)))
	}
	if len(s.refused) > maxRefused {
		t.Error("no limit")
	}
}

// TestStoreShortRenewal: a node gets a certificate for a day and then goes back to its earlier one.
func TestStoreShortRenewal(t *testing.T) {
	ca := newCA(t)
	pool := ca.pool()
	long, short := ca.sign("nas", "10.20.30.5/24", -10, 300), ca.sign("nas", "10.20.30.5/24", -1, 1)
	for name, order := range map[string][]cert.Certificate{"short last": {long, short}, "long again": {long, short, long}, "short first": {short, long}} {
		s := &Store{}
		for _, c := range order {
			s.Add(c, pool)
		}
		for days, want := range map[int]cert.Certificate{0: short, 2: long, 40: long} {
			now := start.Add(time.Duration(days) * day)
			l, _ := s.List(pool, now)
			table := NewTable(Default(), phone, nil, pool, Lists{phone[0].Addr(): l})
			hosts := table.Hosts(now)
			if r := table.Lookup("nas.bok", now); r.Kind != Known || len(hosts) != 1 || hosts[0].Fingerprint != fingerprintOf(t, want) || hosts[0].Problem != "" {
				t.Errorf("%s, after %d days: %+v, %+v", name, days, r, hosts)
			}
		}
	}
	// Certificates for a day do not pile up.
	s := &Store{}
	s.Add(long, pool)
	for i := range 20 {
		s.Add(ca.sign("nas", "10.20.30.5/24", float64(i)-20, float64(i)-19), pool)
	}
	if len(s.entries) != 2 {
		t.Errorf("%d certificates", len(s.entries))
	}
}
