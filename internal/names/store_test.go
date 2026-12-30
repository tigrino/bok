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
	ca := newCA(t)
	s := &Store{}
	add := func(what string, c cert.Certificate, want bool, all string) {
		t.Helper()
		if changed, removed := s.Add(c); changed != want || len(removed) != 0 {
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
	// Signature, CA, block list and clock do not matter here.
	add("another CA", newCA(t).sign("nas", "10.20.30.7/24", -900, -800), true, "NAS guest nas")
	add("too large", ca.sign("big", "10.20.30.8/24", -1, 1, func(tbs *cert.TBSCertificate) {
		tbs.Groups = []string{strings.Repeat("x", 4096)}
	}), false, "NAS guest nas")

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
	s := &Store{}
	number := 0
	for ; ; number++ {
		c := ca.sign(fmt.Sprintf("n%03d", number), fmt.Sprintf("10.20.%d.%d/16", number/250, number%250+1), -1, float64(100+number), big)
		if s.size+len(entryOf(t, c)) > MaxStore {
			break
		}
		if changed, removed := s.Add(c); !changed || len(removed) != 0 {
			t.Fatal(number, changed, removed)
		}
	}
	before := s.Bytes()

	// The new one ends first, so it has to go itself, with every collection again.
	for range 2 {
		c := ca.sign("early", "10.20.99.1/16", -1, 50, big)
		if changed, removed := s.Add(c); changed || namesIn(removed) != "early" || !bytes.Equal(s.Bytes(), before) {
			t.Errorf("early: %v, %s", changed, namesIn(removed))
		}
	}
	// It ends later than the first two.
	c := ca.sign("late", "10.20.99.2/16", -1, 101.5, big)
	if changed, removed := s.Add(c); !changed || namesIn(removed) != "n000" {
		t.Errorf("late: %v, %s", changed, namesIn(removed))
	}
	if s.size > MaxStore || s.size != len(s.Bytes()) {
		t.Errorf("size %d", s.size)
	}
	// A renewal makes room itself.
	c = ca.sign("n001", "10.20.0.2/16", 0, 101, big)
	if changed, removed := s.Add(c); !changed || len(removed) != 0 {
		t.Errorf("renewal: %v, %s", changed, namesIn(removed))
	}

	// Two small ones must not take turns with a large one.
	small, large := ca.sign("small", "10.20.99.3/16", -1, 40), ca.sign("large", "10.20.99.4/16", -1, 60, big)
	s.Add(large)
	s.Add(small)
	rest := s.Bytes()
	for range 3 {
		s.Add(large)
		s.Add(small)
	}
	if !bytes.Equal(s.Bytes(), rest) {
		t.Error("the store does not come to rest")
	}

	// Only half of it fits into the list, those that end last.
	l, left := s.List(ca.pool(), start)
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
			s.Add(all[(i+n)%len(all)])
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
		s.Add(c)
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
