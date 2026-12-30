package names

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"testing"

	"github.com/slackhq/nebula/cert"
)

func seedLists(f *testing.F) [][]byte {
	ca, one := newCA(f), newAuthority(f, cert.Version1, cert.Curve_P256)
	a, b := entryOf(f, ca.sign("nas", twoVersions, -1, 1)), entryOf(f, one.sign("a", "10.20.30.6/24", -1, 1))
	return [][]byte{nil, a, slices.Concat(b, []byte{3, 0, 1, 0}, a), a[:9], entryOf(f, ca.crt), {2, 0xff, 0xff}, {1, 0x10, 0x01}, {1, 0, 0}}
}

// checkList looks at everything that is accepted.
func checkList(t *testing.T, l *List, skipped int) {
	t.Helper()
	all := l.Certificates()
	if len(all) != l.Len() || l.Hash() != sha256.Sum256(l.Bytes()) {
		t.Fatal("number or hash")
	}
	var again []byte
	for _, c := range all {
		if c.IsCA() {
			t.Fatal("a CA")
		}
		again = append(again, entryOf(t, c)...)
	}
	if skipped == 0 && !bytes.Equal(again, l.Bytes()) {
		t.Fatal("not the only form of these certificates")
	}
	table := NewTable(Default(), phone, nil, cert.NewCAPool(), Lists{phone[0].Addr(): l})
	if hosts := table.Hosts(start); len(hosts) != 0 {
		t.Fatalf("accepted without a CA: %v", hosts)
	}
}

func FuzzParseList(f *testing.F) {
	for _, seed := range seedLists(f) {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if l, skipped, err := ParseList(data); err == nil {
			if !bytes.Equal(l.Bytes(), data) {
				t.Fatal("other bytes")
			}
			checkList(t, l, skipped)
		}
	})
}

func FuzzParseLists(f *testing.F) {
	order := addrsOf("10.20.30.1 2001:db8::1")
	for _, seed := range seedLists(f) {
		if l, _, err := ParseList(seed); err == nil {
			f.Add(Lists{order[0]: l, order[1]: l}.Marshal(order))
		}
	}
	for _, text := range []string{"", listsWord, "boknames1:AQQKFB4BAAAAAA", "boknames1:AQQKFB4Bf____w", "boknames1:AQQKFB4BgAAAAA", "boknames1:AQQKFB4B_____w"} {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		lists, err := ParseLists(text)
		if err != nil {
			return
		}
		for _, l := range lists {
			checkList(t, l, 1)
		}
		again, err := ParseLists(lists.Marshal(slices.Collect(keysOf(lists))))
		if err != nil || len(again) != len(lists) {
			t.Fatal(len(again), err)
		}
	})
}

func FuzzParseStore(f *testing.F) {
	for _, seed := range seedLists(f) {
		f.Add(seed)
	}
	pool := newCA(f).pool()
	f.Fuzz(func(t *testing.T, data []byte) {
		s, _, err := ParseStore(data)
		if err != nil {
			return
		}
		again, skipped, err := ParseStore(s.Bytes())
		if err != nil || skipped != 0 || !bytes.Equal(again.Bytes(), s.Bytes()) {
			t.Fatal(skipped, err)
		}
		for _, c := range s.Certificates() {
			if changed, _ := s.Add(c, pool); changed {
				t.Fatal("the same certificate again")
			}
		}
		if l, _ := s.List(pool, start); l.Len() != 0 {
			t.Fatal("accepted without a signature")
		}
	})
}

func FuzzAnswer(f *testing.F) {
	l, _, err := ParseList(bytes.Repeat([]byte{9, 0, 1, 7}, 1000))
	if err != nil {
		f.Fatal(err)
	}
	for _, offset := range []uint32{0, 1, 3999, 4000, 0x7fffffff, 0x80000000, 0xffffffff} {
		f.Add(request(l.Hash(), offset, 1100))
		f.Add(request([32]byte{}, offset, 51))
	}
	f.Fuzz(func(t *testing.T, r []byte) {
		reply := Answer(l, r)
		if len(reply) > len(r) || reply != nil && (len(r) < 50 || r[0] != 1 || r[1] != 1 || len(reply) < 50) {
			t.Fatalf("%d bytes for %d", len(reply), len(r))
		}
	})
}

func FuzzLookup(f *testing.F) {
	ca := newCA(f)
	pool := ca.pool()
	list := listOf(f, ca.sign("nas.bok", twoVersions, -1, 1))
	for _, name := range []string{"", ".", "nas.bok", "NAS.BOK.", "bok", "x.bok.example.org", "5.30.20.10.in-addr.arpa", "a.b.ip6.arpa", "..bok", "1.0.ip6.arpa"} {
		f.Add(name)
	}
	table := NewTable(Default(), phone, []string{"example.org"}, pool, Lists{phone[0].Addr(): list})
	f.Fuzz(func(t *testing.T, name string) {
		r := table.Lookup(name, start)
		if (r.Kind == Known) != (len(r.Addrs) > 0 || r.Name != "") || r.Retry && r.Kind != Unknown {
			t.Fatalf("%q: %+v", name, r)
		}
		if clean, ok := CleanName(name); ok && !bytes.Contains([]byte(clean), []byte{'.'}) && clean != "bok" && r.Kind != Foreign {
			t.Fatalf("%q: %+v", name, r)
		}
	})
}
