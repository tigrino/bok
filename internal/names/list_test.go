package names

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/slackhq/nebula/cert"
)

func TestParseList(t *testing.T) {
	for _, version := range []cert.Version{cert.Version1, cert.Version2} {
		for _, curve := range []cert.Curve{cert.Curve_CURVE25519, cert.Curve_P256} {
			ca := newAuthority(t, version, curve)
			a, b := ca.sign("a", "10.20.30.5/24", 0, 1), ca.sign("b", "10.20.30.6/24", 0, 1)
			good := entryOf(t, a)
			extra := append(must[[]byte](t)(a.Marshal()), 0xa0, 0x06, 0x01) // an unknown field of version 1
			for name, c := range map[string]struct {
				middle  []byte
				skipped int
			}{
				"nothing":           {nil, 0},
				"unknown version":   {append([]byte{3}, good[1:]...), 1},
				"version 0":         {append([]byte{0}, good[1:]...), 1},
				"other version":     {append([]byte{3 - byte(version)}, good[1:]...), 1},
				"CA":                {entryOf(t, ca.crt), 1},
				"no certificate":    {[]byte{byte(version), 0, 2, 1, 2}, 1},
				"longest":           {append([]byte{1, 16, 0}, make([]byte, 4096)...), 1},
				"bytes behind it":   {append([]byte{byte(version), byte(len(extra) >> 8), byte(len(extra))}, extra...), 1},
				"twice":             {good, 0},
				"several, all kept": {append([]byte{9, 0, 1, 0}, good...), 1},
			} {
				data := slices.Concat(good, c.middle, entryOf(t, b))
				l, skipped, err := ParseList(data)
				if err != nil || skipped != c.skipped {
					t.Errorf("%s: %d skipped, %v", name, skipped, err)
					continue
				}
				if !bytes.Equal(l.Bytes(), data) || l.Hash() != sha256.Sum256(data) {
					t.Errorf("%s: other bytes or hash", name)
				}
				all := l.Certificates()
				if len(all) != l.Len() || all[0].Name() != "a" || all[len(all)-1].Name() != "b" {
					t.Errorf("%s: %d certificates of %d", name, len(all), l.Len())
				}
			}
			for name, data := range map[string][]byte{
				"length 0":     append(slices.Clone(good), 2, 0, 0),
				"length 4097":  append([]byte{2, 16, 1}, make([]byte, 4097)...),
				"cut":          good[:len(good)-1],
				"cut header":   append(slices.Clone(good), 2, 0),
				"one byte":     {2},
				"length 65535": append([]byte{2, 255, 255}, make([]byte, 65535)...),
			} {
				if l, _, err := ParseList(data); err == nil {
					t.Errorf("%s: accepted with %d certificates", name, l.Len())
				}
			}
		}
	}

	if l, skipped, err := ParseList(nil); err != nil || skipped != 0 || l.Len() != 0 || l.Hash() != sha256.Sum256(nil) {
		t.Error("an empty list is refused")
	}
	largest := bytes.Repeat([]byte{9, 0, 1, 0}, MaxList/4)
	if _, skipped, err := ParseList(largest); err != nil || skipped != MaxList/4 {
		t.Errorf("largest list: %d skipped, %v", skipped, err)
	}
	if _, _, err := ParseList(append(largest, 9, 0, 1, 0)); err == nil {
		t.Error("a list that is too large is accepted")
	}
}

// TestListIsIndependent: the caller can use the memory again.
func TestListIsIndependent(t *testing.T) {
	data := entryOf(t, newCA(t).sign("a", "10.20.30.5/24", 0, 1))
	l, _, _ := ParseList(data)
	want := l.Hash()
	clear(data)
	if sha256.Sum256(l.Bytes()) != want || l.Certificates()[0].Name() != "a" {
		t.Error("the list has changed")
	}
}

// smallest is a certificate of version 1 with few bytes. Read, it needs much more memory.
func smallest(t testing.TB) []byte {
	data := []byte{0x0a, 0x08, 0x12, 0x02, 0x01, 0x00, 0x3a, 0x02, 0x01, 0x01, 0x12, 0x01, 0x01}
	c := parseCertificate(cert.Version1, data)
	if c == nil {
		t.Skip("Nebula does not read this certificate")
	}
	return entryOf(t, c)
}

// TestMemory: a hostile list costs little memory for as long as somebody keeps it.
func TestMemory(t *testing.T) {
	entry := smallest(t)
	count := (MaxList - 100) / len(entry)
	l, _, err := ParseList(bytes.Repeat(entry, count))
	if err != nil || l.Len() != count {
		t.Fatal(l.Len(), err)
	}
	order := addrsOf("10.20.30.1 10.20.30.2")
	stored := Lists{order[0]: l, order[1]: l}.Marshal(order)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	lists, err := ParseLists(stored)
	if err != nil || len(lists) != 2 {
		t.Fatal(len(lists), err)
	}
	table := NewTable(Default(), nil, nil, newCA(t).pool(), lists)
	runtime.GC()
	runtime.ReadMemStats(&after)
	if used := int64(after.HeapAlloc) - int64(before.HeapAlloc); used > 1<<20 {
		t.Errorf("%d bytes for %d", used, len(stored))
	}
	runtime.KeepAlive(lists)
	runtime.KeepAlive(table)
}

func TestLists(t *testing.T) {
	const vector = "boknames1:AQQKFB4BAAAAAA"
	empty, _, _ := ParseList(nil)
	addr := netip.MustParseAddr("10.20.30.1")
	if got := (Lists{addr: empty}).Marshal([]netip.Addr{addr}); got != vector {
		t.Errorf("vector: %s", got)
	}
	if l, err := ParseLists(vector); err != nil || len(l) != 1 || l[addr] == nil || l[addr].Len() != 0 {
		t.Errorf("vector: %v, %v", l, err)
	}
	if l, err := ParseLists(""); err != nil || len(l) != 0 || l == nil {
		t.Errorf("empty text: %v, %v", l, err)
	}

	encode := func(content ...byte) string { return listsWord + base64.RawURLEncoding.EncodeToString(content) }
	six := netip.MustParseAddr("2001:db8::1").AsSlice()
	mapped := netip.MustParseAddr("::ffff:10.20.30.1").AsSlice()
	many := func(n byte) []byte {
		content := []byte{n}
		for i := range n {
			content = append(content, 4, 10, 20, 30, i, 0, 0, 0, 0)
		}
		return content
	}
	for name, c := range map[string]struct {
		text string
		ok   bool
	}{
		"no lighthouse":     {encode(0), true},
		"IPv6":              {encode(append(append([]byte{1, 16}, six...), 0, 0, 0, 0)...), true},
		"16 lighthouses":    {encode(many(16)...), true},
		"17 lighthouses":    {encode(many(17)...), false},
		"nothing":           {encode(), false},
		"other word":        {strings.Replace(vector, "1:", "2:", 1), false},
		"no word":           {vector[10:], false},
		"white space":       {vector + " ", false},
		"line break":        {vector[:15] + "\n" + vector[15:], false},
		"carriage return":   {vector + "\r", false},
		"padding":           {vector + "==", false},
		"unused bits":       {vector[:len(vector)-1] + "B", false},
		"other alphabet":    {listsWord + "AQQK/B4BAAAAAA", false},
		"more behind it":    {encode(1, 4, 10, 20, 30, 1, 0, 0, 0, 0, 0), false},
		"address of 5":      {encode(1, 5, 10, 20, 30, 1, 1, 0, 0, 0, 0), false},
		"address cut":       {encode(1, 16, 10, 20, 30, 1), false},
		"no address":        {encode(1), false},
		"no length":         {encode(1, 4, 10, 20, 30, 1, 0, 0, 0), false},
		"length 1 of 0":     {encode(1, 4, 10, 20, 30, 1, 0, 0, 0, 1), false},
		"length 7fffffff":   {encode(1, 4, 10, 20, 30, 1, 0x7f, 255, 255, 255), false},
		"length 80000000":   {encode(1, 4, 10, 20, 30, 1, 0x80, 0, 0, 0), false},
		"length ffffffff":   {encode(1, 4, 10, 20, 30, 1, 255, 255, 255, 255), false},
		"address twice":     {encode(2, 4, 10, 20, 30, 1, 0, 0, 0, 0, 4, 10, 20, 30, 1, 0, 0, 0, 0), false},
		"IPv4 as IPv6":      {encode(append(append([]byte{1, 16}, mapped...), 0, 0, 0, 0)...), false},
		"damaged list":      {encode(1, 4, 10, 20, 30, 1, 0, 0, 0, 1, 9), false},
		"unreadable entry":  {encode(1, 4, 10, 20, 30, 1, 0, 0, 0, 4, 9, 0, 1, 0), true},
		"text is too large": {listsWord + strings.Repeat("A", maxListsText), false},
	} {
		l, err := ParseLists(c.text)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil && l.Marshal(slices.Collect(keysOf(l))) == "" {
			t.Errorf("%s: no text", name)
		}
	}
}

func keysOf(l Lists) func(func(netip.Addr) bool) {
	return func(yield func(netip.Addr) bool) {
		for a := range l {
			if !yield(a) {
				return
			}
		}
	}
}

// TestLongestLists: what does not fit is left out, later smaller lists are not. The longest text
// can be read again.
func TestLongestLists(t *testing.T) {
	if maxListsText != 349536 {
		t.Errorf("the longest text has %d characters", maxListsText)
	}
	filled := func(size int) *List {
		var data []byte
		for size > 0 {
			n := min(size, 4000)
			if rest := size - n; rest > 0 && rest < 4 {
				n -= 4
			}
			data = append(data, 9, byte((n-3)>>8), byte(n-3))
			data = append(data, make([]byte, n-3)...)
			size -= n
		}
		l, _, err := ParseList(data)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	order := addrsOf("10.20.30.1 10.20.30.2 10.20.30.3 10.20.30.4")
	const overhead = 1 + 4 + 4
	last := MaxStored - 1 - 3*overhead - MaxList - 100000
	lists := Lists{order[0]: filled(MaxList), order[1]: filled(MaxList), order[2]: filled(100000), order[3]: filled(last)}
	text := lists.Marshal(order)
	if len(text) != maxListsText {
		t.Fatalf("%d characters", len(text))
	}
	again, err := ParseLists(text)
	if err != nil || len(again) != 3 || again[order[1]] != nil || again.Marshal(order) != text {
		t.Fatalf("%d lists, %v", len(again), err)
	}
	// Twice in the order, or not in it.
	if text := lists.Marshal([]netip.Addr{order[2], order[2], netip.MustParseAddr("10.20.30.9")}); len(must[Lists](t)(ParseLists(text))) != 1 {
		t.Error("wrong selection")
	}
}
