package names

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"slices"
	"testing"
)

// rawList makes a list of this size, mostly from entries of an unknown version.
func rawList(t testing.TB, size int, kind byte) *List {
	t.Helper()
	var data []byte
	for len(data) < size {
		n := min(size-len(data), 4099)
		if rest := size - len(data) - n; rest > 0 && rest < 4 {
			n -= 4
		}
		data = append(data, 9, byte((n-3)>>8), byte(n-3))
		data = append(data, bytes.Repeat([]byte{kind}, n-3)...)
	}
	l, _, err := ParseList(data)
	if err != nil || len(data) != size {
		t.Fatal(len(data), err)
	}
	return l
}

// transfer plays the lighthouse until the end. at returns the list for each request.
func transfer(t testing.TB, f *Fetch, at func(request int) *List) (state FetchState, l *List, requests int) {
	t.Helper()
	for state = FetchMore; state == FetchMore; requests++ {
		request := f.Request()
		state, l = f.Reply(Answer(at(requests), request))
		if requests > 1000 {
			t.Fatal("no end")
		}
	}
	if state == FetchIgnored {
		t.Fatal("ignored")
	}
	if again, _ := f.Reply(Answer(at(requests), f.Request())); again != FetchIgnored {
		t.Error("something follows the end")
	}
	return state, l, requests
}

func TestFetch(t *testing.T) {
	ca := newCA(t)
	small := listOf(t, ca.sign("nas.bok", "10.20.30.5/24", -1, 1))
	for _, c := range []struct {
		size, maxLen, low, high int // the least and the greatest number of requests
	}{{0, 1100, 1, 1}, {250, 1100, 1, 1}, {1051, 1100, 2, 3}, {MaxList, 1100, 125, 239}, {MaxList, 460, 320, 728}, {60, 0, 60, 60}} {
		want := rawList(t, c.size, 1)
		state, l, requests := transfer(t, NewFetch(nil, c.maxLen, rand.Reader), func(int) *List { return want })
		if state != FetchDone || l.Hash() != want.Hash() || requests < c.low || requests > c.high {
			t.Errorf("%d bytes: state %d after %d requests", c.size, state, requests)
		}
	}
	always := func(l *List) func(int) *List { return func(int) *List { return l } }
	if state, l, requests := transfer(t, NewFetch(small, 1100, rand.Reader), always(small)); state != FetchUnchanged || l != nil || requests != 1 {
		t.Errorf("unchanged: state %d after %d", state, requests)
	}
	if state, l, _ := transfer(t, NewFetch(rawList(t, 5000, 1), 1100, rand.Reader), always(small)); state != FetchDone || l.Len() != 1 || l.Skipped() != 0 {
		t.Errorf("replaced: state %d", state)
	}
	if state, l, _ := transfer(t, NewFetch(nil, 1100, rand.Reader), always(rawList(t, 5000, 1))); state != FetchDone || l.Skipped() != 2 {
		t.Errorf("skipped: state %d", state)
	}

	// The list changes with these requests.
	changing := func(changes ...int) func(int) *List {
		return func(request int) *List {
			kind := byte(0)
			for _, c := range changes {
				if request >= c {
					kind++
				}
			}
			return rawList(t, 9000, kind)
		}
	}
	for want, changes := range map[FetchState][]int{FetchDone: {2, 5}, FetchFailed: {2, 4, 6}} {
		state, l, _ := transfer(t, NewFetch(nil, 1100, rand.Reader), changing(changes...))
		if state != want || (state == FetchDone) != (l != nil && l.Hash() == rawList(t, 9000, byte(len(changes))).Hash()) {
			t.Errorf("changes %d: state %d", changes, state)
		}
	}
}

func TestFetchReplies(t *testing.T) {
	list, other := rawList(t, 3000, 1), rawList(t, 3000, 2)
	change := func(at int, value ...byte) func([]byte) []byte {
		return func(r []byte) []byte { copy(r[at:], value); return r }
	}
	hash := func(l *List) func([]byte) []byte { h := l.Hash(); return change(14, h[:]...) }
	same := func(r []byte) []byte { return r }
	zeros := change(14, make([]byte, 32)...)
	for name, c := range map[string]struct {
		change func(reply []byte) []byte
		first  FetchState // as the reply to the first request
		second FetchState
	}{
		"correct":          {same, FetchMore, FetchMore},
		"49 bytes":         {func(r []byte) []byte { return r[:49] }, FetchIgnored, FetchIgnored},
		"nothing":          {func(r []byte) []byte { return nil }, FetchIgnored, FetchIgnored},
		"version":          {change(0, 2), FetchIgnored, FetchIgnored},
		"a request":        {change(1, 1), FetchIgnored, FetchIgnored},
		"another number":   {func(r []byte) []byte { r[9]++; return r }, FetchIgnored, FetchIgnored},
		"length 131073":    {change(46, 0, 2, 0, 1), FetchFailed, FetchFailed},
		"length 7fffffff":  {change(46, 0x7f, 255, 255, 255), FetchFailed, FetchFailed},
		"length 80000000":  {change(46, 0x80, 0, 0, 0), FetchFailed, FetchFailed},
		"length ffffffff":  {change(46, 255, 255, 255, 255), FetchFailed, FetchFailed},
		"length 0":         {change(46, 0, 0, 0, 0), FetchFailed, FetchFailed},
		"offset 1":         {change(10, 0, 0, 0, 1), FetchFailed, FetchFailed},
		"offset ffffffff":  {change(10, 255, 255, 255, 255), FetchFailed, FetchFailed},
		"offset 0":         {change(10, 0, 0, 0, 0), FetchMore, FetchFailed},
		"one byte less":    {func(r []byte) []byte { return r[:len(r)-1] }, FetchFailed, FetchFailed},
		"one byte more":    {func(r []byte) []byte { return append(r, 0) }, FetchFailed, FetchFailed},
		"no part":          {func(r []byte) []byte { return r[:50] }, FetchFailed, FetchFailed},
		"the hash of have": {hash(other), FetchUnchanged, FetchFailed},
		"zeros":            {zeros, FetchMore, FetchFailed}, // a hash like any other
	} {
		f := NewFetch(other, 1100, rand.Reader)
		if state, _ := f.Reply(c.change(Answer(list, f.Request()))); state != c.first {
			t.Errorf("%s: %d first, want %d", name, state, c.first)
		}
		f = NewFetch(other, 1100, rand.Reader)
		first := slices.Clone(f.Request())
		f.Reply(Answer(list, first))
		if state, _ := f.Reply(Answer(list, first)); state != FetchIgnored {
			t.Errorf("a late reply: %d", state)
		}
		if state, _ := f.Reply(c.change(Answer(list, f.Request()))); state != c.second {
			t.Errorf("%s: %d second, want %d", name, state, c.second)
		}
	}

	// A list that does not have the hash that was promised.
	f := NewFetch(nil, 1100, rand.Reader)
	for {
		state, _ := f.Reply(hash(other)(Answer(rawListWithOffset(list, f.Request()), f.Request())))
		if state == FetchMore {
			continue
		}
		if state != FetchFailed {
			t.Errorf("wrong hash: %d", state)
		}
		break
	}
	// The hash is right, but it is no list.
	broken := newList([]byte{1, 0, 0}, 0, 0)
	if state, _, _ := transfer(t, NewFetch(nil, 1100, rand.Reader), func(int) *List { return broken }); state != FetchFailed {
		t.Errorf("damaged list: %d", state)
	}
}

// rawListWithOffset returns a list with the hash in the request, so that Answer continues.
func rawListWithOffset(l *List, request []byte) *List {
	return &List{data: l.data, hash: [32]byte(request[14:46])}
}

func TestFetchRequest(t *testing.T) {
	have := listOf(t, newCA(t).sign("nas", "10.20.30.5/24", -1, 1))
	a, b := NewFetch(have, 1100, rand.Reader), NewFetch(nil, 1100, rand.Reader)
	hash := have.Hash()
	if r := a.Request(); !bytes.Equal(r[14:46], hash[:]) || !bytes.Equal(r[:2], []byte{1, 1}) || binary.BigEndian.Uint32(r[10:]) != 0 {
		t.Errorf("%x", r[:50])
	}
	if r := b.Request(); !bytes.Equal(r[10:], make([]byte, len(r)-10)) || bytes.Equal(r[2:10], a.Request()[2:10]) {
		t.Errorf("%x", r[:50])
	}
}

// TestRequestLengths: the lengths are spread over the whole range, and only a new request has another.
func TestRequestLengths(t *testing.T) {
	list, other := rawList(t, 20000, 1), rawList(t, 20000, 2)
	for name, c := range map[string]struct {
		have              *List
		maxLen            int
		low, high         int // of the first request
		nextLow, nextHigh int
	}{
		"no list":                     {nil, 1100, 300, 1100, 600, 1100},
		"a list":                      {other, 1100, 51, 350, 600, 1100},
		"no list, 576":                {nil, 460, 300, 460, 230, 460},
		"a list, 576":                 {other, 460, 51, 350, 230, 460},
		"no list, less than 300":      {nil, 200, 100, 200, 100, 200},
		"a list, less than 350":       {other, 200, 51, 200, 100, 200},
		"hardly more than the header": {nil, 60, 51, 60, 51, 60},
		"nothing":                     {other, 0, 51, 51, 51, 51},
	} {
		const draws = 4000
		check := func(what string, lengths []int, low, high int) {
			slices.Sort(lengths)
			// With 4000 draws, both ends are reached up to a few bytes, and the middle is in the middle.
			slack := (high - low) / 50
			middle := lengths[len(lengths)/2] - (low+high)/2
			if lengths[0] < low || lengths[0] > low+slack || lengths[len(lengths)-1] > high || lengths[len(lengths)-1] < high-slack || max(middle, -middle) > (high-low)/10+1 {
				t.Errorf("%s, %s: %d to %d, middle %d", name, what, lengths[0], lengths[len(lengths)-1], lengths[len(lengths)/2])
			}
		}
		var first, next []int
		for range draws {
			f := NewFetch(c.have, c.maxLen, rand.Reader)
			request := slices.Clone(f.Request())
			first = append(first, len(request))
			if again := f.Request(); !bytes.Equal(again, request) {
				t.Fatalf("%s: a repetition is another request", name)
			}
			// Also with the shortest request, a changed list has a beginning.
			if state, _ := f.Reply(Answer(list, request)); state != FetchMore {
				t.Fatalf("%s: state %d after a request of %d bytes", name, state, len(request))
			}
			next = append(next, len(f.Request()))
		}
		check("first", first, c.low, c.high)
		check("next", next, c.nextLow, c.nextHigh)
	}
}

func FuzzReply(f *testing.F) {
	have := listOf(f, newCA(f).sign("nas", "10.20.30.5/24", -1, 1, version1))
	list := rawList(f, 200, 3)
	number := bytes.Repeat([]byte{7}, 8)
	same := func() *Fetch { return NewFetch(have, 110, bytes.NewReader(bytes.Repeat(number, 100))) }
	first := same()
	reply := Answer(list, first.Request())
	first.Reply(reply)
	f.Add(reply, Answer(list, first.Request()))
	f.Add(Answer(have, same().Request()), []byte{})
	for _, length := range []uint32{0, 0x7fffffff, 0x80000000, 0xffffffff} {
		changed := slices.Clone(reply)
		binary.BigEndian.PutUint32(changed[46:], length)
		f.Add(changed, reply)
		binary.BigEndian.PutUint32(changed[10:], length)
		f.Add(reply, changed)
	}
	f.Fuzz(func(t *testing.T, a, b []byte) {
		fetch := same()
		for range 4 {
			for _, message := range [][]byte{a, b} {
				state, l := fetch.Reply(message)
				if (state == FetchDone) != (l != nil) || len(fetch.received) > MaxList || len(fetch.Request()) < 51 || len(fetch.Request()) > 110 {
					t.Fatal(state, l, len(fetch.received))
				}
				if l != nil {
					checkList(t, l, l.Skipped())
				}
			}
		}
	})
}
