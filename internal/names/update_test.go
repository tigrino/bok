package names

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// fetchUpdate does a whole exchange and returns the last state and the number of questions.
func fetchUpdate(t *testing.T, f *UpdateFetch, p *Package) (FetchState, int) {
	t.Helper()
	for n := 1; ; n++ {
		question := bytes.Clone(f.Request())
		answer := AnswerUpdate(p, question)
		if answer == nil || len(answer) > len(question) {
			t.Fatalf("an answer of %d bytes to %d", len(answer), len(question))
		}
		if state := f.Reply(answer); state != FetchMore {
			return state, n
		}
		if len(f.Received()) < 76 {
			t.Fatalf("%d bytes after the first answer", len(f.Received()))
		}
	}
}

func TestUpdateExchange(t *testing.T) {
	q := Question{Used: 1798588800, Seen: 0xfffffffe, Problem: 17, ProblemWith: 1798588801}
	for _, size := range []int{0, 1, 188, 1300, 8400, MaxUpdate} {
		for _, maxLen := range []int{RequestLen, 460, 1} {
			data := randomBytes(size)
			f := NewUpdateFetch(q, maxLen, rand.Reader)
			if got, ok := ReadQuestion(f.Request()); !ok || got != q {
				t.Fatalf("question %+v", got)
			}
			if maxLen > 1 {
				if n := len(f.Request()); n < 126 || n > 350 {
					t.Errorf("first question of %d bytes", n)
				}
			} else if size > 100 {
				continue // one byte in each part
			}
			if maxLen == 1 && size > 0 {
				continue
			}
			state, n := fetchUpdate(t, f, NewPackage(data))
			if state != FetchDone || !bytes.Equal(f.Received(), data) {
				t.Errorf("%d bytes, at most %d in a question: state %d", size, maxLen, state)
			}
			if got, ok := ReadQuestion(f.Request()); !ok || got != q {
				t.Errorf("last question %+v", got)
			}
			if size == MaxUpdate && maxLen == RequestLen && (n < 65 || n > 125) {
				t.Errorf("%d questions", n)
			}
		}
	}
	f := NewUpdateFetch(q, RequestLen, rand.Reader)
	if state, n := fetchUpdate(t, f, nil); state != FetchUnchanged || n != 1 {
		t.Errorf("nothing new: state %d after %d", state, n)
	}
}

// TestAnswerUpdate: no question gets a longer answer, and lists and updates do not mix.
func TestAnswerUpdate(t *testing.T) {
	p := NewPackage(randomBytes(3000))
	for n := range 1200 {
		question := randomBytes(n)
		if n > 1 {
			question[0], question[1] = messageVersion, kindQuestion
		}
		for _, p := range []*Package{p, nil} {
			answer := AnswerUpdate(p, question)
			if (answer == nil) != (n < questionLength) || len(answer) > n {
				t.Fatalf("%d bytes for %d", len(answer), n)
			}
			if p == nil && answer != nil && !bytes.Equal(answer[10:], make([]byte, 40)) {
				t.Fatalf("nothing new: %x", answer)
			}
			if answer != nil && (!IsUpdateAnswer(answer) || IsReply(answer)) {
				t.Fatal("the kind is wrong")
			}
		}
		if Answer(&List{}, question) != nil {
			t.Fatal("a question for an update gets a list")
		}
	}
	request := NewFetch(nil, RequestLen, rand.Reader).Request()
	if _, ok := ReadQuestion(request); ok || AnswerUpdate(p, request) != nil {
		t.Error("a request for a list gets an update")
	}
}

func TestUpdateAnswers(t *testing.T) {
	data := randomBytes(3000)
	hash := sha256.Sum256(data)
	make := func(f *UpdateFetch, offset, length uint32, hash [32]byte, part []byte) []byte {
		m := append([]byte{1, 4}, f.Request()[2:10]...)
		m = binary.BigEndian.AppendUint32(m, offset)
		m = append(m, hash[:]...)
		return append(binary.BigEndian.AppendUint32(m, length), part...)
	}
	for name, answer := range map[string]func(f *UpdateFetch, room int) []byte{
		"too long":        func(f *UpdateFetch, room int) []byte { return make(f, 0, MaxUpdate+1, hash, data[:room]) },
		"far too long":    func(f *UpdateFetch, room int) []byte { return make(f, 0, 1<<31, hash, data[:room]) },
		"an offset":       func(f *UpdateFetch, room int) []byte { return make(f, 5, 3000, hash, data[:room]) },
		"a short part":    func(f *UpdateFetch, room int) []byte { return make(f, 0, 3000, hash, data[:room-1]) },
		"a long part":     func(f *UpdateFetch, room int) []byte { return make(f, 0, 3000, hash, data[:room+1]) },
		"a wrong hash":    func(f *UpdateFetch, room int) []byte { return make(f, 0, 10, hash, data[:10]) },
		"nothing, a hash": func(f *UpdateFetch, room int) []byte { return make(f, 0, 0, hash, nil) },
	} {
		f := NewUpdateFetch(Question{}, RequestLen, rand.Reader)
		if state := f.Reply(answer(f, len(f.Request())-headerLength)); state != FetchFailed {
			t.Errorf("%s: %d", name, state)
		}
	}
	f := NewUpdateFetch(Question{}, RequestLen, rand.Reader)
	room := len(f.Request()) - headerLength
	list := make(f, 0, 3000, hash, data[:room])
	list[1] = kindReply
	other := make(f, 0, 3000, hash, data[:room])
	other[5]++
	for _, m := range [][]byte{nil, list, other, other[:49]} {
		if state := f.Reply(m); state != FetchIgnored {
			t.Errorf("%d", state)
		}
	}
	// The package disappears during the exchange.
	if state := f.Reply(make(f, 0, 3000, hash, data[:room])); state != FetchMore {
		t.Fatal(state)
	}
	if state := f.Reply(AnswerUpdate(nil, f.Request())); state != FetchUnchanged {
		t.Errorf("a package that is gone: %d", state)
	}
}
