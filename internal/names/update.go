package names

import (
	"crypto/sha256"
	"encoding/binary"
	"io"
)

// A phone asks its lighthouses for updates with the same exchange as for the list (DESIGN 17.8). What
// is in a package does not matter here.

// MaxUpdate is the greatest length of a package.
const MaxUpdate = 64 << 10

const (
	atUsed         = headerLength
	atSeen         = atUsed + 4
	atProblem      = atSeen + 4
	atProblemWith  = atProblem + 1
	questionLength = atProblemWith + 4
)

// updateLengths are for the first question. Its answer always has room for the header of a package.
var updateLengths = lengths{126, 350}

// Question is what a phone says when it asks for an update. Times are Unix times in seconds, 0 if they
// are not known.
type Question struct {
	Used        uint32 // time of the settings in use
	Seen        uint32 // greatest time that the phone needs no more
	Problem     uint8  // number of a problem, or 0
	ProblemWith uint32 // time of the package with this problem
}

// ReadQuestion returns ok false for everything that is no question for an update.
func ReadQuestion(message []byte) (q Question, ok bool) {
	if len(message) < questionLength || !isKind(message, kindQuestion) {
		return q, false
	}
	return Question{
		Used:        binary.BigEndian.Uint32(message[atUsed:]),
		Seen:        binary.BigEndian.Uint32(message[atSeen:]),
		Problem:     message[atProblem],
		ProblemWith: binary.BigEndian.Uint32(message[atProblemWith:]),
	}, true
}

// Package is a package that a lighthouse hands out. It is never changed.
type Package struct {
	data []byte
	hash [sha256.Size]byte
}

// NewPackage keeps data, which must have at most MaxUpdate bytes and not be changed any more.
func NewPackage(data []byte) *Package { return &Package{data, sha256.Sum256(data)} }

// AnswerUpdate answers a question. p is nil if there is nothing new. As for a list, an answer is never
// longer than the question, and nothing is remembered.
func AnswerUpdate(p *Package, question []byte) []byte {
	if len(question) < questionLength || !isKind(question, kindQuestion) {
		return nil
	}
	if p == nil {
		// The hash of nothing would not be zero.
		p = &Package{}
		question = question[:headerLength]
	}
	return answer(kindAnswer, p.data, p.hash, question)
}

// IsUpdateAnswer reports whether a message is the answer to a question for an update.
func IsUpdateAnswer(message []byte) bool { return isKind(message, kindAnswer) }

// UpdateFetch is one attempt to get an update from one lighthouse. It is used by one goroutine.
type UpdateFetch struct{ exchange }

// NewUpdateFetch begins an attempt, see NewFetch.
func NewUpdateFetch(q Question, maxLen int, random io.Reader) *UpdateFetch {
	// A lighthouse without anything new answers with a hash of zeros.
	f := &UpdateFetch{exchange{question: kindQuestion, answer: kindAnswer, header: questionLength, limit: MaxUpdate, have: new([sha256.Size]byte), random: random}}
	f.begin(maxLen, updateLengths)
	// They stay the same in all further questions.
	binary.BigEndian.PutUint32(f.room[atUsed:], q.Used)
	binary.BigEndian.PutUint32(f.room[atSeen:], q.Seen)
	f.room[atProblem] = q.Problem
	binary.BigEndian.PutUint32(f.room[atProblemWith:], q.ProblemWith)
	return f
}

// Reply looks at an answer. FetchUnchanged means that there is nothing new. After FetchMore, Received
// has at least the header of the package.
func (f *UpdateFetch) Reply(message []byte) FetchState { return f.reply(message) }

// Received returns what has arrived so far, and after FetchDone the whole package. It must not be
// changed.
func (f *UpdateFetch) Received() []byte { return f.received }

// IsTooLong reports whether the exchange has failed because the package would have more than MaxUpdate
// bytes.
func (f *UpdateFetch) IsTooLong() bool { return f.tooLong }
