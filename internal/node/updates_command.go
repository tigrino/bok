package node

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/commands"
)

// The problems that a phone reports. The numbers are part of the format of the messages, the words
// part of the interface of the library and of bok-updates (DESIGN 17.8).
const (
	ProblemAsking      = 1
	ProblemDeclined    = 2
	ProblemUnreached   = 3
	ProblemStorage     = 4
	ProblemActivation  = 5
	ProblemOff         = 6
	ProblemOtherCA     = 16
	ProblemDamaged     = 17
	ProblemContent     = 18
	ProblemCertificate = 19
	ProblemSettings    = 20
)

var problemWords = map[uint8]string{
	ProblemAsking: "asking", ProblemDeclined: "declined", ProblemUnreached: "unreached", ProblemStorage: "storage",
	ProblemActivation: "activation", ProblemOff: "off", ProblemOtherCA: "other_ca", ProblemDamaged: "damaged",
	ProblemContent: "content", ProblemCertificate: "certificate", ProblemSettings: "settings",
}

// AppProblem returns the number for a word that an app may use.
func AppProblem(word string) (number uint8, ok bool) {
	for n, w := range problemWords {
		if w == word && n <= ProblemActivation {
			return n, true
		}
	}
	return 0, false
}

func problemWord(number uint8) string {
	if word, ok := problemWords[number]; ok {
		return word
	}
	return "code " + strconv.Itoa(int(number))
}

// updatesStatus is the result of bok-updates. Its fields are the JSON output.
type updatesStatus struct {
	Since     *string         `json:"since"`
	Directory *string         `json:"directory"`
	Nodes     []updatedNode   `json:"nodes"`
	Files     []updateProblem `json:"files"`

	offered int // number of packages
}

type updatedNode struct {
	Key         string       `json:"key"`
	Name        *string      `json:"name"`
	Addrs       []netip.Addr `json:"addrs"`
	Fingerprint *string      `json:"fingerprint"`
	Expires     *string      `json:"expires"`
	Offered     *string      `json:"offered"`
	Used        *string      `json:"used"`
	Problem     *string      `json:"problem"`
	ProblemWith *string      `json:"problem_with"`
	Asked       *string      `json:"asked"`
}

type updateProblem struct {
	File    string `json:"file"`
	Problem string `json:"problem"`
}

func (n *Node) updatesCommand() *commands.Command {
	return &commands.Command{
		Name:             "bok-updates",
		ShortDescription: "Prints the updates of phones and which of them are in use, on a lighthouse",
		Help:             "The times are those at which the updates were made. A phone reports what it uses.",
		Run: func(any, []string) (commands.Result, error) {
			return commands.Value(n.updatesStatus()), nil
		},
		Text: commands.Typed(printUpdates),
	}
}

func (n *Node) updatesStatus() updatesStatus {
	status := updatesStatus{Nodes: []updatedNode{}, Files: []updateProblem{}}
	s := n.updateService
	if s == nil {
		return status
	}
	since := utc(s.since)
	status.Since = &since
	present := s.present.Load()
	if present.directory != "" {
		status.Directory = &present.directory
	}
	status.offered = len(present.packages)
	for _, file := range present.unusable {
		status.Files = append(status.Files, updateProblem{clean(file.name), file.problem})
	}

	s.mu.Lock()
	asked := maps.Clone(s.asked) // the questions themselves are never changed
	s.mu.Unlock()
	keys := maps.Clone(present.packages)
	if keys == nil {
		keys = make(map[nodeKey]*offer)
	}
	for key := range asked {
		if keys[key] == nil {
			keys[key] = nil
		}
	}
	var known map[nodeKey]cert.Certificate
	for key, o := range keys {
		entry := updatedNode{Key: hex.EncodeToString(key[:]), Addrs: []netip.Addr{}}
		if o != nil {
			entry.Offered = timeText(o.created)
		}
		if q := asked[key]; q != nil {
			entry.describe(q.peer.Certificate)
			expires, at := utc(q.peer.Certificate.NotAfter()), utc(q.at)
			entry.Fingerprint, entry.Expires, entry.Asked = &q.peer.Fingerprint, &expires, &at
			entry.Used, entry.ProblemWith = timeText(q.Used), timeText(q.ProblemWith)
			if q.Problem != 0 {
				word := problemWord(q.Problem)
				entry.Problem = &word
			}
		} else {
			if known == nil {
				known = n.service.newestByKey()
			}
			if c := known[key]; c != nil {
				entry.describe(c)
			}
		}
		status.Nodes = append(status.Nodes, entry)
	}
	slices.SortFunc(status.Nodes, func(a, b updatedNode) int {
		return cmp.Or(strings.Compare(orEmpty(a.Name), orEmpty(b.Name)), strings.Compare(a.Key, b.Key))
	})
	return status
}

// describe takes over what is certain from a certificate.
func (e *updatedNode) describe(c cert.Certificate) {
	name := clean(c.Name())
	e.Name = &name
	for _, network := range c.Networks() {
		e.Addrs = append(e.Addrs, network.Addr())
	}
}

// newestByKey returns the stored certificates by their public keys. s may be nil.
func (s *nameService) newestByKey() map[nodeKey]cert.Certificate {
	found := make(map[nodeKey]cert.Certificate)
	if s == nil {
		return found
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store == nil {
		return found
	}
	for _, c := range s.store.Certificates() {
		if len(c.PublicKey()) != len(nodeKey{}) {
			continue
		}
		key := nodeKey(c.PublicKey())
		if old := found[key]; old == nil || c.NotBefore().After(old.NotBefore()) {
			found[key] = c
		}
	}
	return found
}

// timeText returns nil for a time that is not known.
func timeText(seconds uint32) *string {
	if seconds == 0 {
		return nil
	}
	text := utc(time.Unix(int64(seconds), 0))
	return &text
}

func orEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func printUpdates(s updatesStatus, w io.Writer) error {
	if s.Since == nil {
		_, err := fmt.Fprintln(w, "updates: this node is no lighthouse")
		return err
	}
	var out bytes.Buffer
	if s.Directory == nil {
		fmt.Fprintf(&out, "packages: no directory, questions since %s\n", *s.Since)
	} else {
		fmt.Fprintf(&out, "packages: %d in %s, questions since %s\n", s.offered, *s.Directory, *s.Since)
	}
	for _, n := range s.Nodes {
		addrs := make([]string, len(n.Addrs))
		for i, addr := range n.Addrs {
			addrs[i] = addr.String()
		}
		name := "-"
		if n.Name != nil {
			// It comes from a certificate and can contain anything.
			name = printedName(*n.Name)
		}
		fields := []string{name, orDash(addrs)}
		add := func(label string, value *string) {
			if value != nil {
				fields = append(fields, label+" "+*value)
			}
		}
		add("until", n.Expires)
		add("offered", n.Offered)
		add("used", n.Used)
		add("asked", n.Asked)
		add("problem", n.Problem)
		add("with", n.ProblemWith)
		if n.Name == nil {
			add("key", &n.Key)
		}
		fmt.Fprintln(&out, strings.Join(fields, "  "))
	}
	for _, f := range s.Files {
		fmt.Fprintf(&out, "file %s  problem %s\n", strconv.QuoteToASCII(f.File), f.Problem)
	}
	_, err := w.Write(out.Bytes())
	return err
}

// printedName puts a name in quotes unless it is one that nobody can take for something else.
func printedName(name string) string {
	if quoted := strconv.QuoteToASCII(name); quoted != `"`+name+`"` || strings.ContainsAny(name, " ") || name == "" || name == "-" {
		return quoted
	}
	return name
}
