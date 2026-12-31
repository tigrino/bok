//go:build linux

package resolver

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/overlay/tio"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"github.com/tigrino/bok/internal/names"
)

const reverse = "5.30.20.10.in-addr.arpa."

// describe is a short form of an answer: the code, the records, and the owner of the SOA record.
func describe(m *dnsmessage.Message) string {
	text := strings.ToLower(strings.TrimPrefix(m.RCode.String(), "RCode"))
	if m.Truncated {
		text += " tc"
	}
	for _, r := range m.Answers {
		text += fmt.Sprintf(" %d:", r.Header.TTL)
		switch b := r.Body.(type) {
		case *dnsmessage.AResource:
			text += netip.AddrFrom4(b.A).String()
		case *dnsmessage.AAAAResource:
			text += netip.AddrFrom16(b.AAAA).String()
		case *dnsmessage.PTRResource:
			text += b.PTR.String()
		}
	}
	for _, r := range m.Authorities {
		b := r.Body.(*dnsmessage.SOAResource)
		text += " soa:" + r.Header.Name.String()
		want := dnsmessage.SOAResource{NS: r.Header.Name, MBox: r.Header.Name, Serial: 1, Refresh: 3600, Retry: 3600, Expire: 3600, MinTTL: 10}
		if *b != want || r.Header.TTL != 10 {
			text += "?"
		}
	}
	for _, r := range m.Additionals {
		text += fmt.Sprintf(" opt:%d", r.Header.Class)
	}
	return text
}

func TestQueries(t *testing.T) {
	const addrs4 = "success 60:192.0.2.1 60:192.0.2.2 60:192.0.2.3 60:192.0.2.4 60:192.0.2.5 60:192.0.2.6 60:192.0.2.7 60:192.0.2.8"
	l := newLab(t)
	for _, c := range []struct {
		ask   ask
		want  string // an answer, or "app"
		calls string // of Refresh
	}{
		{ask{name: "nas.bok."}, "success 60:10.20.30.5", "-"},
		{ask{name: "NAS.Bok.", kind: dnsmessage.TypeAAAA}, "success 60:2001:db8:1::5", "-"},
		{ask{name: "many.bok."}, addrs4, "-"},
		{ask{name: "many.bok.", kind: dnsmessage.TypeAAAA}, "success soa:bok.", "-"},
		{ask{name: "nas.bok.", kind: dnsmessage.TypeMX}, "success soa:bok.", "-"},
		{ask{name: "nas.bok.", kind: 65}, "success soa:bok.", "-"}, // HTTPS
		{ask{name: "nas.bok.", kind: 64}, "success soa:bok.", "-"}, // SVCB
		{ask{name: "nas.bok.", kind: dnsmessage.TypeALL}, "success soa:bok.", "-"},
		{ask{name: "nas.bok.", kind: dnsmessage.TypePTR}, "success soa:bok.", "-"},
		{ask{name: "nas.bok.", class: dnsmessage.ClassCHAOS}, "refused", ""},
		{ask{name: "x.bok.", class: dnsmessage.ClassANY}, "refused", ""},
		{ask{name: reverse, kind: dnsmessage.TypePTR}, "success 60:nas.bok.", "-"},
		{ask{name: strings.ToUpper(reverse), kind: dnsmessage.TypePTR}, "success 60:nas.bok.", "-"},
		{ask{name: reverse}, "success soa:.", "-"},
		{ask{name: reverse, kind: dnsmessage.TypeALL}, "success soa:.", "-"},
		{ask{name: "6.30.20.10.in-addr.arpa.", kind: dnsmessage.TypePTR}, "nameerror soa:.", "-"},
		{ask{name: "b._dns-sd._udp.0.30.20.10.in-addr.arpa.", kind: dnsmessage.TypePTR}, "nameerror soa:.", "-"},
		{ask{name: "bok."}, "success soa:bok.", "-"},
		{ask{name: "x.bok."}, "nameerror soa:bok.", "+"},
		{ask{name: "x.BOK.", kind: dnsmessage.TypeALL}, "nameerror soa:bok.", "+"},
		{ask{name: "x.y.bok."}, "nameerror soa:bok.", "-"},
		{ask{name: "wpad.bok."}, "nameerror soa:bok.", "-"},
		{ask{name: "nas.bok.example.org."}, "nameerror soa:.", "-"},
		{ask{name: "nas."}, "app", ""},
		{ask{name: "example.com."}, "app", ""},
		{ask{name: "."}, "app", ""},
		{ask{name: "8.8.8.8.in-addr.arpa.", kind: dnsmessage.TypePTR}, "app", ""},
		{ask{name: "version.bind.", class: dnsmessage.ClassCHAOS}, "app", ""},
		{ask{name: "nas.bok.", op: 2}, "notimplemented", ""},
	} {
		for i, f := range []flow{flow4, flow6} {
			for _, edns := range []int{0, 1232} {
				c.ask.id, c.ask.edns, c.ask.noRD = uint16(1000+edns+i), edns, i == 1
				what := fmt.Sprintf("%s %v, OPT %d, %v", c.ask.name, c.ask.kind, edns, f.server)
				message := c.ask.message(t)
				if passed := l.giveBytes(toServer(f, message)); len(passed) != 0 {
					t.Errorf("%s: passed on", what)
				}
				if calls := l.takeCalls(); calls != c.calls {
					t.Errorf("%s: refresh %q, want %q", what, calls, c.calls)
				}
				if c.want == "app" {
					kind, _, content := l.received()
					if kind != 1 || !bytes.Equal(content, message) {
						t.Errorf("%s: the app gets kind %d, %x", what, kind, content)
					}
					l.quiet(what)
					continue
				}
				m := l.reply(f)
				want := c.want
				if edns > 0 && want != "notimplemented" {
					want += " opt:8192"
				}
				if got := describe(m); got != want {
					t.Errorf("%s: %s, want %s", what, got, want)
				}
				if m.ID != c.ask.id || m.RecursionDesired == c.ask.noRD || m.OpCode != c.ask.op {
					t.Errorf("%s: header %+v", what, m.Header)
				}
				if c.want == "notimplemented" {
					if len(m.Questions) != 0 {
						t.Errorf("%s: with a question", what)
					}
				} else if len(m.Questions) != 1 || m.Questions[0] != c.ask.question(t) {
					t.Errorf("%s: question %v", what, m.Questions)
				}
				l.quiet(what)
			}
		}
	}
}

// TestAnswerSize: the largest own answers have at most 512 bytes.
func TestAnswerSize(t *testing.T) {
	label := strings.Repeat("a", 63)
	longest := label + "." + label + "." + label + "." + strings.Repeat("a", 61) + "."
	zone := strings.ToUpper(label + "." + label + "." + strings.Repeat("a", 61))
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeA, dnsmessage.TypePTR} {
		q, _ := parseQuery(flow4, ask{name: longest, kind: kind, edns: 512}.message(t))
		var six, four []netip.Addr
		for i := range byte(20) {
			six = append(six, netip.AddrFrom16([16]byte{0x20, 15: i}))
			four = append(four, netip.AddrFrom4([4]byte{192, 0, 2, i}))
		}
		result := names.Result{Kind: names.Known, Addrs: append(six, four...), Zone: zone}
		if kind == dnsmessage.TypePTR {
			result.Addrs, result.Name = nil, strings.TrimSuffix(strings.Replace(longest, "a", "b", 1), ".")
		}
		known, unknown := q.known(result), q.empty(dnsmessage.RCodeNameError, zone)
		if len(unknown) > 512 || unknown == nil || len(known) == 0 || len(known) > 512 && kind != dnsmessage.TypePTR {
			t.Errorf("%v: %d and %d bytes", kind, len(known), len(unknown))
		}
		if kind == dnsmessage.TypePTR {
			continue // the question is a reverse name of at most 74 bytes then
		}
		var m dnsmessage.Message
		if err := m.Unpack(known); err != nil || len(m.Answers) != 8 {
			t.Errorf("%v: %d answers, %v", kind, len(m.Answers), err)
		}
	}
}

func TestBadQueries(t *testing.T) {
	l := newLab(t)
	good := ask{name: "nas.bok.", id: 77}.message(t)
	change := func(at int, value ...byte) []byte {
		b := bytes.Clone(good)
		copy(b[at:], value)
		return b
	}
	for name, c := range map[string]struct {
		message []byte
		want    string
	}{
		"nothing":           {nil, ""},
		"11 bytes":          {good[:11], ""},
		"an answer":         {change(2, 0x80), ""},
		"no question":       {change(4, 0, 0), "formaterror"},
		"two questions":     {change(4, 0, 2), "formaterror"},
		"65535 questions":   {change(4, 255, 255), "formaterror"},
		"header only":       {good[:12], "formaterror"},
		"cut":               {good[:len(good)-1], "formaterror"},
		"pointer to itself": {append(change(0)[:12], 0xc0, 12, 0, 1, 0, 1), "formaterror"},
		"dot in a label":    {append(change(0)[:12], 7, 'n', 'a', 's', '.', 'b', 'o', 'k', 0, 0, 1, 0, 1), "formaterror"},
		"other operation":   {change(2, 0x28), "notimplemented"},
		"broken records":    {change(10, 255, 255), "success 60:10.20.30.5"},
		"bytes behind it":   {append(bytes.Clone(good), 1, 2, 3), "success 60:10.20.30.5"},
	} {
		if passed := l.giveBytes(toServer(flow4, c.message)); len(passed) != 0 {
			t.Errorf("%s: passed on", name)
		}
		if c.want != "" {
			if m := l.reply(flow4); describe(m) != c.want || m.ID != 77 || c.want[0] != 's' && len(m.Questions) != 0 {
				t.Errorf("%s: %s, %+v", name, describe(m), m)
			}
		}
		l.quiet(name)
	}
}

func TestWithoutList(t *testing.T) {
	l := newLab(t)
	l.setTable(tableWith(t, false))
	for name, want := range map[string]string{"nas.bok.": "serverfailure", "printer.bok.": "success 60:192.0.2.10", "bok.": "success soa:bok.", reverse: "serverfailure"} {
		l.giveBytes(toServer(flow4, ask{name: name}.message(t)))
		if got := describe(l.reply(flow4)); got != want {
			t.Errorf("%s: %s", name, got)
		}
	}
	// A table without the zone does not know it.
	l.takeCalls()
	l.setTable(nil)
	l.giveBytes(toServer(flow4, ask{name: "nas.bok."}.message(t)))
	if kind, _, _ := l.received(); kind != 1 || l.takeCalls() != "" {
		t.Error("not given to the app")
	}
}

func TestWaiting(t *testing.T) {
	l := newLab(t)
	news := make(chan struct{})
	l.setRefresh(func(missing bool) <-chan struct{} {
		if missing {
			return news
		}
		return nil
	})
	query := func(i int) { l.giveBytes(toServer(flow4, ask{name: "new.bok.", id: uint16(i)}.message(t))) }
	for i := range maxWaiting {
		query(i)
	}
	l.quiet("waiting")
	// The next one does not wait, and nothing else is delayed.
	query(100)
	if m := l.reply(flow4); m.ID != 100 || describe(m) != "nameerror soa:bok." {
		t.Errorf("%d %s", m.ID, describe(m))
	}
	l.giveBytes(toServer(flow4, ask{name: "nas.bok.", id: 101}.message(t)))
	if m := l.reply(flow4); m.ID != 101 {
		t.Errorf("%d", m.ID)
	}

	// A new table without the name, then one with it.
	l.takeCalls()
	first, second := news, make(chan struct{})
	l.setRefresh(func(bool) <-chan struct{} { return second })
	close(first)
	for deadline := time.Now().Add(patience); ; time.Sleep(time.Millisecond) {
		l.mu.Lock()
		again := len(l.calls)
		l.mu.Unlock()
		if again == maxWaiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(again)
		}
	}
	l.quiet("still waiting")
	l.setTable(tableWith(t, true, member{"new.bok", "10.20.30.6/24"}))
	close(second)
	var seen []uint16
	for range maxWaiting {
		m := l.reply(flow4)
		if seen = append(seen, m.ID); describe(m) != "success 60:10.20.30.6" {
			t.Errorf("%d: %s", m.ID, describe(m))
		}
	}
	if slices.Sort(seen); len(slices.Compact(seen)) != maxWaiting {
		t.Errorf("answers %d", seen)
	}

	// Waiting queries do not delay the end.
	l.setRefresh(func(bool) <-chan struct{} { return make(chan struct{}) })
	l.giveBytes(toServer(flow4, ask{name: "x.bok."}.message(t)))
	begin := time.Now()
	l.Resolver.Close()
	if time.Since(begin) > time.Second {
		t.Error("the end takes too long")
	}
}

// TestOwnNames: after a reload with another zone or without names, the names of the network still
// must not leave the phone, neither to the app nor to a foreign server.
func TestOwnNames(t *testing.T) {
	l := newLab(t)
	own := tableWith(t, false)
	l.options.IsOwn = func(name string) bool { return own.Lookup(name, time.Now()).Kind != names.Foreign }
	for _, table := range []*names.Table{nil, names.NewTable(&names.Settings{Enabled: true, Zone: "lab"}, nil, nil, nil, nil)} {
		l.setTable(table)
		for _, section := range []bool{false, true} {
			l.options.Section, l.options.Match = section, []string{"bok", "example.net", "example.org"}
			for _, name := range []string{"nas.bok.", "x.BOK.", "bok.", "a.b.bok.", "nas.bok.example.org.", reverse} {
				if kept := l.giveBytes(toServer(flow4, ask{name: name}.message(t))); len(kept) != 0 {
					t.Errorf("%s goes to the server", name)
				} else if got := describe(l.reply(flow4)); got != "serverfailure" {
					t.Errorf("%s: %s", name, got)
				}
			}
			for _, name := range []string{"www.example.net.", "www.example.org.", "example.org.", "bok.example.net."} {
				kept := l.giveBytes(toServer(flow4, ask{name: name}.message(t)))
				if section && len(kept) != 1 {
					t.Errorf("%s does not go to the server", name)
				}
				if !section {
					if kind, _, _ := l.received(); kind != kindQuery {
						t.Errorf("%s does not go to the app", name)
					}
				}
			}
		}
	}
	// What the new table knows is answered.
	l.setTable(tableWith(t, true, member{"nas.bok", "10.20.30.5/24"}))
	l.giveBytes(toServer(flow4, ask{name: "nas.bok."}.message(t)))
	if got := describe(l.reply(flow4)); got != "success 60:10.20.30.5" {
		t.Error(got)
	}
}

func TestForeign(t *testing.T) {
	l := newLab(t)
	answer := func(message []byte, ttl uint32, records int) []byte {
		var m dnsmessage.Message
		if err := m.Unpack(message); err != nil {
			t.Fatal(err)
		}
		m.Response, m.RecursionAvailable, m.Additionals = true, true, nil
		m.ID = 4711 // the app may use a number of its own
		h := dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: ttl}
		for i := range records {
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: [4]byte{198, 51, byte(i >> 8), byte(i)}}})
		}
		return must[[]byte](t)(m.Pack())
	}
	for _, c := range []struct {
		edns, records int
		truncated     bool
	}{{0, 1, false}, {0, 505, false}, {0, 520, true}, {1232, 70, false}, {1232, 90, true}, {100, 30, true}, {100, 20, false}, {4096, 250, false}, {65535, 509, false}} {
		l.giveBytes(toServer(flow6, ask{name: "www.Example.com.", id: 5, edns: c.edns}.message(t)))
		kind, number, content := l.received()
		if kind != kindQuery {
			t.Fatal(kind)
		}
		content = bytes.Replace(content, []byte("Example"), []byte("eXAMPLE"), 1)
		a := answer(content, 100000, c.records)
		l.appSends(kindAnswer, number, a)
		m := l.reply(flow6)
		if len(a) > maxAnswer {
			if describe(m)[:6] != "server" {
				t.Errorf("%+v: %s", c, describe(m))
			}
			continue
		}
		if m.Truncated != c.truncated || m.ID != 5 {
			t.Errorf("%+v: %d bytes, %+v", c, len(a), m.Header)
		}
		want := c.records
		if c.truncated {
			want = 0
			if wantText := map[bool]string{true: "success tc opt:8192", false: "success tc"}[c.edns > 0]; describe(m) != wantText {
				t.Errorf("%+v: %s", c, describe(m))
			}
		}
		if len(m.Answers) != want || want > 0 && m.Answers[0].Header.TTL != 60 {
			t.Errorf("%+v: %d answers", c, len(m.Answers))
		}
	}

	good := func(content []byte) []byte { return answer(content, 1, 1) }
	for name, change := range map[string]func(content []byte) []byte{
		"nothing":           func([]byte) []byte { return nil },
		"11 bytes":          func(c []byte) []byte { return good(c)[:11] },
		"a query":           func(c []byte) []byte { return c },
		"another question":  func(c []byte) []byte { return bytes.Replace(good(c), []byte("example"), []byte("exumple"), 1) },
		"another type":      func(c []byte) []byte { b := good(c); b[12+17+1] = 28; return b },
		"two questions":     func(c []byte) []byte { b := good(c); b[5] = 2; return b },
		"cut record":        func(c []byte) []byte { b := good(c); return b[:len(b)-1] },
		"missing record":    func(c []byte) []byte { b := good(c); b[9] = 1; return b },
		"pointer outside":   func(c []byte) []byte { return appendRecord(good(c), 0xc0, 255) },
		"pointer to itself": func(c []byte) []byte { b := good(c); return appendRecord(b, 0xc0|byte(len(b)>>8), byte(len(b))) },
		"reserved length":   func(c []byte) []byte { return appendRecord(good(c), 0x80, 0) },
		// Behind the pointer, a TTL of 0x00ffffff is the end of a name, and one of 60 a label that is too long.
		"pointer to a TTL": func(c []byte) []byte {
			b := answer(c, 0x00ffffff, 1)
			at := len(b) - 10
			return appendRecord(b, 0xc0|byte(at>>8), byte(at)+3)
		},
		"half a pointer": func(c []byte) []byte { b := good(c); b[9]++; return append(b, 0xc0) },
		"8193 bytes":     func(c []byte) []byte { return append(good(c), make([]byte, 8193)...) },
	} {
		l.giveBytes(toServer(flow4, ask{name: "www.example.com.", id: 6}.message(t)))
		_, number, content := l.received()
		l.appSends(kindAnswer, number, change(content))
		if got := describe(l.reply(flow4)); got != "serverfailure" {
			t.Errorf("%s: %s", name, got)
		}
		l.appSends(kindAnswer, number, good(content)) // the place is empty
		l.quiet(name)
	}

	// These have no effect.
	l.giveBytes(toServer(flow4, ask{name: "www.example.com.", id: 7}.message(t)))
	_, number, content := l.received()
	for _, m := range [][]byte{{}, {kindAnswer}, {kindAnswer, 0, 0, 0}, {kindQuery, 0, 0, 0, byte(number)}, {9, 0, 0, 0, byte(number)}} {
		if err := unix.Send(l.app, m, 0); err != nil {
			t.Fatal(err)
		}
	}
	l.appSends(kindAnswer, number+maxForeign, good(content))
	l.appSends(kindAnswer, number-maxForeign, good(content))
	l.quiet("no effect")
	l.appSends(kindAnswer, number, good(content))
	if m := l.reply(flow4); m.ID != 7 || len(m.Answers) != 1 || m.Answers[0].Header.TTL != 1 {
		t.Errorf("%+v", m)
	}

	l.giveBytes(toServer(flow4, append(ask{name: "example.com."}.message(t), make([]byte, 1500)...)))
	if got := describe(l.reply(flow4)); got != "serverfailure" {
		t.Errorf("1500 bytes and more: %s", got)
	}
	l.ListChanged()
	if kind, number, content := l.received(); kind != kindList || number != 0 || len(content) != 0 {
		t.Errorf("list: %d %d %x", kind, number, content)
	}
}

// TestChecksum: 0 would mean that there is no checksum, and IPv6 drops such a packet.
func TestChecksum(t *testing.T) {
	for _, f := range []flow{flow4, flow6} {
		full := 0
		for i := range 1 << 16 {
			p := f.packetTo([]byte{byte(i >> 8), byte(i)})
			at := headerOf(p) + 6
			switch binary.BigEndian.Uint16(p[at:]) {
			case 0:
				t.Fatalf("no checksum in %x", p)
			case 0xffff:
				full++
			}
		}
		if full != 1 {
			t.Errorf("%d packets with the checksum 0xffff", full)
		}
	}
}

// TestPointers: a name with 10 pointers can be read, one with 11 cannot.
func TestPointers(t *testing.T) {
	l := newLab(t)
	for pointers, want := range map[int]string{1: "success", 10: "success", 11: "serverfailure", 40: "serverfailure"} {
		l.giveBytes(toServer(flow4, ask{name: "www.example.com.", id: 8}.message(t)))
		_, number, answer := l.received()
		answer[2] |= 0x80
		// The first record contains a chain. Each pointer in it leads to the one before, the first one
		// to the question.
		answer = appendRecord(answer, 0xc0, 12)
		answer = answer[:len(answer)-6]
		answer = binary.BigEndian.AppendUint16(answer, uint16(2*pointers))
		last := 12
		for range pointers {
			at := len(answer)
			answer = append(answer, 0xc0|byte(last>>8), byte(last))
			last = at
		}
		// The last one of the chain is the name of the second record.
		name := answer[len(answer)-2:]
		answer = appendRecord(answer, name...)
		l.appSends(kindAnswer, number, answer)
		p := l.packet(patience)
		if p == nil {
			t.Fatal("no answer")
		}
		got := map[byte]string{0: "success", 2: "serverfailure"}[p[28+3]&0x0f]
		if got != want {
			t.Errorf("%d pointers: %s", pointers, got)
		}
	}
}

// TestQuestionInTTL: the question is a pointer to a name that contains a TTL. After the change it is
// another question, which can still be read.
func TestQuestionInTTL(t *testing.T) {
	label := "abcd\x00\x02e" // TTL, length of the data, first byte of the data
	query := []byte{0, 5, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7}
	query = append(append(query, label...), 0, 0, 1, 0, 1)
	q, _ := parseQuery(flow4, query)
	if q == nil {
		t.Fatal("not a query")
	}
	answer := []byte{0, 5, 0x80, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0xc0, 22, 0, 1, 0, 1}
	answer = append(append(answer, 0, 0, 1, 0, 7), label...) // name, type, class
	answer = append(answer, 0)
	if !q.isAnsweredBy(answer) {
		t.Fatal("not an answer")
	}
	if got := q.foreign(answer); got != nil {
		t.Errorf("%x", got)
	}
}

// appendRecord adds a record with a name in this form to the authority section.
func appendRecord(b []byte, name ...byte) []byte {
	b[9]++
	b = append(b, name...)
	return append(b, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 1, 2, 3, 4)
}

func TestLimitTTL(t *testing.T) {
	name := must[dnsmessage.Name](t)(dnsmessage.NewName("a.example.com."))
	record := func(ttl uint32) []dnsmessage.Resource {
		return []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: name, Class: 1, TTL: ttl}, Body: &dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}}},
			{Header: dnsmessage.ResourceHeader{Name: name, Class: 1, TTL: ttl}, Body: &dnsmessage.CNAMEResource{CNAME: name}},
		}
	}
	for ttl, want := range map[uint32]uint32{0: 0, 59: 59, 60: 60, 61: 60, 604800: 60, 1 << 31: 60, 1<<32 - 1: 60} {
		build := func(ttl uint32) []byte {
			m := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: name, Type: 1, Class: 1}}, Answers: record(ttl), Authorities: record(ttl), Additionals: record(ttl)}
			m.Additionals = append(m.Additionals, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: must[dnsmessage.Name](t)(dnsmessage.NewName(".")), Class: 1232, TTL: 0xffff8000},
				Body:   &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 10, Data: []byte("12345678")}}},
			})
			m.Additionals = append(m.Additionals, record(ttl)...)
			return must[[]byte](t)(m.Pack())
		}
		got := build(ttl)
		if !limitTTL(got) || !bytes.Equal(got, build(want)) {
			t.Errorf("%d: %x", ttl, got)
		}
		for i := range len(got) - 1 {
			if i >= 12 && limitTTL(bytes.Clone(got[:i])) {
				t.Errorf("cut after %d bytes: accepted", i)
			}
		}
	}
}

// TestPlaces: the oldest query gives way, and the new ones still reach the app.
func TestPlaces(t *testing.T) {
	l := newLab(t)
	unix.SetsockoptInt(l.app, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<20)
	read := func(id int) uint32 {
		l.giveBytes(toServer(flow4, ask{name: "example.com.", id: uint16(id)}.message(t)))
		kind, number, content := l.received()
		if kind != kindQuery || binary.BigEndian.Uint16(content) != uint16(id) {
			t.Fatalf("query %d: kind %d", id, kind)
		}
		return number
	}
	for i := range maxForeign {
		if number := read(i); number != uint32(i) {
			t.Fatalf("query %d has the number %d", i, number)
		}
	}
	l.quiet("all places")
	for i := range 3 {
		read(maxForeign + i)
		if m := l.reply(flow4); int(m.ID) != i || describe(m) != "serverfailure" {
			t.Errorf("%d: %s", m.ID, describe(m))
		}
	}
	l.quiet("only the oldest")

	// The numbers begin again after 32 bits.
	l.Resolver.mu.Lock()
	l.next = 1<<32 - 1
	l.Resolver.mu.Unlock()
	if a, b := read(1), read(2); a != 1<<32-1 || b != 0 {
		t.Errorf("numbers %d and %d", a, b)
	}

	// Nobody will answer the others when the app is gone.
	unix.Shutdown(l.app, unix.SHUT_WR)
	for range maxForeign + 2 {
		if got := describe(l.reply(flow4)); got != "serverfailure" {
			t.Fatal(got)
		}
	}
	l.giveBytes(toServer(flow4, ask{name: "example.com."}.message(t)))
	if got := describe(l.reply(flow4)); got != "serverfailure" {
		t.Error(got)
	}
	l.giveBytes(toServer(flow4, ask{name: "nas.bok."}.message(t)))
	if got := describe(l.reply(flow4)); got != "success 60:10.20.30.5" {
		t.Error(got)
	}
	l.ListChanged()
}

// TestFlood: an app that does not read costs nothing but its own names.
func TestFlood(t *testing.T) {
	l := newLab(t)
	const count = 10000
	foreign := toServer(flow4, ask{name: "example.com."}.message(t))
	for i := range count {
		l.giveBytes(foreign)
		if i%1000 == 0 {
			l.giveBytes(toServer(flow6, ask{name: "nas.bok."}.message(t)))
		}
	}
	known, failed := 0, 0
	for p := l.packet(100 * time.Millisecond); p != nil; p = l.packet(100 * time.Millisecond) {
		if p[0]>>4 == 6 {
			known++
		} else {
			failed++
		}
	}
	if known != count/1000 || failed < count-maxForeign {
		t.Errorf("%d known names, %d failed", known, failed)
	}
}

func TestPackets(t *testing.T) {
	l := newLab(t)
	dns := toServer(flow4, ask{name: "nas.bok."}.message(t))
	dns6 := toServer(flow6, ask{name: "nas.bok."}.message(t))
	change := func(p []byte, at int, value ...byte) []byte {
		p = bytes.Clone(p)
		copy(p[at:], value)
		return p
	}
	port := func(p []byte, n int) []byte { return change(p, headerOf(p)+2, byte(n>>8), byte(n)) }
	tcp := func(p []byte, n int, flags byte) []byte {
		p = port(p, n)
		p[map[bool]int{true: 9, false: 6}[p[0]>>4 == 4]] = 6
		h := headerOf(p)
		p[h+12], p[h+13] = 0x50, flags
		return p
	}
	extended := slices.Concat(change(dns6, 4, 0, byte(len(dns6)-40+8))[:40], []byte{17, 0, 1, 4, 0, 0, 0, 0}, dns6[40:])
	extended[6] = 60 // destination options
	fragment6 := slices.Concat(change(dns6, 4, 0, byte(len(dns6)-40+8))[:40], []byte{17, 0, 0, 1, 0, 0, 0, 1}, dns6[40:])
	fragment6[6] = 44
	options := slices.Concat(change(dns, 0, 0x46)[:20], []byte{1, 1, 1, 0}, dns[20:])
	options[3] += 4
	const passed, taken, reset, prohibited, known = "passed", "taken", "reset", "prohibited", "known"
	for name, c := range map[string]struct {
		p               []byte
		without, within string // the section dns
	}{
		"query":                  {dns, known, known},
		"query, IPv6":            {dns6, known, known},
		"options, IPv4":          {options, known, known},
		"extension, IPv6":        {extended, known, known},
		"longer than its header": {append(bytes.Clone(dns), 1, 2, 3), known, known},
		"first fragment":         {change(dns, 6, 0x20), taken, taken},
		"later fragment":         {change(dns, 6, 0, 100), taken, taken},
		"fragment, IPv6":         {fragment6, taken, taken},
		"header length 4":        {change(dns, 0, 0x44), taken, taken},
		"header length 60":       {change(dns[:40], 0, 0x4f), taken, taken},
		"total length above":     {change(dns, 2, 255, 255), taken, taken},
		"total length 0":         {change(dns, 2, 0, 0), taken, taken},
		"UDP length above":       {change(dns, 24, 255, 255), taken, taken},
		"UDP length 7":           {change(dns, 24, 0, 7), taken, taken},
		"broken extension":       {change(dns6[:42], 6, 0), taken, taken},
		"UDP to 853":             {port(dns, 853), prohibited, prohibited},
		"UDP to 853, IPv6":       {port(dns6, 853), prohibited, prohibited},
		"UDP to 54":              {port(dns, 54), passed, passed},
		"TCP to 53":              {tcp(dns, 53, 2), reset, passed},
		"TCP to 53, IPv6":        {tcp(dns6, 53, 2), reset, passed},
		"RST to 53":              {tcp(dns, 53, 4), taken, passed},
		"TCP to 853":             {tcp(dns, 853, 2), reset, reset},
		"RST to 853, IPv6":       {tcp(dns6, 853, 0x14), taken, taken},
		"TCP to 80":              {tcp(dns, 80, 2), passed, passed},
		"ping":                   {change(dns, 9, 1), passed, passed},
		"another address":        {change(dns, 19, 2), passed, passed},
		"another address, IPv6":  {change(dns6, 39, 2), passed, passed},
		"19 bytes":               {dns[:19], passed, passed},
		"nothing":                {[]byte{}, passed, passed},
		"version 5":              {change(dns, 0, 0x55), passed, passed},
	} {
		for section, want := range map[bool]string{false: c.without, true: c.within} {
			l.options.Section, l.options.Match = section, []string{"example.com"}
			got := passed
			if kept := l.giveBytes(bytes.Clone(c.p)); len(kept) == 0 {
				got = taken
				if a := l.packet(5 * time.Millisecond); a != nil {
					h, ok := parseHeader(a)
					switch {
					case !ok || h.to != addrOf(c.p, true) || h.from != addrOf(c.p, false):
						got = "wrong answer"
					case h.protocol == 6 && a[h.payload+13]&4 != 0:
						got = reset
					case h.protocol == 1 && a[h.payload] == 3 && a[h.payload+1] == 13, h.protocol == 58 && a[h.payload] == 1 && a[h.payload+1] == 1:
						got = prohibited
					case h.protocol == 17:
						got = known
					}
				}
			} else if len(kept) != 1 || !bytes.Equal(kept[0].Bytes, c.p) {
				t.Errorf("%s: changed", name)
			}
			if got != want {
				t.Errorf("%s, section %v: %s, want %s", name, section, got, want)
			}
		}
	}

	if text := l.log.String(); text != "" {
		t.Error(text)
	}

	// Nothing behind the end of a packet is read, although it is there.
	for name, p := range map[string][]byte{"IPv4": dns, "IPv6": dns6} {
		h, _ := parseHeader(p)
		if content, ok := h.datagram(p); !ok || len(content) == 0 {
			t.Fatal(name)
		}
		for _, cut := range []int{1, 8} {
			h, ok := parseHeader(p[:len(p)-cut])
			if _, whole := h.datagram(p[:len(p)-cut]); !ok || whole || h.end != 0 {
				t.Errorf("%s: %d bytes less than in the header: accepted", name, cut)
			}
		}
	}

	// The order of the others stays.
	other := change(dns, 19, 2)
	var in []tio.Packet
	for i, p := range [][]byte{other, dns, other, other, dns, dns, other} {
		in = append(in, tio.Packet{Bytes: change(p, 4, byte(i)), GSO: tio.GSOInfo{HdrLen: uint16(i)}})
	}
	out := l.give(in...)
	if len(out) != 4 {
		t.Fatalf("%d packets", len(out))
	}
	for i, want := range []uint16{0, 2, 3, 6} {
		if out[i].GSO.HdrLen != want || out[i].Bytes[4] != byte(want) {
			t.Errorf("packet %d: %+v", i, out[i].GSO)
		}
	}
}

func headerOf(p []byte) int {
	if p[0]>>4 == 4 {
		return 20
	}
	return 40
}

func addrOf(p []byte, from bool) netip.Addr {
	h, _ := parseHeader(p)
	if !h.from.IsValid() { // a header that cannot be read
		return netip.Addr{}
	}
	if from {
		return h.from
	}
	return h.to
}

func TestSegments(t *testing.T) {
	l := newLab(t)
	build := func(port uint16) tio.Packet {
		payload := ask{name: "nas.bok.", id: 1}.message(t)
		size := len(payload)
		payload = append(payload, ask{name: "www.example.com.", id: 2}.message(t)[:size]...)
		payload = append(payload, ask{name: "six.bok.", id: 3, kind: dnsmessage.TypeAAAA}.message(t)...)
		f := flow4
		f.server = netip.AddrPortFrom(f.server.Addr(), port)
		return tio.Packet{Bytes: toServer(f, payload), GSO: tio.GSOInfo{Size: uint16(size), HdrLen: 28, CsumStart: 20, Proto: tio.GSOProtoUDP}}
	}
	if kept := l.give(build(80)); len(kept) != 1 || kept[0].GSO.Size == 0 {
		t.Errorf("%d packets to another port", len(kept))
	}
	l.give(build(53))
	if m := l.reply(flow4); m.ID != 1 || describe(m) != "success 60:10.20.30.5" {
		t.Errorf("%d: %s", m.ID, describe(m))
	}
	if m := l.reply(flow4); m.ID != 2 || describe(m) != "formaterror" {
		t.Errorf("%d: %s", m.ID, describe(m))
	}
	if m := l.reply(flow4); m.ID != 3 || len(m.Answers) != 8 {
		t.Errorf("%d: %s", m.ID, describe(m))
	}
	// With the section dns, segments can be passed on, and must not overwrite each other.
	l.options.Section = true
	payload := slices.Concat(ask{name: "a.example.com.", id: 1}.message(t), ask{name: "b.example.com.", id: 2}.message(t), ask{name: "c.example.com.", id: 3}.message(t))
	size := len(payload) / 3
	kept := l.give(tio.Packet{Bytes: toServer(flow4, payload), GSO: tio.GSOInfo{Size: uint16(size), HdrLen: 28, CsumStart: 20, Proto: tio.GSOProtoUDP}})
	if len(kept) != 3 {
		t.Fatalf("%d packets", len(kept))
	}
	for i, p := range kept {
		h, _ := parseHeader(p.Bytes)
		if content, ok := h.datagram(p.Bytes); !ok || p.GSO.Size != 0 || content[1] != byte(i+1) || content[13] != 'a'+byte(i) {
			t.Errorf("segment %d: %x", i, p.Bytes)
		}
	}
}

func TestMatch(t *testing.T) {
	l := newLab(t)
	for _, c := range []struct {
		name  string
		match []string
		want  string
	}{
		{"example.net.", nil, "passed"}, {"nas.bok.", nil, "answered"}, {"x.bok.", nil, "answered"}, {"nas.", nil, "passed"},
		{"example.net.", []string{"example.com"}, "app"}, {"example.com.", []string{"a.b", "Example.com."}, "passed"},
		{"a.EXAMPLE.com.", []string{"example.com"}, "passed"}, {"aexample.com.", []string{"example.com"}, "app"},
		{"nas.bok.", []string{"bok"}, "answered"}, {"x.bok.", []string{"bok"}, "answered"},
	} {
		l.options.Section, l.options.Match = true, c.match
		got := "answered"
		if len(l.giveBytes(toServer(flow4, ask{name: c.name}.message(t)))) > 0 {
			got = "passed"
		} else if l.packet(20*time.Millisecond) == nil {
			got = "app"
			l.received()
		}
		if got != c.want {
			t.Errorf("%s with %q: %s", c.name, c.match, got)
		}
	}
}

// TestForged: without the section dns, nobody has asked the server anything.
func TestForged(t *testing.T) {
	l := newLab(t)
	for _, f := range []flow{flow4, flow6} {
		forged := f.packetTo([]byte("an answer"))
		other := f
		other.server = netip.AddrPortFrom(f.server.Addr(), 54)
		tcp := bytes.Clone(f.packetTo(make([]byte, 20)))
		tcp[map[bool]int{true: 9, false: 6}[f.client.Addr().Is4()]] = 6
		elsewhere := flow{f.client, netip.AddrPortFrom(f.client.Addr(), 53)}
		for _, c := range []struct {
			p       []byte
			section bool
			arrives bool
		}{{forged, false, false}, {forged, true, true}, {other.packetTo(nil), false, true}, {elsewhere.packetTo(nil), false, true}, {tcp, false, true}, {forged[:10], false, true}} {
			l.options.Section = c.section
			if n, err := l.queue.Write(c.p); n != len(c.p) || err != nil {
				t.Errorf("%d, %v", n, err)
			}
			if got := l.packet(20*time.Millisecond) != nil; got != c.arrives {
				t.Errorf("%x, section %v: %v", c.p[:min(len(c.p), 44)], c.section, got)
			}
		}
	}
}

func TestPanic(t *testing.T) {
	l := newLab(t)
	query := func(name string) { l.giveBytes(toServer(flow4, ask{name: name}.message(t))) }
	l.setRefresh(func(missing bool) <-chan struct{} {
		if missing {
			c := make(chan struct{})
			close(c)
			l.refresh = func(bool) <-chan struct{} { panic("in the background") }
			return c
		}
		panic("intended")
	})
	query("nas.bok.")
	query("nas.bok.")
	query("x.bok.")
	l.quiet("panic")
	l.setRefresh(func(bool) <-chan struct{} { return nil })
	query("nas.bok.")
	if got := describe(l.reply(flow4)); got != "success 60:10.20.30.5" {
		t.Error(got)
	}
	l.Resolver.mu.Lock()
	waiting := l.waiting
	l.Resolver.mu.Unlock()
	if text := l.log.String(); strings.Count(text, "\n") != 1 || !strings.Contains(text, `level=ERROR msg="A lookup has failed" error=intended`) || waiting != 0 {
		t.Errorf("%d waiting, log %s", waiting, text)
	}
}
