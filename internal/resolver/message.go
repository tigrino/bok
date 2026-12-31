//go:build linux

package resolver

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/tigrino/bok/internal/names"
)

const (
	dnsHeaderLen = 12
	maxAnswers   = names.MaxAddrs

	answerTTL = 60 // seconds. Also the limit for foreign answers
	emptyTTL  = 10
	soaTime   = 3600

	// maxAnswer is the buffer of Android's resolver, and also what an answer with an OPT record
	// offers for queries, of which there will be none.
	maxAnswer     = 8192
	smallestLimit = 512 // everybody accepts this size
)

// query is a DNS query that can be answered later, so it contains nothing of the packet.
type query struct {
	flow
	id       uint16
	recurse  bool // the flag RD
	question dnsmessage.Question
	extended bool // it has an OPT record
	size     int  // of the largest answer that the sender accepts
}

// parseQuery returns an answer if the query cannot be used. If it is nil as well, nobody expects
// one.
func parseQuery(f flow, message []byte) (q *query, answer []byte) {
	var p dnsmessage.Parser
	header, err := p.Start(message)
	if err != nil || header.Response {
		return nil, nil
	}
	q = &query{flow: f, id: header.ID, recurse: header.RecursionDesired, size: maxAnswer}
	if header.OpCode != 0 {
		return nil, q.bare(header.OpCode, dnsmessage.RCodeNotImplemented)
	}
	if binary.BigEndian.Uint16(message[4:]) != 1 {
		return nil, q.bare(0, dnsmessage.RCodeFormatError)
	}
	if q.question, err = p.Question(); err != nil {
		return nil, q.bare(0, dnsmessage.RCodeFormatError)
	}
	p.SkipAllQuestions()
	p.SkipAllAnswers()
	p.SkipAllAuthorities()
	for {
		// Whatever cannot be read here is not needed.
		h, err := p.AdditionalHeader()
		if err != nil {
			return q, nil
		}
		if h.Type == dnsmessage.TypeOPT {
			q.extended, q.size = true, max(smallestLimit, int(h.Class))
			return q, nil
		}
		if p.SkipAdditional() != nil {
			return q, nil
		}
	}
}

func (q *query) name() string { return q.question.Name.String() }

func (q *query) header(code dnsmessage.RCode) dnsmessage.Header {
	return dnsmessage.Header{ID: q.id, Response: true, RecursionDesired: q.recurse, RecursionAvailable: true, RCode: code}
}

// bare returns an answer that consists of the header only.
func (q *query) bare(code dnsmessage.OpCode, result dnsmessage.RCode) []byte {
	h := q.header(result)
	h.OpCode = code
	m := dnsmessage.Message{Header: h}
	b, err := m.Pack()
	if err != nil {
		return nil
	}
	return b
}

// build returns an answer with the question, the records from add and an OPT record if the query
// had one. It returns nil if a name cannot be written, which the names that come here rule out.
func (q *query) build(h dnsmessage.Header, add func(*dnsmessage.Builder) error) []byte {
	b := dnsmessage.NewBuilder(make([]byte, 0, smallestLimit), h)
	b.EnableCompression()
	if b.StartQuestions() != nil || b.Question(q.question) != nil {
		return nil
	}
	if add != nil && add(&b) != nil {
		return nil
	}
	if q.extended {
		var opt dnsmessage.ResourceHeader
		if b.StartAdditionals() != nil || opt.SetEDNS0(maxAnswer, dnsmessage.RCodeSuccess, false) != nil ||
			b.OPTResource(opt, dnsmessage.OPTResource{}) != nil {
			return nil
		}
	}
	message, err := b.Finish()
	if err != nil {
		return nil
	}
	return message
}

// failure has no records.
func (q *query) failure(code dnsmessage.RCode) []byte { return q.build(q.header(code), nil) }

func (q *query) record(ttl uint32) dnsmessage.ResourceHeader {
	return dnsmessage.ResourceHeader{Name: q.question.Name, Class: dnsmessage.ClassINET, TTL: ttl}
}

// known answers with the records of a name that exists.
func (q *query) known(r names.Result) []byte {
	var add func(*dnsmessage.Builder) error
	switch q.question.Type {
	case dnsmessage.TypeA, dnsmessage.TypeAAAA:
		addrs := q.addrs(r.Addrs)
		if len(addrs) > 0 {
			add = func(b *dnsmessage.Builder) error { return q.addAddrs(b, addrs) }
		}
	case dnsmessage.TypePTR:
		if r.Name != "" {
			add = func(b *dnsmessage.Builder) error {
				target, err := dnsmessage.NewName(r.Name + ".")
				if err != nil {
					return err
				}
				if err := b.StartAnswers(); err != nil {
					return err
				}
				return b.PTRResource(q.record(answerTTL), dnsmessage.PTRResource{PTR: target})
			}
		}
	}
	if add == nil {
		return q.empty(dnsmessage.RCodeSuccess, r.Zone)
	}
	return q.build(q.header(dnsmessage.RCodeSuccess), add)
}

// addrs returns those of the family that was asked for.
func (q *query) addrs(all []netip.Addr) []netip.Addr {
	var addrs []netip.Addr
	for _, a := range all {
		if a.Is4() == (q.question.Type == dnsmessage.TypeA) && len(addrs) < maxAnswers {
			addrs = append(addrs, a)
		}
	}
	return addrs
}

func (q *query) addAddrs(b *dnsmessage.Builder, addrs []netip.Addr) error {
	if err := b.StartAnswers(); err != nil {
		return err
	}
	for _, a := range addrs {
		var err error
		if a.Is4() {
			err = b.AResource(q.record(answerTTL), dnsmessage.AResource{A: a.As4()})
		} else {
			err = b.AAAAResource(q.record(answerTTL), dnsmessage.AAAAResource{AAAA: a.As16()})
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// empty has no answers. Its SOA record tells how long this may be remembered.
func (q *query) empty(code dnsmessage.RCode, zone string) []byte {
	return q.build(q.header(code), func(b *dnsmessage.Builder) error {
		owner, err := dnsmessage.NewName(zone + ".")
		if err != nil {
			return err
		}
		if err := b.StartAuthorities(); err != nil {
			return err
		}
		h := dnsmessage.ResourceHeader{Name: owner, Class: dnsmessage.ClassINET, TTL: emptyTTL}
		return b.SOAResource(h, dnsmessage.SOAResource{
			NS: owner, MBox: owner, Serial: 1, Refresh: soaTime, Retry: soaTime, Expire: soaTime, MinTTL: emptyTTL,
		})
	})
}

// foreign turns an answer from the app into the one for the program. It returns nil if the answer
// cannot be used.
func (q *query) foreign(message []byte) []byte {
	if len(message) > maxAnswer || !q.isAnsweredBy(message) {
		return nil
	}
	message = bytes.Clone(message)
	binary.BigEndian.PutUint16(message, q.id)
	if !limitTTL(message) {
		return nil
	}
	// A name can have a pointer to something that was changed, so everything is read once more.
	if !limitTTL(message) || !q.isAnsweredBy(message) {
		return nil
	}
	if len(message) > q.size {
		h := q.header(dnsmessage.RCodeSuccess)
		h.Truncated = true
		return q.build(h, nil)
	}
	return message
}

// isAnsweredBy reports whether a message is an answer with the same question.
func (q *query) isAnsweredBy(message []byte) bool {
	var p dnsmessage.Parser
	header, err := p.Start(message)
	if err != nil || !header.Response || binary.BigEndian.Uint16(message[4:]) != 1 {
		return false
	}
	question, err := p.Question()
	return err == nil && question.Type == q.question.Type && question.Class == q.question.Class &&
		sameName(question.Name, q.question.Name)
}

// sameName ignores the case of ASCII letters.
func sameName(a, b dnsmessage.Name) bool {
	if a.Length != b.Length {
		return false
	}
	for i := range a.Length {
		if lower(a.Data[i]) != lower(b.Data[i]) {
			return false
		}
	}
	return true
}

func lower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// limitTTL reduces the TTL of all records in a message with one question. Android keeps answers for
// the network of the VPN, also when the network below changes, and one from a hostile WLAN must not
// live on. It returns false if the records cannot be read.
func limitTTL(message []byte) bool {
	records := 0
	for _, at := range []int{6, 8, 10} {
		records += int(binary.BigEndian.Uint16(message[at:]))
	}
	at, ok := skipName(message, dnsHeaderLen)
	if at += 4; !ok || at > len(message) {
		return false
	}
	for range records {
		// type, class, TTL, length of the data
		if at, ok = skipName(message, at); !ok || at+10 > len(message) {
			return false
		}
		// In an OPT record, the field has another meaning.
		isOPT := dnsmessage.Type(binary.BigEndian.Uint16(message[at:])) == dnsmessage.TypeOPT
		if ttl := message[at+4:]; !isOPT && binary.BigEndian.Uint32(ttl) > answerTTL {
			binary.BigEndian.PutUint32(ttl, answerTTL)
		}
		at += 10 + int(binary.BigEndian.Uint16(message[at+8:]))
		if at > len(message) {
			return false
		}
	}
	return true
}

// skipName returns the position behind a name. It also follows the pointers in it, because a record
// whose name cannot be read is of no use to anybody.
func skipName(message []byte, at int) (behind int, ok bool) {
	const maxLength, maxPointers = 255, 10
	length, pointers := 0, 0
	for at < len(message) {
		c := int(message[at])
		switch {
		case c >= 0xc0:
			if at+2 > len(message) || pointers == maxPointers {
				return 0, false
			}
			if pointers == 0 {
				behind = at + 2
			}
			pointers++
			at = (c&0x3f)<<8 | int(message[at+1])
			continue
		case c > 63:
			return 0, false
		}
		at += 1 + c
		if length += 1 + c; length > maxLength {
			return 0, false
		}
		if c == 0 {
			if pointers == 0 {
				behind = at
			}
			return behind, true
		}
	}
	return 0, false
}

// isWithin reports whether a name is one of the domains or lies below one.
func isWithin(name string, domains []string) bool {
	name = normal(name)
	for _, d := range domains {
		if d = normal(d); name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

func normal(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }
