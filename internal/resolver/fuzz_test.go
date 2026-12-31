//go:build linux

package resolver

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/slackhq/nebula/overlay/tio"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/tigrino/bok/internal/names"
)

// FuzzPacket covers everything that a program on the phone can send.
func FuzzPacket(f *testing.F) {
	for _, way := range []flow{flow4, flow6} {
		for _, a := range []ask{{name: "nas.bok."}, {name: "x.bok.", edns: 1232}, {name: "example.com."}, {name: reverse, kind: dnsmessage.TypePTR}} {
			p := toServer(way, a.message(f))
			f.Add(p, false)
			f.Add(p, true)
		}
	}
	l := newLab(f)
	f.Fuzz(func(t *testing.T, p []byte, section bool) {
		l.t = t
		l.options.Section = section
		if len(p) > 1<<16-1 {
			return
		}
		before := bytes.Clone(p)
		toServer := l.isToServer(p)
		kept := l.give(tio.Packet{Bytes: p})
		if len(kept) == 1 && !bytes.Equal(kept[0].Bytes, before) || !toServer && len(kept) != 1 {
			t.Fatalf("%x", before)
		}
		for len(l.device.out) > 0 {
			answer := <-l.device.out
			h, ok := parseHeader(answer)
			if !ok || h.end != len(answer) {
				t.Fatalf("answer %x to %x", answer, before)
			}
		}
		if text := l.log.String(); text != "" {
			t.Fatal(text)
		}
		l.queue.Write(before)
		for len(l.device.out) > 0 {
			<-l.device.out
		}
	})
}

func FuzzQuery(f *testing.F) {
	for _, a := range []ask{{name: "nas.bok."}, {name: "x.bok.", edns: 1232}, {name: ".", kind: 65}, {name: "a.b.", op: 3}} {
		f.Add(a.message(f))
	}
	f.Fuzz(func(t *testing.T, message []byte) {
		q, answer := parseQuery(flow4, message)
		if q == nil {
			if answer != nil && len(answer) != 12 {
				t.Fatalf("%x", answer)
			}
			return
		}
		for _, answer := range [][]byte{
			q.known(names.Result{Kind: names.Known, Addrs: many(8), Zone: "bok"}), q.empty(3, "bok"), q.failure(2),
		} {
			var m dnsmessage.Message
			if err := m.Unpack(answer); err != nil || len(answer) > 512 || m.ID != binary.BigEndian.Uint16(message) || m.Questions[0] != q.question {
				t.Fatalf("%x for %x: %v", answer, message, err)
			}
		}
	})
}

// FuzzForeign covers the answers of the app, which come from any network.
func FuzzForeign(f *testing.F) {
	query := ask{name: "www.example.com.", id: 5, edns: 600}.message(f)
	q, _ := parseQuery(flow4, query)
	h := dnsmessage.ResourceHeader{Name: q.question.Name, Class: 1, TTL: 1 << 31}
	m := dnsmessage.Message{
		Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{q.question},
		Answers:     []dnsmessage.Resource{{Header: h, Body: &dnsmessage.AResource{}}, {Header: h, Body: &dnsmessage.CNAMEResource{CNAME: q.question.Name}}},
		Authorities: []dnsmessage.Resource{{Header: h, Body: &dnsmessage.NSResource{NS: q.question.Name}}},
	}
	good := must[[]byte](f)(m.Pack())
	f.Add(good)
	f.Add(append(good, make([]byte, 700)...))
	f.Add(query)
	f.Add([]byte{})
	// A name with a pointer into a TTL, which cannot be read any more after the TTL was changed.
	f.Add([]byte("00\x800\x00\x01\x00\x02\x00\x01\x00\x00\x03www\aeXAmple\x03Com\x00\x00\x01\x00\x01\xc0*0000000 \x00\x040000\xc0800000\x0000\x00\x0200\xc0100000000\x00\x02\xc01"))
	f.Fuzz(func(t *testing.T, message []byte) {
		before := bytes.Clone(message)
		answer := q.foreign(message)
		if !bytes.Equal(message, before) {
			t.Fatal("the message was changed")
		}
		if answer == nil {
			return
		}
		if len(answer) > q.size || binary.BigEndian.Uint16(answer) != 5 {
			t.Fatalf("%x", answer)
		}
		if again := bytes.Clone(answer); !limitTTL(again) || !bytes.Equal(again, answer) {
			t.Fatalf("%x", answer)
		}
		if !q.isAnsweredBy(answer) {
			t.Fatalf("another question: %x", answer)
		}
	})
}
