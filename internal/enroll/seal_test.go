package enroll

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/tigrino/bok/internal/codec"
)

type unwritable struct{ cert.Certificate }

func (unwritable) Marshal() ([]byte, error) { return nil, errors.New("secret detail") }

type huge struct{ cert.Certificate }

func (huge) Marshal() ([]byte, error) { return make([]byte, 1<<16), nil }

// Seal must not create a reply that Open refuses.
func TestSealRefuses(t *testing.T) {
	for name, version := range testVersions {
		t.Run(name, func(t *testing.T) {
			ca, other := newAuthority(t, version, nil), newAuthority(t, version, nil)
			r, _ := newPhone(t, "")
			stranger, _ := newPhone(t, "")
			const otherKey = "CA key: does not belong to the CA of the certificate"
			// The second half of a private key is the public one, and Sign does not check it.
			mixed := slices.Concat(other.key[:32], ca.key[32:])

			for name, c := range map[string]struct {
				change     func(p *Reply)
				key        ed25519.PrivateKey
				code, text string
			}{
				"time before 1970": {func(p *Reply) { p.Created = time.Unix(-1, 0) }, ca.key, codeFormat, "content: time of creation out of range"},
				"time after 2106":  {func(p *Reply) { p.Created = time.Unix(1<<32, 0) }, ca.key, codeFormat, "content: time of creation out of range"},
				"no time":          {func(p *Reply) { p.Created = time.Time{} }, ca.key, codeFormat, "content: time of creation out of range"},
				"no CA":            {func(p *Reply) { p.CAs = nil }, ca.key, codeFormat, "content: needs 1 to 4 CA certificates"},
				"five CAs":         {func(p *Reply) { p.CAs = slices.Repeat(p.CAs, 5) }, ca.key, codeFormat, "content: needs 1 to 4 CA certificates"},
				// Would be 1 in the byte for the number.
				"257 CAs":              {func(p *Reply) { p.CAs = slices.Repeat(p.CAs, 257) }, ca.key, codeFormat, "content: needs 1 to 4 CA certificates"},
				"no network key":       {func(p *Reply) { p.NetworkKeys = nil }, ca.key, codeFormat, "content: needs 1 to 4 network keys"},
				"five network keys":    {func(p *Reply) { p.NetworkKeys = make([][codec.KeyLen]byte, 5) }, ca.key, codeFormat, "content: needs 1 to 4 network keys"},
				"257 network keys":     {func(p *Reply) { p.NetworkKeys = make([][codec.KeyLen]byte, 257) }, ca.key, codeFormat, "content: needs 1 to 4 network keys"},
				"network key twice":    {func(p *Reply) { p.NetworkKeys = make([][codec.KeyLen]byte, 2) }, ca.key, codeFormat, "content: network key appears twice"},
				"no certificate":       {func(p *Reply) { p.Cert = nil }, ca.key, codeFormat, "content: certificate missing"},
				"CA missing":           {func(p *Reply) { p.CAs[0] = nil }, ca.key, codeFormat, "content: certificate missing"},
				"certificate unusable": {func(p *Reply) { p.Cert = unwritable{p.Cert} }, ca.key, codeFormat, "content: certificate not usable"},
				"bytes behind":         {func(p *Reply) { p.Cert = trailing{p.Cert} }, ca.key, codeFormat, "content: certificate not usable"},
				"CA with P256":         {func(p *Reply) { p.CAs = append(p.CAs, newP256CA(version)(t)) }, ca.key, codeFormat, "content: CA certificate not usable"},
				"huge certificate":     {func(p *Reply) { p.Cert = huge{p.Cert} }, ca.key, codeFormat, "the reply is too large"},
				"NUL":                  {func(p *Reply) { p.Config = "\x00" }, ca.key, codeFormat, "content: configuration is not a text"},
				"CA twice":             {func(p *Reply) { p.CAs = append(p.CAs, ca.Certificate) }, ca.key, codeFormat, "content: CA certificate appears twice"},
				"CA of the certificate missing": {func(p *Reply) { p.CAs[0] = other.Certificate }, ca.key, codeFormat,
					"content: CA of the certificate is missing"},
				"certificate is a CA": {func(p *Reply) { p.Cert = subordinate(t, ca, p.Cert) }, ca.key, codeFormat, "content: certificate is a CA"},
				"certificate not valid": {func(p *Reply) {
					p.Cert = authority{ca.Certificate, other.key}.issue(t, r.NodeKey, nil)
				}, ca.key, codeFormat, "content: certificate not issued correctly"},
				"certificate of another phone": {func(p *Reply) { p.Cert = ca.issue(t, stranger.NodeKey, nil) }, ca.key, codeFormat,
					"content: certificate belongs to another node key"},
				"key of another CA": {func(*Reply) {}, other.key, codeKey, otherKey},
				"mixed key":         {func(*Reply) {}, mixed, codeKey, otherKey},
				"no key":            {func(*Reply) {}, nil, codeKey, otherKey},
				"short key":         {func(*Reply) {}, ca.key[:63], codeKey, otherKey},
				"long key":          {func(*Reply) {}, append(slices.Clone(ca.key), 0), codeKey, otherKey},
			} {
				t.Run(name, func(t *testing.T) {
					p := ca.reply(t, r)
					c.change(p)
					text, err := r.Seal(p, c.key)
					wantError(t, err, c.code, c.text)
					if text != "" {
						t.Fatal("result with an error")
					}
				})
			}
		})
	}
}

// With an encryption key of low order, everybody could read the reply.
func TestSealLowOrder(t *testing.T) {
	ca := newAuthority(t, cert.Version2, nil)
	honest, _ := newPhone(t, "")
	one := append([]byte{1}, make([]byte, 31)...)
	for _, key := range [][]byte{make([]byte, 32), one} {
		raw := honest.binary()
		copy(raw[32:], key)
		r, err := ParseRequest(encodeText(wordRequest, raw))
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.Seal(ca.reply(t, r), ca.key)
		wantError(t, err, codeFormat, "encryption key of the request: not usable")
	}
}

func TestSealKeepsArguments(t *testing.T) {
	ca := newAuthority(t, cert.Version2, nil)
	r, state := newPhone(t, "")
	p := ca.reply(t, r)
	p.Created = p.Created.Add(999 * time.Millisecond).In(time.FixedZone("", 3600))
	// Spare capacity behind the slice would show a write into it.
	p.CAs = append(p.CAs, nil)[:1]
	before, key, hash := contentOf(t, r, p), slices.Clone(ca.key), r.hash

	a, b := mustSeal(t, r, p, ca.key), mustSeal(t, r, p, ca.key)
	if a == b {
		t.Error("two replies with the same encryption")
	}
	if !bytes.Equal(contentOf(t, r, p), before) || !bytes.Equal(key, ca.key) || r.hash != hash || p.CAs[:2][1] != nil {
		t.Error("Seal has changed its arguments")
	}
	if o := mustOpen(t, state, a, ""); !o.Created.Equal(time.Unix(1798588800, 0)) || o.Created.Location() != time.UTC {
		t.Errorf("created %v", o.Created)
	}
	if strings.ContainsAny(a, " \r\n") {
		t.Error("the reply contains white space")
	}
}
