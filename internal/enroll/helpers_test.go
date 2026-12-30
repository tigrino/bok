package enroll

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/tigrino/bok/internal/codec"
)

const testConfig = "static_host_map:\n  \"10.20.30.1\": [\"203.0.113.10:23817\"]\nbok: {}\n"

var testVersions = map[string]cert.Version{"version 1": cert.Version1, "version 2": cert.Version2}

// errorTexts are all texts that Open and ParseRequest may return. The tests compare
// complete texts, so that no error can contain a part of the input.
var errorTexts = map[string]string{
	"not a request of Bok":                                                codeFormat,
	"not a reply of Bok":                                                  codeFormat,
	"damaged":                                                             codeFormat,
	"longer than 64 KiB":                                                  codeFormat,
	"content: name not allowed":                                           codeFormat,
	"content: damaged":                                                    codeFormat,
	"content: CA certificate not usable":                                  codeFormat,
	"content: certificate not usable":                                     codeFormat,
	"content: network key appears twice":                                  codeFormat,
	"content: configuration is not a text":                                codeFormat,
	"content: CA certificate appears twice":                               codeFormat,
	"content: CA of the certificate is missing":                           codeFormat,
	"content: certificate is a CA":                                        codeFormat,
	"content: certificate not issued correctly":                           codeFormat,
	"content: certificate belongs to another node key":                    codeFormat,
	"made for another version of Bok":                                     codeVersion,
	"made for another request":                                            codeOtherDevice,
	"not signed by a CA of this network":                                  codeOtherCA,
	"known_ca is needed for a request with an existing node key":          codeOtherCA,
	"known_ca: not usable":                                                codeCA,
	"state: damaged":                                                      codeInternal,
	"not an invitation of Bok":                                            codeFormat,
	"the invitation is not encrypted, it must be scanned from the screen": codeNotEncrypted,
	"the invitation needs a password":                                     codePasswordNeeded,
	"wrong password, or the invitation is damaged":                        codePasswordWrong,
}

func checkErrorText(tb testing.TB, err error) {
	tb.Helper()
	var e *Error
	if !errors.As(err, &e) || errorTexts[e.Text] != e.Code || e.Code == "" {
		tb.Fatalf("unexpected error %#v", err)
	}
}

func wantError(tb testing.TB, err error, code, text string) {
	tb.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != code || e.Text != text || e.Error() != text {
		tb.Fatalf("error %#v, want %s: %s", err, code, text)
	}
}

func fromHex(tb testing.TB, s string) []byte {
	tb.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func fingerprint(tb testing.TB, c cert.Certificate) string {
	tb.Helper()
	text, err := c.Fingerprint()
	if err != nil {
		tb.Fatal(err)
	}
	return text
}

func binaryOf(tb testing.TB, c cert.Certificate) []byte {
	tb.Helper()
	b, err := c.Marshal()
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

type authority struct {
	cert.Certificate
	key ed25519.PrivateKey
}

// newAuthority creates a CA. change may be nil. The issuing date is fixed, so that no test
// depends on the clock except those that want to.
func newAuthority(tb testing.TB, version cert.Version, change func(*cert.TBSCertificate)) authority {
	tb.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	tbs := &cert.TBSCertificate{
		Version:   version,
		Name:      "example-net",
		IsCA:      true,
		NotBefore: time.Unix(1767225600, 0),
		NotAfter:  time.Unix(4102444800, 0),
		PublicKey: public,
	}
	if change != nil {
		change(tbs)
	}
	c, err := tbs.Sign(nil, cert.Curve_CURVE25519, key)
	if err != nil {
		tb.Fatal(err)
	}
	return authority{c, key}
}

func (a authority) pem(tb testing.TB) string {
	tb.Helper()
	text, err := a.MarshalPEM()
	if err != nil {
		tb.Fatal(err)
	}
	return string(text)
}

// permissive makes Nebula sign certificates that violate the limits of the CA.
type permissive struct{ cert.Certificate }

func (permissive) NotBefore() time.Time     { return time.Unix(0, 0) }
func (permissive) NotAfter() time.Time      { return time.Unix(1<<40, 0) }
func (permissive) Groups() []string         { return nil }
func (permissive) Networks() []netip.Prefix { return nil }

// issue signs a certificate for a phone. change may be nil.
func (a authority) issue(tb testing.TB, nodeKey [32]byte, change func(*cert.TBSCertificate)) cert.Certificate {
	tb.Helper()
	tbs := &cert.TBSCertificate{
		Version:   a.Version(),
		Name:      "phone",
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.20.30.7/24")},
		Groups:    []string{"phones", "staff"},
		NotBefore: a.NotBefore(),
		NotAfter:  a.NotAfter().Add(-time.Second),
		PublicKey: nodeKey[:],
	}
	if change != nil {
		change(tbs)
	}
	c, err := tbs.SignWith(permissive{a.Certificate}, tbs.Curve, func(b []byte) ([]byte, error) {
		return ed25519.Sign(a.key, b), nil
	})
	if err != nil {
		tb.Fatal(err)
	}
	return c
}

func (a authority) reply(tb testing.TB, r *Request, others ...authority) *Reply {
	tb.Helper()
	p := &Reply{
		Created:     time.Unix(1798588800, 0).UTC(),
		CAs:         []cert.Certificate{a.Certificate},
		Cert:        a.issue(tb, r.NodeKey, nil),
		NetworkKeys: [][codec.KeyLen]byte{{1, 2, 3}, {4, 5, 6}},
		Config:      testConfig,
	}
	for _, other := range others {
		p.CAs = append(p.CAs, other.Certificate)
	}
	return p
}

func newPhone(tb testing.TB, nodeKey string) (r *Request, state string) {
	tb.Helper()
	r, state, err := NewRequest("phone", nodeKey)
	if err != nil {
		tb.Fatal(err)
	}
	return r, state
}

func mustSeal(tb testing.TB, r *Request, p *Reply, key ed25519.PrivateKey) string {
	tb.Helper()
	text, err := r.Seal(p, key)
	if err != nil {
		tb.Fatal(err)
	}
	return text
}

func mustOpen(tb testing.TB, state, reply, knownCA string) *Opened {
	tb.Helper()
	o, err := Open(state, reply, knownCA)
	if err != nil {
		tb.Fatal(err)
	}
	return o
}

// attempt builds a reply without any check, so that it can contain every fault.
type attempt struct {
	state, known string
	request      *Request // its hash is in the content
	recipient    *Request // the text is encrypted for this one
	reply        *Reply
	key          ed25519.PrivateKey

	changeContent   func([]byte) []byte // before it is signed
	changePlaintext func([]byte) []byte
	changeBinary    func([]byte) []byte
	changeText      func(string) string
}

func change[T any](f func(T) T, v T) T {
	if f == nil {
		return v
	}
	return f(v)
}

func (a *attempt) text(tb testing.TB) string {
	tb.Helper()
	content := change(a.changeContent, contentOf(tb, a.request, a.reply))
	signature, err := a.key.Sign(nil, content, &ed25519.Options{Context: "bok enroll reply 1"})
	if err != nil {
		tb.Fatal(err)
	}
	plaintext := change(a.changePlaintext, slices.Concat(content, signature))
	text, err := a.recipient.encrypt(plaintext)
	if err != nil {
		tb.Fatal(err)
	}
	data := change(a.changeBinary, fromText(tb, text, "bokrep1:"))
	return change(a.changeText, "bokrep1:"+textEncoding.EncodeToString(data))
}

func (a *attempt) open(tb testing.TB) (*Opened, error) {
	tb.Helper()
	return Open(a.state, a.text(tb), a.known)
}

// contentOf writes the content without the limits of writeContent.
func contentOf(tb testing.TB, r *Request, p *Reply) []byte {
	tb.Helper()
	b := slices.Clone(r.hash[:])
	b = binary.BigEndian.AppendUint32(b, uint32(p.Created.Unix()))
	b = append(b, byte(len(p.CAs)))
	for _, c := range append(slices.Clone(p.CAs), p.Cert) {
		data := binaryOf(tb, c)
		b = append(b, byte(c.Version()))
		b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
		b = append(b, data...)
	}
	b = append(b, byte(len(p.NetworkKeys)))
	for _, key := range p.NetworkKeys {
		b = append(b, key[:]...)
	}
	return append(b, p.Config...)
}

func fromText(tb testing.TB, text, prefix string) []byte {
	tb.Helper()
	data, ok := strings.CutPrefix(text, prefix)
	b, err := textEncoding.DecodeString(data)
	if !ok || err != nil {
		tb.Fatalf("not a text with the prefix %s", prefix)
	}
	return b
}

func equalReply(tb testing.TB, got, want *Reply) {
	tb.Helper()
	r := &Request{}
	if string(contentOf(tb, r, got)) != string(contentOf(tb, r, want)) || got.Created != want.Created {
		tb.Fatal("another content")
	}
}
