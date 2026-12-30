package enroll

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/tigrino/bok/internal/codec"
)

// fault is one thing that is wrong in an otherwise correct attempt.
type fault struct {
	step       int
	name       string
	code, text string
	apply      func(tb testing.TB, a *attempt)
}

// scene is a phone that renews its certificate with an existing node key, so that every
// step of Open applies.
type scene struct {
	version     cert.Version
	ca, foreign authority
	request     *Request
	state       string
	other       *Request
}

func newScene(tb testing.TB, version cert.Version) *scene {
	tb.Helper()
	_, first := newPhone(tb, "")
	s, err := readState(first)
	if err != nil {
		tb.Fatal(err)
	}
	r, state := newPhone(tb, string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, s.nodeKey.Bytes())))
	other, _ := newPhone(tb, "")
	return &scene{
		version: version,
		ca:      newAuthority(tb, version, nil),
		foreign: newAuthority(tb, version, nil),
		request: r,
		state:   state,
		other:   other,
	}
}

func (s *scene) attempt(tb testing.TB) *attempt {
	tb.Helper()
	return &attempt{
		state:     s.state,
		known:     s.ca.pem(tb),
		request:   s.request,
		recipient: s.request,
		reply:     s.ca.reply(tb, s.request),
		key:       s.ca.key,
	}
}

func (s *scene) faults() []fault {
	// Changes of the binary form, of the content and of the certificates are independent,
	// so that every two faults of different steps can be combined.
	binary := func(f func([]byte) []byte) func(testing.TB, *attempt) {
		return func(_ testing.TB, a *attempt) { a.changeBinary = f }
	}
	text := func(f func(string) string) func(testing.TB, *attempt) {
		return func(_ testing.TB, a *attempt) { a.changeText = f }
	}
	content := func(f func([]byte) []byte) func(testing.TB, *attempt) {
		return func(_ testing.TB, a *attempt) { a.changeContent = f }
	}
	reply := func(f func(testing.TB, *Reply)) func(testing.TB, *attempt) {
		return func(tb testing.TB, a *attempt) { f(tb, a.reply) }
	}
	issue := func(f func(*cert.TBSCertificate)) func(testing.TB, *attempt) {
		return func(tb testing.TB, a *attempt) { a.reply.Cert = s.ca.issue(tb, s.request.NodeKey, f) }
	}
	addCA := func(f func(testing.TB) cert.Certificate) func(testing.TB, *attempt) {
		return func(tb testing.TB, a *attempt) { a.reply.CAs = append(a.reply.CAs, f(tb)) }
	}
	// The first CA certificate begins behind hash, time, number, version and length.
	const caVersion, caData = 37, 40

	return []fault{
		{1, "state damaged", codeInternal, "state: damaged", func(_ testing.TB, a *attempt) { a.state = a.state[:20] }},

		{2, "too long", codeFormat, "longer than 64 KiB", text(func(s string) string { return s + strings.Repeat("\n", 65536) })},
		{2, "another text", codeFormat, "not a reply of Bok", text(func(s string) string { return "Re: " + s })},
		{2, "a request", codeFormat, "not a reply of Bok", text(func(string) string { return s.request.Text() })},
		{2, "another version", codeVersion, "made for another version of Bok", text(func(s string) string { return "bokrep2" + s[7:] })},
		{2, "padding", codeFormat, "damaged", text(func(s string) string { return s + "=" })},
		{2, "55 bytes", codeFormat, "damaged", text(func(s string) string { return encodeText(wordReply, make([]byte, 55)) })},

		{3, "identifier", codeOtherDevice, "made for another request", binary(func(b []byte) []byte { b[7] ^= 1; return b })},

		{4, "known_ca missing", codeOtherCA, "known_ca is needed for a request with an existing node key", func(_ testing.TB, a *attempt) { a.known = "" }},

		{5, "ciphertext", codeFormat, "damaged", binary(func(b []byte) []byte { b[40] ^= 1; return b })},
		{5, "tag", codeFormat, "damaged", binary(func(b []byte) []byte { b[len(b)-1] ^= 1; return b })},
		{5, "encapsulated key", codeFormat, "damaged", binary(func(b []byte) []byte { b[8] ^= 1; return b })},
		{5, "encapsulated key of low order", codeFormat, "damaged", binary(func(b []byte) []byte { clear(b[8:40]); return b })},
		{5, "56 bytes", codeFormat, "damaged", binary(func(b []byte) []byte { b[55] ^= 1; return b[:56] })},

		{6, "nothing", codeFormat, "content: damaged", func(_ testing.TB, a *attempt) { a.changePlaintext = func([]byte) []byte { return nil } }},
		{6, "63 bytes", codeFormat, "content: damaged", func(_ testing.TB, a *attempt) { a.changePlaintext = func(b []byte) []byte { return b[:63] } }},
		{6, "only a signature", codeFormat, "content: damaged", content(func([]byte) []byte { return nil })},
		{6, "no CA", codeFormat, "content: damaged", content(func(b []byte) []byte { b[36] = 0; return b })},
		{6, "five CAs", codeFormat, "content: damaged", func(tb testing.TB, a *attempt) {
			for range 4 {
				a.reply.CAs = append(a.reply.CAs, newAuthority(tb, s.version, nil).Certificate)
			}
		}},
		{6, "certificate of version 0", codeFormat, "content: CA certificate not usable", content(func(b []byte) []byte { b[caVersion] = 0; return b })},
		{6, "certificate of version 3", codeFormat, "content: CA certificate not usable", content(func(b []byte) []byte { b[caVersion] = 3; return b })},
		{6, "certificate of the other version", codeFormat, "content: CA certificate not usable", content(func(b []byte) []byte { b[caVersion] ^= 3; return b })},
		{6, "certificate damaged", codeFormat, "content: CA certificate not usable", content(func(b []byte) []byte { b[caData] = 0xff; return b })},
		{6, "certificate longer than the content", codeFormat, "content: CA certificate not usable", content(func(b []byte) []byte { b[caData-2] = 0xff; return b })},
		{6, "certificate empty", codeFormat, "content: CA certificate not usable", content(func(b []byte) []byte { clear(b[caData-2 : caData]); return b })},
		{6, "bytes behind the CA certificate", codeFormat, "content: CA certificate not usable", addCA(func(tb testing.TB) cert.Certificate {
			return trailing{newAuthority(tb, s.version, nil).Certificate}
		})},
		{6, "CA with P256", codeFormat, "content: CA certificate not usable", addCA(newP256CA(s.version))},
		{6, "bytes behind the certificate", codeFormat, "content: certificate not usable", reply(func(_ testing.TB, p *Reply) { p.Cert = trailing{p.Cert} })},
		{6, "certificate with P256", codeFormat, "content: certificate not usable", reply(func(tb testing.TB, p *Reply) { p.Cert = p256Certificate(tb, s.ca) })},
		{6, "no network key", codeFormat, "content: damaged", reply(func(_ testing.TB, p *Reply) { p.NetworkKeys = nil })},
		{6, "five network keys", codeFormat, "content: damaged", reply(func(_ testing.TB, p *Reply) {
			p.NetworkKeys = [][codec.KeyLen]byte{{1}, {2}, {3}, {4}, {5}}
		})},
		{6, "network key cut", codeFormat, "content: damaged", content(func(b []byte) []byte { return b[:len(b)-len(testConfig)-1] })},
		{6, "network keys missing", codeFormat, "content: damaged", content(func(b []byte) []byte { return b[:len(b)-len(testConfig)-65] })},
		{6, "network key twice", codeFormat, "content: network key appears twice", reply(func(_ testing.TB, p *Reply) {
			p.NetworkKeys = [][codec.KeyLen]byte{{1}, {2}, {1}}
		})},
		{6, "NUL", codeFormat, "content: configuration is not a text", reply(func(_ testing.TB, p *Reply) { p.Config += "\x00pki: {}" })},
		{6, "invalid UTF-8", codeFormat, "content: configuration is not a text", reply(func(_ testing.TB, p *Reply) { p.Config += "\xff" })},

		{7, "last byte of the hash", codeOtherDevice, "made for another request", content(func(b []byte) []byte { b[31] ^= 1; return b })},
		{7, "content for another request", codeOtherDevice, "made for another request", func(_ testing.TB, a *attempt) { a.request = s.other }},

		{8, "not a CA", codeFormat, "content: CA certificate not usable", addCA(func(tb testing.TB) cert.Certificate { return s.ca.issue(tb, s.other.NodeKey, nil) })},
		{8, "CA not signed by itself", codeFormat, "content: CA certificate not usable", addCA(func(tb testing.TB) cert.Certificate {
			return signedBy(tb, s.version, s.foreign.PublicKey(), s.ca.key)
		})},
		{8, "CA with a short public key", codeFormat, "content: CA certificate not usable", addCA(func(tb testing.TB) cert.Certificate {
			return signedBy(tb, s.version, make([]byte, 31), s.ca.key)
		})},
		{8, "CA twice", codeFormat, "content: CA certificate appears twice", addCA(func(testing.TB) cert.Certificate { return s.ca.Certificate })},
		{8, "CA of the certificate missing", codeFormat, "content: CA of the certificate is missing", reply(func(_ testing.TB, p *Reply) {
			p.CAs = []cert.Certificate{s.foreign.Certificate}
		})},
		{8, "certificate without an issuer", codeFormat, "content: CA of the certificate is missing", reply(func(_ testing.TB, p *Reply) { p.Cert = s.ca.Certificate })},

		{9, "another CA is known", codeOtherCA, "not signed by a CA of this network", func(tb testing.TB, a *attempt) { a.known = s.foreign.pem(tb) }},
		{9, "known_ca is another text", codeCA, "known_ca: not usable", func(_ testing.TB, a *attempt) { a.known = "x" }},
		{9, "known_ca is empty except for a space", codeCA, "known_ca: not usable", func(_ testing.TB, a *attempt) { a.known = " " }},
		{9, "known_ca contains a damaged certificate", codeCA, "known_ca: not usable", func(_ testing.TB, a *attempt) { a.known += a.known[:100] }},
		{9, "known_ca contains an unknown version only", codeCA, "known_ca: not usable", func(tb testing.TB, a *attempt) {
			a.known = strings.ReplaceAll(newAuthority(tb, cert.Version2, nil).pem(tb), "CERTIFICATE V2", "CERTIFICATE V9")
		}},

		{10, "signature of another key", codeOtherCA, "not signed by a CA of this network", func(_ testing.TB, a *attempt) { a.key = s.foreign.key }},
		{10, "signature damaged", codeOtherCA, "not signed by a CA of this network", func(_ testing.TB, a *attempt) {
			a.changePlaintext = func(b []byte) []byte { b[len(b)-1] ^= 1; return b }
		}},

		{11, "certificate is a CA", codeFormat, "content: certificate is a CA", reply(func(tb testing.TB, p *Reply) { p.Cert = subordinate(tb, s.ca, p.Cert) })},
		{11, "certificate signed by another key", codeFormat, "content: certificate not issued correctly", reply(func(tb testing.TB, p *Reply) {
			p.Cert = authority{s.ca.Certificate, s.foreign.key}.issue(tb, s.request.NodeKey, nil)
		})},
		{11, "certificate valid before the CA", codeFormat, "content: certificate not issued correctly", issue(func(tbs *cert.TBSCertificate) { tbs.NotBefore = tbs.NotBefore.Add(-time.Second) })},
		{11, "certificate valid after the CA", codeFormat, "content: certificate not issued correctly", issue(func(tbs *cert.TBSCertificate) { tbs.NotAfter = tbs.NotAfter.Add(2 * time.Second) })},
		{11, "certificate ends before it begins", codeFormat, "content: certificate not issued correctly", issue(func(tbs *cert.TBSCertificate) {
			tbs.NotBefore = tbs.NotBefore.Add(time.Hour)
			tbs.NotAfter = tbs.NotBefore.Add(-time.Second)
		})},
		{11, "certificate of another node key", codeFormat, "content: certificate belongs to another node key", reply(func(tb testing.TB, p *Reply) {
			p.Cert = s.ca.issue(tb, s.other.NodeKey, nil)
		})},
	}
}

// trailing is a certificate with bytes behind its fields, which Nebula ignores.
type trailing struct{ cert.Certificate }

func (c trailing) Marshal() ([]byte, error) {
	b, err := c.Certificate.Marshal()
	if c.Version() == cert.Version1 {
		// Field 15, a number, which no version of Nebula uses.
		return append(b, 0x78, 0x01), err
	}
	return append(b, 0xde, 0xad), err
}

func newP256CA(version cert.Version) func(testing.TB) cert.Certificate {
	return func(tb testing.TB) cert.Certificate {
		tb.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			tb.Fatal(err)
		}
		private, err := key.Bytes()
		if err != nil {
			tb.Fatal(err)
		}
		public, err := key.PublicKey.Bytes()
		if err != nil {
			tb.Fatal(err)
		}
		c, err := (&cert.TBSCertificate{
			Version: version, Name: "p256", IsCA: true, Curve: cert.Curve_P256, PublicKey: public,
			NotBefore: time.Unix(1767225600, 0), NotAfter: time.Unix(4102444800, 0),
		}).Sign(nil, cert.Curve_P256, private)
		if err != nil {
			tb.Fatal(err)
		}
		return c
	}
}

// p256Certificate can only have a signature that Nebula does not accept for this CA, because
// the curves differ.
func p256Certificate(tb testing.TB, ca authority) cert.Certificate {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	public, err := key.PublicKey.Bytes()
	if err != nil {
		tb.Fatal(err)
	}
	c, err := (&cert.TBSCertificate{
		Version: ca.Version(), Name: "phone", Curve: cert.Curve_P256, PublicKey: public,
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.20.30.7/24")},
		NotBefore: ca.NotBefore(), NotAfter: ca.NotAfter(),
	}).SignWith(ca.Certificate, cert.Curve_P256, func(b []byte) ([]byte, error) {
		sum := sha256.Sum256(b)
		return ecdsa.SignASN1(rand.Reader, key, sum[:])
	})
	if err != nil {
		tb.Fatal(err)
	}
	return c
}

func signedBy(tb testing.TB, version cert.Version, public []byte, key ed25519.PrivateKey) cert.Certificate {
	tb.Helper()
	c, err := (&cert.TBSCertificate{
		Version: version, Name: "ca", IsCA: true, PublicKey: public,
		NotBefore: time.Unix(1767225600, 0), NotAfter: time.Unix(4102444800, 0),
	}).Sign(nil, cert.Curve_CURVE25519, key)
	if err != nil {
		tb.Fatal(err)
	}
	return c
}

// subordinate turns a certificate into a CA that is signed by another CA. Nebula refuses to
// sign one, so the bytes are put together here.
func subordinate(tb testing.TB, ca authority, c cert.Certificate) cert.Certificate {
	tb.Helper()
	issuer := fromHex(tb, c.Issuer())
	data := binaryOf(tb, c)
	var changed []byte
	if c.Version() == cert.Version1 {
		// Details are field 1, the signature is field 2. IsCA is field 8, in front of the
		// issuer, field 9.
		end := bytes.LastIndex(data, append([]byte{0x12, 64}, c.Signature()...))
		_, n := varint(data[1:])
		details := data[1+n : end]
		at := bytes.Index(details, append([]byte{0x4a, 32}, issuer...))
		details = slices.Insert(slices.Clone(details), at, 0x40, 0x01)
		changed = append([]byte{0x0a}, appendVarint(nil, len(details))...)
		changed = append(changed, details...)
		changed = append(changed, 0x12, 64)
		changed = append(changed, ed25519.Sign(ca.key, details)...)
	} else {
		// IsCA has the tag 0x84 and stands in front of the first time, 0x85.
		time := append([]byte{0x85, 4}, byte(c.NotBefore().Unix()>>24), byte(c.NotBefore().Unix()>>16))
		start := bytes.IndexByte(data, 0xa0)
		header := 2
		if data[start+1] == 0x81 {
			header = 3
		}
		end := bytes.LastIndex(data, append([]byte{0x82, 32}, c.PublicKey()...))
		inner := data[start+header : end]
		inner = slices.Insert(slices.Clone(inner), bytes.Index(inner, time), 0x84, 0x01, 0xff)
		details := element(0xa0, inner)
		signed := slices.Concat(details, []byte{0}, c.PublicKey())
		changed = element(0x30, slices.Concat(details, element(0x82, c.PublicKey()), element(0x83, ed25519.Sign(ca.key, signed))))
	}
	result := parseCertificate(c.Version(), changed)
	if result == nil || !result.IsCA() || result.Issuer() != c.Issuer() || !result.CheckSignature(ca.PublicKey()) {
		tb.Fatal("the test did not create a subordinate CA")
	}
	return result
}

func element(tag byte, data []byte) []byte {
	if len(data) < 128 {
		return append([]byte{tag, byte(len(data))}, data...)
	}
	if len(data) < 256 {
		return append([]byte{tag, 0x81, byte(len(data))}, data...)
	}
	return append([]byte{tag, 0x82, byte(len(data) >> 8), byte(len(data))}, data...)
}

func varint(b []byte) (value, n int) {
	for i, c := range b {
		value |= int(c&0x7f) << (7 * i)
		if c < 0x80 {
			return value, i + 1
		}
	}
	return 0, 0
}

func appendVarint(b []byte, value int) []byte {
	for value >= 0x80 {
		b = append(b, byte(value)|0x80)
		value >>= 7
	}
	return append(b, byte(value))
}

func TestOpenRefuses(t *testing.T) {
	for name, version := range testVersions {
		t.Run(name, func(t *testing.T) {
			s := newScene(t, version)
			if o, err := s.attempt(t).open(t); err != nil || !o.Known {
				t.Fatalf("correct attempt: %v", err)
			}
			for _, f := range s.faults() {
				t.Run(f.name, func(t *testing.T) {
					if errorTexts[f.text] != f.code {
						t.Fatalf("%q is missing in the list of texts", f.text)
					}
					a := s.attempt(t)
					f.apply(t, a)
					o, err := a.open(t)
					wantError(t, err, f.code, f.text)
					if o != nil {
						t.Fatal("result with an error")
					}
				})
			}
		})
	}
}

// With two faults, the one of the earlier step decides.
func TestOrderOfChecks(t *testing.T) {
	for name, version := range testVersions {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScene(t, version)
			faults := s.faults()
			for _, first := range faults {
				for _, second := range faults {
					if first.step >= second.step || overwrites(second, first) {
						continue
					}
					a := s.attempt(t)
					second.apply(t, a)
					first.apply(t, a)
					if _, err := a.open(t); err == nil || err.Error() != first.text {
						t.Fatalf("%s and %s: %v, want %s", first.name, second.name, err, first.text)
					}
				}
			}
		})
	}
}

// overwrites reports pairs in which one fault removes the other, so that the test would
// not say anything about the order.
func overwrites(second, first fault) bool {
	return first.step == 4 && second.step == 9 // both set known_ca
}

// What a reply may contain although it looks unusual.
func TestOpenAccepts(t *testing.T) {
	for name, version := range testVersions {
		t.Run(name, func(t *testing.T) {
			s := newScene(t, version)
			expired := newAuthority(t, version, func(tbs *cert.TBSCertificate) {
				tbs.NotAfter = tbs.NotBefore.Add(time.Hour)
			})
			future := newAuthority(t, version, func(tbs *cert.TBSCertificate) {
				tbs.NotBefore = time.Unix(4000000000, 0)
			})
			for name, change := range map[string]func(a *attempt){
				"nothing unusual": func(*attempt) {},
				"lines wrapped": func(a *attempt) {
					a.changeText = func(s string) string { return strings.ReplaceAll(s, "A", "A\r\n\t") }
				},
				"four CAs":          func(a *attempt) { a.reply = s.ca.reply(t, s.request, s.foreign, expired, future) },
				"signer comes last": func(a *attempt) { slices.Reverse(a.reply.CAs) },
				"one network key":   func(a *attempt) { a.reply.NetworkKeys = [][codec.KeyLen]byte{{}} },
				"four network keys": func(a *attempt) { a.reply.NetworkKeys = [][codec.KeyLen]byte{{4}, {3}, {2}, {1}} },
				"no configuration":  func(a *attempt) { a.reply.Config = "" },
				"earliest time":     func(a *attempt) { a.reply.Created = time.Unix(0, 0).UTC() },
				"latest time":       func(a *attempt) { a.reply.Created = time.Unix(1<<32-1, 0).UTC() },
				"expired certificate": func(a *attempt) {
					a.reply.Cert = s.ca.issue(t, s.request.NodeKey, func(tbs *cert.TBSCertificate) { tbs.NotAfter = tbs.NotBefore })
				},
				"certificate of the future": func(a *attempt) {
					a.reply.Cert = s.ca.issue(t, s.request.NodeKey, func(tbs *cert.TBSCertificate) { tbs.NotBefore = tbs.NotAfter })
				},
				"expired CA": func(a *attempt) {
					a.reply, a.key, a.known = expired.reply(t, s.request), expired.key, expired.pem(t)
				},
				"known_ca with several certificates": func(a *attempt) {
					a.known = s.foreign.pem(t) + expired.pem(t) + strings.ReplaceAll(s.foreign.pem(t), "CERTIFICATE", "CERTIFICATE V9") + a.known
				},
			} {
				t.Run(name, func(t *testing.T) {
					a := s.attempt(t)
					change(a)
					o, err := a.open(t)
					if err != nil {
						t.Fatal(err)
					}
					equalReply(t, &o.Reply, a.reply)
					if !o.Known || o.Signer != o.CAs[slices.IndexFunc(o.CAs, func(c cert.Certificate) bool {
						return fingerprint(t, c) == o.Cert.Issuer()
					})] {
						t.Fatal("wrong signer")
					}
				})
			}
		})
	}
}

func TestRoundTrip(t *testing.T) {
	for name, version := range testVersions {
		t.Run(name, func(t *testing.T) {
			ca := newAuthority(t, version, func(tbs *cert.TBSCertificate) {
				tbs.Networks = []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
				tbs.Groups = []string{"phones", "staff", "servers"}
			})
			r, state, err := NewRequest("\u0422\u0435\u043b\u0435\u0444\u043e\u043d 1", "")
			if err != nil {
				t.Fatal(err)
			}
			received, err := ParseRequest(r.Text())
			if err != nil || *received != *r || received.Check() != r.Check() {
				t.Fatalf("%+v, %v", received, err)
			}
			want := ca.reply(t, received, newAuthority(t, cert.Version1, nil), newAuthority(t, cert.Version2, nil))
			text := mustSeal(t, received, want, ca.key)

			// First enrolment, then the same CA as a known one.
			for _, known := range []string{"", ca.pem(t)} {
				o := mustOpen(t, state, text, known)
				equalReply(t, &o.Reply, want)
				if o.Known != (known != "") || fingerprint(t, o.Signer) != fingerprint(t, ca) || CACheck(o.Signer) != CACheck(ca) {
					t.Fatalf("known %v, signer %s", o.Known, o.Signer.Name())
				}
				key, _, curve, err := cert.UnmarshalPrivateKeyFromPEM([]byte(o.NodeKey))
				if err != nil || o.Cert.VerifyPrivateKey(curve, key) != nil {
					t.Fatalf("private key does not fit, %v", err)
				}
			}
		})
	}
}

func TestSizes(t *testing.T) {
	s := newScene(t, cert.Version2)
	p := s.ca.reply(t, s.request)
	p.Config = ""
	empty := len(fromText(t, mustSeal(t, s.request, p, s.ca.key), "bokrep1:"))
	largest := textEncoding.DecodedLen(60000-len("bokrep1:")) - empty

	p.Config = strings.Repeat("#", largest)
	text := mustSeal(t, s.request, p, s.ca.key)
	if len(text) != 60000 {
		t.Errorf("largest reply has %d characters", len(text))
	}
	if o := mustOpen(t, s.state, text, s.ca.pem(t)); o.Config != p.Config {
		t.Error("another configuration")
	}
	p.Config += "#"
	_, err := s.request.Seal(p, s.ca.key)
	wantError(t, err, codeFormat, "the reply is too large")

	// A program that does not know this limit can use the one for the text.
	a := s.attempt(t)
	a.reply = p
	if _, err := a.open(t); err != nil {
		t.Error(err)
	}
	for _, c := range []struct {
		length int
		text   string
	}{{65536, ""}, {65537, "longer than 64 KiB"}} {
		text := text + strings.Repeat("\n", c.length-len(text))
		if _, err := Open(s.state, text, s.ca.pem(t)); fmt.Sprint(err) != c.text && (c.text != "" || err != nil) {
			t.Errorf("%d bytes: %v", c.length, err)
		}
	}
}
