package enroll

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
)

// updateTexts are all texts that reading an update may return, with their codes.
var updateTexts = map[string]string{
	"damaged":                                                 CodeDamaged,
	"not signed by a CA of this network":                      CodeOtherCA,
	"content: not encrypted for this node":                    CodeContent,
	"content: does not belong to the header":                  CodeContent,
	"content: damaged":                                        CodeContent,
	"content: CA certificate not usable":                      CodeContent,
	"content: certificate not usable":                         CodeContent,
	"content: network key appears twice":                      CodeContent,
	"content: configuration is not a text":                    CodeContent,
	"content: CA certificate appears twice":                   CodeContent,
	"content: CA of the certificate is missing":               CodeContent,
	"content: certificate is a CA":                            CodeCertificate,
	"content: certificate not issued correctly":               CodeCertificate,
	"content: certificate belongs to another node key":        CodeCertificate,
	"content: certificate has another name or other networks": CodeCertificate,
}

func checkUpdateText(tb testing.TB, err error) {
	tb.Helper()
	e, ok := err.(*Error)
	if !ok || updateTexts[e.Text] != e.Code || e.Code == "" {
		tb.Fatalf("unexpected error %#v", err)
	}
}

func poolWith(tb testing.TB, cas ...authority) *cert.CAPool {
	tb.Helper()
	pool := cert.NewCAPool()
	for _, ca := range cas {
		if err := pool.AddCA(ca.Certificate); err != nil {
			tb.Fatal(err)
		}
	}
	return pool
}

// updated is a node in a network that gets updates.
type updated struct {
	ca      authority
	private *ecdh.PrivateKey
	key     [32]byte
	present cert.Certificate
	reply   *Reply
}

func newUpdated(tb testing.TB, version cert.Version) *updated {
	tb.Helper()
	private, err := ecdh.X25519().NewPrivateKey(fromHex(tb, vectorNodeKey))
	if err != nil {
		tb.Fatal(err)
	}
	n := &updated{ca: newAuthority(tb, version, nil), private: private, key: [32]byte(private.PublicKey().Bytes())}
	n.present = n.ca.issue(tb, n.key, nil)
	n.reply = &Reply{
		Created: time.Unix(1798588800, 0), CAs: []cert.Certificate{n.ca.Certificate}, Cert: n.present,
		NetworkKeys: [][32]byte{{1}, {2}}, Config: testConfig,
	}
	return n
}

func (n *updated) seal(tb testing.TB) []byte {
	tb.Helper()
	data, err := SealUpdate(n.reply, n.present, n.ca.key)
	if err != nil {
		tb.Fatal(err)
	}
	return data
}

// open does all steps of a node.
func (n *updated) open(data []byte, cas *cert.CAPool) (*Opened, error) {
	u, err := ReadUpdate(data)
	if err != nil {
		return nil, err
	}
	if err := u.Verify(cas); err != nil {
		return nil, err
	}
	return u.Open(string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, n.private.Bytes())), n.present)
}

// forge signs any content, as a thief of the CA key or a faulty program could.
func (n *updated) forge(tb testing.TB, header, content []byte) []byte {
	tb.Helper()
	key, err := hpke.DHKEM(ecdh.X25519()).NewPublicKey(n.key[:])
	if err != nil {
		tb.Fatal(err)
	}
	sealed, err := hpke.Seal(key, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), append([]byte(updateLabel), header...), content)
	if err != nil {
		tb.Fatal(err)
	}
	data := slices.Concat(header, sealed)
	signature, err := n.ca.key.Sign(nil, data, &ed25519.Options{Context: updateLabel})
	if err != nil {
		tb.Fatal(err)
	}
	return append(data, signature...)
}

func TestUpdate(t *testing.T) {
	for name, version := range testVersions {
		n := newUpdated(t, version)
		// Other groups, another end and an earlier one are allowed.
		n.reply.Cert = n.ca.issue(t, n.key, func(tbs *cert.TBSCertificate) {
			tbs.Groups = []string{"guests"}
			tbs.NotAfter = tbs.NotBefore.Add(time.Hour)
		})
		got, err := n.open(n.seal(t), poolWith(t, n.ca))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.Config != testConfig || !slices.Equal(got.NetworkKeys, n.reply.NetworkKeys) || !got.Created.Equal(n.reply.Created) ||
			fingerprint(t, got.Cert) != fingerprint(t, n.reply.Cert) {
			t.Errorf("%s: another content", name)
		}
	}
}

// TestUpdateDamaged changes and shortens a package everywhere.
func TestUpdateDamaged(t *testing.T) {
	n := newUpdated(t, cert.Version2)
	data := n.seal(t)
	cas := poolWith(t, n.ca)
	for i := range data {
		changed := bytes.Clone(data)
		changed[i] ^= 0x40
		want := CodeDamaged
		if i >= 44 && i < UpdateHeaderLen {
			want = CodeOtherCA
		}
		if _, err := n.open(changed, cas); err == nil || err.(*Error).Code != want {
			t.Fatalf("byte %d: %v", i, err)
		}
		if _, err := n.open(data[:i], cas); err == nil || err.(*Error).Code != CodeDamaged {
			t.Fatalf("length %d: %v", i, err)
		}
	}
	for _, longer := range [][]byte{append(bytes.Clone(data), 0), make([]byte, MaxUpdate+1)} {
		if _, err := n.open(longer, cas); err == nil || err.(*Error).Code != CodeDamaged {
			t.Errorf("%d bytes: %v", len(longer), err)
		}
	}
	if _, err := ReadUpdate(append(bytes.Clone(data), make([]byte, MaxUpdate-len(data))...)); err != nil {
		t.Errorf("the greatest length: %v", err)
	}
}

func TestUpdateSigner(t *testing.T) {
	n := newUpdated(t, cert.Version2)
	data := n.seal(t)
	foreign := newAuthority(t, cert.Version2, nil)
	if _, err := n.open(data, poolWith(t, foreign)); err == nil || err.(*Error).Code != CodeOtherCA {
		t.Errorf("foreign CA: %v", err)
	}
	if _, err := n.open(data, cert.NewCAPool()); err == nil || err.(*Error).Code != CodeOtherCA {
		t.Errorf("no CA: %v", err)
	}
	// An expired CA counts, because the validity is judged elsewhere.
	old := newAuthority(t, cert.Version2, func(tbs *cert.TBSCertificate) {
		tbs.NotBefore, tbs.NotAfter = time.Unix(1700000000, 0), time.Unix(1700001000, 0)
	})
	n.ca, n.present = old, old.issue(t, n.key, nil)
	n.reply.CAs, n.reply.Cert = []cert.Certificate{old.Certificate}, n.present
	pool := cert.NewCAPool()
	pool.AddCA(old.Certificate)
	if _, err := n.open(n.seal(t), pool); err != nil {
		t.Errorf("expired CA: %v", err)
	}
}

// TestUpdateContent signs what SealUpdate refuses.
func TestUpdateContent(t *testing.T) {
	other, next := newAuthority(t, cert.Version2, nil), newAuthority(t, cert.Version2, nil)
	otherKey, _ := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{7}, 32))
	for name, c := range map[string]struct {
		change func(n *updated)
		code   string
	}{
		"nothing":           {func(n *updated) {}, ""},
		"two CAs":           {func(n *updated) { n.reply.CAs = append(n.reply.CAs, next.Certificate) }, ""},
		"another time":      {func(n *updated) { n.reply.Created = n.reply.Created.Add(time.Second) }, CodeContent},
		"signer is missing": {func(n *updated) { n.reply.CAs = []cert.Certificate{other.Certificate} }, CodeContent},
		"signer not issuer": {func(n *updated) {
			n.reply.CAs = append(n.reply.CAs, other.Certificate)
			n.reply.Cert = other.issue(t, n.key, nil)
		}, CodeContent},
		"CA twice":          {func(n *updated) { n.reply.CAs = append(n.reply.CAs, n.ca.Certificate) }, CodeContent},
		"network key twice": {func(n *updated) { n.reply.NetworkKeys = [][32]byte{{1}, {1}} }, CodeContent},
		"NUL":               {func(n *updated) { n.reply.Config = "a\x00" }, CodeContent},
		"certificate of CA": {func(n *updated) { n.reply.Cert = n.ca.Certificate }, CodeContent},
		"another node key":  {func(n *updated) { n.reply.Cert = n.ca.issue(t, [32]byte(otherKey.PublicKey().Bytes()), nil) }, CodeCertificate},
		"another name": {func(n *updated) {
			n.reply.Cert = n.ca.issue(t, n.key, func(tbs *cert.TBSCertificate) { tbs.Name = "nas" })
		}, CodeCertificate},
		"another network": {func(n *updated) {
			n.reply.Cert = n.ca.issue(t, n.key, func(tbs *cert.TBSCertificate) { tbs.Networks[0] = netip.MustParsePrefix("10.20.30.8/24") })
		}, CodeCertificate},
		"another length": {func(n *updated) {
			n.reply.Cert = n.ca.issue(t, n.key, func(tbs *cert.TBSCertificate) { tbs.Networks[0] = netip.MustParsePrefix("10.20.30.7/16") })
		}, CodeCertificate},
		"an unsafe network": {func(n *updated) {
			n.reply.Cert = n.ca.issue(t, n.key, func(tbs *cert.TBSCertificate) {
				tbs.UnsafeNetworks = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
			})
		}, CodeCertificate},
		"one network more": {func(n *updated) {
			n.reply.Cert = n.ca.issue(t, n.key, func(tbs *cert.TBSCertificate) {
				tbs.Networks = append(tbs.Networks, netip.MustParsePrefix("2001:db8::7/64"))
			})
		}, CodeCertificate},
		"empty settings": {func(n *updated) { n.reply.Config = "" }, ""}, // refused by the library
	} {
		n := newUpdated(t, cert.Version2)
		signer := n.ca.Certificate
		header, err := newUpdateHeader(n.reply, signer)
		if err != nil {
			t.Fatal(err)
		}
		c.change(n)
		content, err := writeContent(n.key, n.reply)
		if err != nil {
			t.Fatal(err)
		}
		_, err = n.open(n.forge(t, header, content), poolWith(t, n.ca, other))
		if c.code == "" && err != nil || c.code != "" && (err == nil || err.(*Error).Code != c.code) {
			t.Errorf("%s: %v, want %q", name, err, c.code)
		}
		if err != nil {
			checkUpdateText(t, err)
		}
		if _, err := SealUpdate(n.reply, n.present, n.ca.key); (err == nil) != (c.code == "" || name == "another time") {
			t.Errorf("%s: SealUpdate: %v", name, err)
		}
	}
}

// TestUpdateMoved: the content of a package under the header of another one, and with another receiver.
func TestUpdateMoved(t *testing.T) {
	n := newUpdated(t, cert.Version2)
	first := n.seal(t)
	n.reply.Created = n.reply.Created.Add(time.Hour)
	header := n.seal(t)[:UpdateHeaderLen]
	moved := slices.Concat(header, first[UpdateHeaderLen:len(first)-ed25519.SignatureSize])
	signature, _ := n.ca.key.Sign(nil, moved, &ed25519.Options{Context: updateLabel})
	if _, err := n.open(append(moved, signature...), poolWith(t, n.ca)); err == nil || err.(*Error).Code != CodeContent {
		t.Errorf("under another header: %v", err)
	}
	u, err := ReadUpdate(first)
	if err != nil {
		t.Fatal(err)
	}
	foreign := string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, bytes.Repeat([]byte{7}, 32)))
	if _, err := u.Open(foreign, n.present); err == nil || err.(*Error).Code != CodeContent {
		t.Errorf("another private key: %v", err)
	}
	if _, err := u.Open("x", n.present); err == nil || err.(*Error).Code != codeKey {
		t.Errorf("no private key: %v", err)
	}
}

// TestUpdateOtherFormats: a signature of one format is never valid as that of another.
func TestUpdateOtherFormats(t *testing.T) {
	n := newUpdated(t, cert.Version2)
	header, _ := newUpdateHeader(n.reply, n.ca.Certificate)
	content, _ := writeContent(n.key, n.reply)
	for _, label := range []string{replyLabel, inviteLabel} {
		data := n.forge(t, header, content)
		data = data[:len(data)-ed25519.SignatureSize]
		signature, _ := n.ca.key.Sign(nil, data, &ed25519.Options{Context: label})
		if _, err := n.open(append(data, signature...), poolWith(t, n.ca)); err == nil || err.(*Error).Code != CodeDamaged {
			t.Errorf("%s: %v", label, err)
		}
	}
	data := n.forge(t, header, content)
	data = append(data[:len(data)-ed25519.SignatureSize], ed25519.Sign(n.ca.key, data[:len(data)-ed25519.SignatureSize])...)
	if _, err := n.open(data, poolWith(t, n.ca)); err == nil {
		t.Error("a plain signature is accepted")
	}
}

func TestSealUpdate(t *testing.T) {
	n := newUpdated(t, cert.Version2)
	foreign := newAuthority(t, cert.Version2, nil)
	if _, err := SealUpdate(n.reply, n.present, foreign.key); err == nil {
		t.Error("signed with a foreign key")
	}
	n.reply.Config = strings.Repeat("#", MaxUpdate)
	if _, err := SealUpdate(n.reply, n.present, n.ca.key); err == nil || err.Error() != "the package is too large" {
		t.Errorf("too large: %v", err)
	}
	n.reply.Config = testConfig
	n.reply.Created = time.Unix(1<<32, 0)
	if _, err := SealUpdate(n.reply, n.present, n.ca.key); err == nil {
		t.Error("a time that does not fit")
	}
	// Two packages with the same content differ, but not their digests.
	n = newUpdated(t, cert.Version2)
	if bytes.Equal(n.seal(t), n.seal(t)) {
		t.Error("the encryption is not random")
	}
	before, _ := UpdateDigest(n.reply)
	n.reply.NetworkKeys[1][31]++
	if after, _ := UpdateDigest(n.reply); after == before {
		t.Error("the digest does not cover the network keys")
	}
}

func FuzzReadUpdate(f *testing.F) {
	valid := fromHex(f, vectorUpdateOne)
	cas := poolWith(f, vectorAuthority(f))
	present := vectorReplyContent(f).Cert
	node := vectorNodePEM(f)
	f.Add(valid)
	f.Add(fromHex(f, vectorUpdateTwo))
	f.Add(valid[:UpdateHeaderLen])
	f.Add([]byte(updateMagic))
	f.Fuzz(func(t *testing.T, data []byte) {
		u, err := ReadUpdate(data)
		if err != nil {
			checkUpdateText(t, err)
			return
		}
		if err := u.Verify(cas); err != nil {
			checkUpdateText(t, err)
			return
		}
		if _, err := u.Open(node, present); err != nil {
			t.Fatalf("signed, but %v", err)
		}
	})
}

// FuzzUpdateContent leaves out signature and encryption, which stop everything else.
func FuzzUpdateContent(f *testing.F) {
	h, err := ReadUpdateHeader(fromHex(f, vectorUpdateTwo))
	if err != nil {
		f.Fatal(err)
	}
	present := vectorReplyContent(f).Cert
	valid := fromHex(f, vectorUpdateContent)
	f.Add(valid)
	f.Add(valid[:100])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, content []byte) {
		p, _, err := h.checkContent(content, present)
		if err != nil {
			checkUpdateText(t, err)
			return
		}
		again, err := updateContent(p)
		if err != nil || !bytes.Equal(again, content) {
			t.Fatalf("%x is accepted as another form of %x", content, again)
		}
	})
}
