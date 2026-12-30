package enroll

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/tigrino/bok/internal/codec"
)

// The vectors come from section 13.10 of doc/DESIGN.md. They were computed with a program
// that shares no code with this package.
const (
	vectorNodeKey       = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	vectorEncryptionKey = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
	vectorCASeed        = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
	vectorNetworkKey    = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
	vectorRequest       = `
		bokreq1:j0DFrbaPJWJK5bIU6nZ6bslNgp09e14a0bpvPiE4KF81gHLWNliA0a7qMprfkSE4OFHtIaKOO3XpZdDS
		zRZiVAVwaG9uZQ`
	vectorHash         = "3b0e567f6f29bedc806ccb6be9a26c96ee35ffa6822987baa42392d35f10106c"
	vectorRequestCheck = "WFQG-WM6W-TZKC-FPQQ"
	vectorState        = `
		bokstate1:AAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3OD
		k6Ozw9Pj8FcGhvbmU`
	vectorCA = `
		308182a01c800b6578616d706c652d6e65748401ff85046955b90086047c245f0082202543b92ff109551147
		6adc8369db6ddc933665a11978dda1404ee1066ca9559d8340a62f60624c87ea5340a03a817ada5dc9b83dc4
		1ac21cce9b182e1f49760eaa03205d7c323f489ab1322db063d06788c6277cd1c5397eb74ecbd4588e6adbe8
		04`
	vectorCAFingerprint = "8d707494dcbe65c4b2534df3fbc4158c91d38611b58038021d1bd8a7c03a835d"
	vectorCACheck       = "7W2T-K3N7-R1QP-EB95"
	vectorCert          = `
		3081aea048800570686f6e65a10704050a141e0718a3080c0670686f6e657385046955b90086047c245eff87
		208d707494dcbe65c4b2534df3fbc4158c91d38611b58038021d1bd8a7c03a835d82208f40c5adb68f25624a
		e5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f8340eab07a3c6d66d60dcbb9ffe97e2efd2d92f914
		50cae0801864f652cf031dc30aa1b2eada44cd16d7f984dc15aa167bab688ee6014932d1a3a13ee61c671e05
		01`
	vectorContent = `
		3b0e567f6f29bedc806ccb6be9a26c96ee35ffa6822987baa42392d35f10106c6b34498001020085308182a0
		1c800b6578616d706c652d6e65748401ff85046955b90086047c245f0082202543b92ff1095511476adc8369
		db6ddc933665a11978dda1404ee1066ca9559d8340a62f60624c87ea5340a03a817ada5dc9b83dc41ac21cce
		9b182e1f49760eaa03205d7c323f489ab1322db063d06788c6277cd1c5397eb74ecbd4588e6adbe8040200b1
		3081aea048800570686f6e65a10704050a141e0718a3080c0670686f6e657385046955b90086047c245eff87
		208d707494dcbe65c4b2534df3fbc4158c91d38611b58038021d1bd8a7c03a835d82208f40c5adb68f25624a
		e5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f8340eab07a3c6d66d60dcbb9ffe97e2efd2d92f914
		50cae0801864f652cf031dc30aa1b2eada44cd16d7f984dc15aa167bab688ee6014932d1a3a13ee61c671e05
		0101808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f626f6b3a207b7d0a`
	vectorSignature = `
		1fa19091965f52eeefa8718b2723f1e6a9729fa71513070c5e35aa1b37c75ccac735a67d3559126ab95ac014
		503edf0a84a4722e6835a0439aeded12dfe8b202`
	vectorReply = `
		bokrep1:Ow5Wf28pvtxnXdV07XeJMQs9LnaB83kLRmx3OxUh_s82V3lYNx6lLzWJkZPzh5TvBOuUk8BAUZTPeSUz
		dqVf7pjG9suVC-fwWCNx_r52S_unDtzbmbVoHfaTklXcnZW6IIjqQFtT4HOyuV-HkAXiwKQoSVfqp3JYpknv9H3N
		dvGVH8A0u2pIuGW6MC086oeh8wO635O32iQSUzfXz2Y44F7MCAuF7cg_O-rRdjIYpmclpCoP0dyqLMJ73H3UAgE1
		C1JyOrINpccj_KZA6cbEkBhJVdw9hnx0CKd72iG3G9wpHAp4Jckw-RPekF1PuUIepiB3ku5QzSrkVr9wNdqcp3Eo
		rCtJCzM4cpFbnMXp6eK66T7hHFBpJ9P1Z-pCZ_7h9JXD7eHT09PAmIhP_a1DJ9vZ8dGazLkrc3gz78ArdxLE9HwG
		_6YY81ogJP6ZzPuqKZtzJVDBCwoZvmqBt1ZzzETwMMAjCOJBAmAk4fJHc0wRskJ6j-3GbB_f2Qd2m7YGy3GYr5sJ
		b45BGVy2fjvmZg7zFhuTFwTeT3MXl8-mgBdVv-9xE3bzu90ZCENSBf5uMFzbFKs5PbNZNfSU2l9zjTYeAxyJ9luD
		6QdrrZalbaWS2898VvxLIDJ_jKyySFSXULVBlKQOwuqwByU7xpxMq6UxPMPzaUTQt-5AOlmTS2eZoQ`

	vectorName    = "phone"
	vectorConfig  = "bok: {}\n"
	vectorCreated = 1798588800
)

func oneLine(text string) string {
	return strings.Join(strings.Fields(text), "")
}

func vectorAuthority(tb testing.TB) authority {
	tb.Helper()
	c := parseCertificate(cert.Version2, fromHex(tb, vectorCA))
	if c == nil {
		tb.Fatal("CA certificate refused")
	}
	return authority{c, ed25519.NewKeyFromSeed(fromHex(tb, vectorCASeed))}
}

func vectorReplyContent(tb testing.TB) *Reply {
	tb.Helper()
	c := parseCertificate(cert.Version2, fromHex(tb, vectorCert))
	if c == nil {
		tb.Fatal("certificate refused")
	}
	return &Reply{
		Created:     time.Unix(vectorCreated, 0).UTC(),
		CAs:         []cert.Certificate{vectorAuthority(tb).Certificate},
		Cert:        c,
		NetworkKeys: [][codec.KeyLen]byte{[codec.KeyLen]byte(fromHex(tb, vectorNetworkKey))},
		Config:      vectorConfig,
	}
}

func TestVectorRequest(t *testing.T) {
	r, err := ParseRequest(vectorRequest)
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != vectorName || r.Text() != oneLine(vectorRequest) || r.Check() != vectorRequestCheck ||
		hex.EncodeToString(r.hash[:]) != vectorHash {
		t.Fatalf("%+v, code %s", r, r.Check())
	}

	s, err := newState(false, fromHex(t, vectorNodeKey), fromHex(t, vectorEncryptionKey), vectorName)
	if err != nil {
		t.Fatal(err)
	}
	if s.text() != oneLine(vectorState) || *s.request != *r {
		t.Fatalf("state %s, request %+v", s.text(), s.request)
	}
}

func TestVectorCA(t *testing.T) {
	ca := vectorAuthority(t)
	if got := fingerprint(t, ca); got != vectorCAFingerprint {
		t.Fatal(got)
	}
	if got := CACheck(ca); got != vectorCACheck {
		t.Fatal(got)
	}
}

func TestVectorContent(t *testing.T) {
	want := fromHex(t, vectorContent)
	content, err := writeContent([32]byte(fromHex(t, vectorHash)), vectorReplyContent(t))
	if err != nil || !bytes.Equal(content, want) {
		t.Fatalf("%x, %v", content, err)
	}
	signature, err := vectorAuthority(t).key.Sign(nil, content, &ed25519.Options{Context: replyLabel})
	if err != nil || !bytes.Equal(signature, fromHex(t, vectorSignature)) {
		t.Fatalf("%x, %v", signature, err)
	}
}

func TestVectorReply(t *testing.T) {
	ca := vectorAuthority(t)
	for _, known := range []string{"", ca.pem(t)} {
		o, err := Open(vectorState, vectorReply, known)
		if err != nil {
			t.Fatal(err)
		}
		equalReply(t, &o.Reply, vectorReplyContent(t))
		if o.Known != (known != "") || CACheck(o.Signer) != vectorCACheck {
			t.Fatalf("known %v, code %s", o.Known, CACheck(o.Signer))
		}
		key := pem.EncodeToMemory(&pem.Block{Type: "NEBULA X25519 PRIVATE KEY", Bytes: fromHex(t, vectorNodeKey)})
		if o.NodeKey != string(key) {
			t.Fatal("another node key")
		}
	}

	// The reply cannot be reproduced, because crypto/hpke chooses the ephemeral key.
	r, err := ParseRequest(vectorRequest)
	if err != nil {
		t.Fatal(err)
	}
	text := mustSeal(t, r, vectorReplyContent(t), ca.key)
	if len(text) != len(oneLine(vectorReply)) {
		t.Fatalf("%d characters", len(text))
	}
	equalReply(t, &mustOpen(t, vectorState, text, "").Reply, vectorReplyContent(t))
}
