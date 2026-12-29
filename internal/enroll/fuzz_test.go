package enroll

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
	"unicode"

	"github.com/slackhq/nebula/cert"
)

func withoutSpace(s string) string {
	return strings.Join(strings.FieldsFunc(s, unicode.IsSpace), "")
}

func FuzzRequest(f *testing.F) {
	r, state := newPhone(f, "")
	f.Add(r.Text())
	f.Add(oneLine(vectorRequest))
	f.Add(state)
	f.Add("bokreq2:")
	f.Add("")
	f.Fuzz(func(t *testing.T, text string) {
		r, err := ParseRequest(text)
		if err != nil {
			checkErrorText(t, err)
			return
		}
		if r.Text() != withoutSpace(text) {
			t.Fatalf("%q is accepted as another form of %q", text, r.Text())
		}
		if !ValidName(r.Name) {
			t.Fatalf("name %q", r.Name)
		}
	})
}

func FuzzReply(f *testing.F) {
	// Not in the target, because a slow target makes the fuzzer stall when it looks for a
	// shorter input.
	own, err := readState(vectorState)
	if err != nil {
		f.Fatal(err)
	}
	known := vectorAuthority(f).pem(f)
	valid := oneLine(vectorReply)
	f.Add(valid)
	f.Add(vectorReply)
	f.Add("bokrep2:")
	f.Add("bokrep1:" + valid[8:90])
	f.Add("")
	f.Fuzz(func(t *testing.T, text string) {
		if _, err := own.open(text, known); err != nil {
			checkErrorText(t, err)
		} else if withoutSpace(text) != valid {
			t.Fatalf("%q accepted", text)
		}
	})
}

func FuzzState(f *testing.F) {
	_, state := newPhone(f, "")
	f.Add(state)
	f.Add(vectorState)
	f.Add("")
	f.Fuzz(func(t *testing.T, text string) {
		s, err := readState(text)
		if err != nil {
			wantError(t, err, codeInternal, "state: damaged")
		} else if s.text() != withoutSpace(text) {
			t.Fatal("not the only form of this state")
		}
	})
}

// FuzzContent covers everything behind the decryption. It must not encrypt, because random
// numbers in the target make the fuzzer stall.
func FuzzContent(f *testing.F) {
	own, err := readState(vectorState)
	if err != nil {
		f.Fatal(err)
	}
	r := own.request
	var known string
	for _, version := range testVersions {
		ca, other := newAuthority(f, version, nil), newAuthority(f, version, nil)
		f.Add(contentOf(f, r, ca.reply(f, r)))
		f.Add(contentOf(f, r, ca.reply(f, r, other)))
		known += ca.pem(f)
	}
	f.Add(fromHex(f, vectorContent))
	f.Add([]byte{})
	signature := make([]byte, ed25519.SignatureSize)

	f.Fuzz(func(t *testing.T, input []byte) {
		content := bytes.Clone(input)
		hash, p, err := readContent(content)
		if err != nil {
			checkErrorText(t, err)
			return
		}
		again, err := writeContent(hash, p)
		if err != nil || !bytes.Equal(again, input) || !bytes.Equal(content, input) {
			t.Fatalf("not the only form of this content, %v", err)
		}

		// Also behind the comparison of the hash.
		copy(content, r.hash[:])
		plaintext := append(content, signature...)
		for _, known := range []string{"", known} {
			if _, err := own.openPlaintext(plaintext, known); err == nil {
				t.Fatal("accepted without a signature")
			} else {
				checkErrorText(t, err)
			}
		}
		// And behind that of the signature.
		if p, pool, _, err := r.checkContent(content); err == nil {
			if err := checkCertificate(pool, p.Cert, r.NodeKey); err != nil {
				checkErrorText(t, err)
			} else if p.Cert.IsCA() || p.Cert.Curve() != cert.Curve_CURVE25519 {
				t.Fatal("wrong certificate accepted")
			}
		}
	})
}
