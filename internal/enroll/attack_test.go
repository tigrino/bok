package enroll

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/slackhq/nebula/cert"
)

func forVersions(t *testing.T, f func(t *testing.T, version cert.Version)) {
	for name, version := range testVersions {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f(t, version)
		})
	}
}

// distribute calls f for each number below n on all processors, because the race detector
// makes the cryptography slow.
func distribute(n int, f func(i int)) {
	var next atomic.Int64
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			for i := int(next.Add(1)) - 1; i < n; i = int(next.Add(1)) - 1 {
				f(i)
			}
		})
	}
	wg.Wait()
}

// An attacker with a CA of the same name replaces the reply.
func TestForeignCA(t *testing.T) {
	forVersions(t, func(t *testing.T, version cert.Version) {
		s := newScene(t, version)
		own, foreign := s.ca.pem(t), mustSeal(t, s.request, s.foreign.reply(t, s.request), s.foreign.key)
		_, err := Open(s.state, foreign, own)
		wantError(t, err, codeOtherCA, "not signed by a CA of this network")

		// The real CA in the list does not help.
		mixed := mustSeal(t, s.request, s.foreign.reply(t, s.request, s.ca), s.foreign.key)
		_, err = Open(s.state, mixed, own)
		wantError(t, err, codeOtherCA, "not signed by a CA of this network")
	})
}

// Another certificate with the name and the key of the CA is a different CA.
func TestTwinOfCA(t *testing.T) {
	forVersions(t, func(t *testing.T, version cert.Version) {
		s := newScene(t, version)
		tbs := &cert.TBSCertificate{
			Version: version, Name: s.ca.Name(), IsCA: true, PublicKey: s.ca.PublicKey(),
			NotBefore: s.ca.NotBefore(), NotAfter: s.ca.NotAfter().AddDate(1, 0, 0),
		}
		c, err := tbs.Sign(nil, cert.Curve_CURVE25519, s.ca.key)
		if err != nil {
			t.Fatal(err)
		}
		twin := authority{c, s.ca.key}
		text := mustSeal(t, s.request, twin.reply(t, s.request), twin.key)
		_, err = Open(s.state, text, s.ca.pem(t))
		wantError(t, err, codeOtherCA, "not signed by a CA of this network")
	})
}

// At the first enrolment, only the comparison of the code protects.
func TestFirstEnrolment(t *testing.T) {
	forVersions(t, func(t *testing.T, version cert.Version) {
		ca, foreign := newAuthority(t, version, nil), newAuthority(t, version, nil)
		r, state := newPhone(t, "")
		o := mustOpen(t, state, mustSeal(t, r, foreign.reply(t, r, ca), foreign.key), "")
		if o.Known || SameCheck(CACheck(ca), CACheck(o.Signer)) || !SameCheck(CACheck(foreign), CACheck(o.Signer)) {
			t.Fatal("the foreign CA is not recognised")
		}
	})
}

func TestExchangedReplies(t *testing.T) {
	forVersions(t, func(t *testing.T, version cert.Version) {
		ca := newAuthority(t, version, nil)
		a, stateA := newPhone(t, "")
		first := mustOpen(t, stateA, mustSeal(t, a, ca.reply(t, a), ca.key), "")
		// The next request of the same phone with the same node key.
		b, stateB := newPhone(t, first.NodeKey)
		replyA, replyB := mustSeal(t, a, ca.reply(t, a), ca.key), mustSeal(t, b, ca.reply(t, b), ca.key)

		for _, c := range [][2]string{{stateA, replyB}, {stateB, replyA}} {
			_, err := Open(c[0], c[1], ca.pem(t))
			wantError(t, err, codeOtherDevice, "made for another request")
		}

		// With the identifier of the other request, the encryption does not fit.
		raw := fromText(t, replyA, "bokrep1:")
		copy(raw, b.hash[:identifierLen])
		_, err := Open(stateB, encodeText(wordReply, raw), ca.pem(t))
		wantError(t, err, codeFormat, "damaged")

		// The recipient decrypts the reply and encrypts it for the other phone.
		own, err := readState(stateA)
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := own.decrypt(fromText(t, replyA, "bokrep1:")[identifierLen:])
		if err != nil {
			t.Fatal(err)
		}
		forwarded, err := b.encrypt(plaintext)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Open(stateB, forwarded, ca.pem(t))
		wantError(t, err, codeOtherDevice, "made for another request")

		// With the right hash, the signature does not fit.
		copy(plaintext, b.hash[:])
		if forwarded, err = b.encrypt(plaintext); err != nil {
			t.Fatal(err)
		}
		_, err = Open(stateB, forwarded, ca.pem(t))
		wantError(t, err, codeOtherCA, "not signed by a CA of this network")
	})
}

func TestChangedReply(t *testing.T) {
	forVersions(t, func(t *testing.T, version cert.Version) {
		ca := newAuthority(t, version, nil)
		r, state := newPhone(t, "")
		text, known := mustSeal(t, r, ca.reply(t, r), ca.key), ca.pem(t)
		own, err := readState(state)
		if err != nil {
			t.Fatal(err)
		}
		refused := func(what string, place int, err error) {
			var e *Error
			if !errors.As(err, &e) || errorTexts[e.Text] != e.Code {
				t.Errorf("%s %d: accepted or an unexpected error, %v", what, place, err)
			}
		}
		outside := func(what string, place int, text string) {
			_, err := own.open(text, known)
			refused(what, place, err)
		}
		flip := func(b []byte, bit int) []byte {
			b = slices.Clone(b)
			b[bit/8] ^= 1 << (bit % 8)
			return b
		}

		raw := fromText(t, text, "bokrep1:")
		distribute(8*len(raw), func(i int) { outside("bit", i, encodeText(wordReply, flip(raw, i))) })
		distribute(len(text), func(i int) { outside("characters", i, text[:i]) })

		// Everybody who has the request can encrypt. So change what is inside as well.
		plaintext, err := own.decrypt(raw[identifierLen:])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := own.openPlaintext(plaintext, known); err != nil {
			t.Fatal(err)
		}
		inside := func(what string, place int, plaintext []byte) {
			_, err := own.openPlaintext(plaintext, known)
			refused(what+" inside", place, err)
		}
		distribute(8*len(plaintext), func(i int) { inside("bit", i, flip(plaintext, i)) })
		distribute(len(plaintext), func(i int) {
			inside("bytes", i, plaintext[:i])
			inside("byte removed", i, slices.Delete(slices.Clone(plaintext), i, i+1))
			inside("byte added", i, slices.Insert(slices.Clone(plaintext), i, 0))
		})
	})
}

// Replies and certificates are signed with the same key. No signature may be valid as one
// of the other kind.
func TestSignaturesAreSeparate(t *testing.T) {
	forVersions(t, func(t *testing.T, version cert.Version) {
		ca := newAuthority(t, version, nil)
		r, state := newPhone(t, "")

		// A reply with the signature scheme of certificates.
		content := contentOf(t, r, ca.reply(t, r))
		text, err := r.encrypt(slices.Concat(content, ed25519.Sign(ca.key, content)))
		if err != nil {
			t.Fatal(err)
		}
		_, err = Open(state, text, ca.pem(t))
		wantError(t, err, codeOtherCA, "not signed by a CA of this network")

		// A certificate whose bytes were signed with the scheme of replies.
		tbs := &cert.TBSCertificate{
			Version: version, Name: "admin", PublicKey: r.NodeKey[:],
			Networks:  ca.issue(t, r.NodeKey, nil).Networks(),
			NotBefore: ca.NotBefore(), NotAfter: ca.NotAfter(),
		}
		forged, err := tbs.SignWith(ca.Certificate, cert.Curve_CURVE25519, func(b []byte) ([]byte, error) {
			return ca.key.Sign(nil, b, &ed25519.Options{Context: replyLabel})
		})
		if err != nil {
			t.Fatal(err)
		}
		if forged.CheckSignature(ca.PublicKey()) {
			t.Fatal("Nebula accepts the signature of a reply")
		}
		p := ca.reply(t, r)
		p.Cert = forged
		_, err = r.Seal(p, ca.key)
		wantError(t, err, codeFormat, "content: certificate not issued correctly")
	})
}

// The steps of ARCHITECTURE 7.2.
func TestChangeOfCA(t *testing.T) {
	forVersions(t, func(t *testing.T, version cert.Version) {
		before, after := newAuthority(t, version, nil), newAuthority(t, cert.Version2, nil)
		stored := before.pem(t)
		// Returns the CAs that the phone stores, like the app does.
		renew := func(signer authority, others ...authority) error {
			r, state := newPhone(t, "")
			o, err := Open(state, mustSeal(t, r, signer.reply(t, r, others...), signer.key), stored)
			if err != nil {
				return err
			}
			if !o.Known {
				t.Fatal("signer not known")
			}
			var text bytes.Buffer
			for _, c := range o.CAs {
				text.WriteString(authority{Certificate: c}.pem(t))
			}
			stored = text.String()
			return nil
		}

		wantError(t, renew(after, before), codeOtherCA, "not signed by a CA of this network")
		for i, step := range []func() error{
			func() error { return renew(before, after) },
			func() error { return renew(after, before) },
			func() error { return renew(after) },
		} {
			if err := step(); err != nil {
				t.Fatalf("step %d: %v", i+1, err)
			}
		}
		wantError(t, renew(before), codeOtherCA, "not signed by a CA of this network")
	})
}

func TestConcurrentUse(t *testing.T) {
	forVersions(t, func(t *testing.T, version cert.Version) {
		ca := newAuthority(t, version, nil)
		r, state := newPhone(t, "")
		p, known := ca.reply(t, r), ca.pem(t)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				for range 4 {
					text, err := r.Seal(p, ca.key)
					if err != nil {
						t.Error(err)
						return
					}
					o, err := Open(state, text, known)
					if err != nil || CACheck(o.Signer) != CACheck(ca) || r.Check() == "" {
						t.Error("wrong result", err)
					}
					if _, _, err := NewRequest("phone", o.NodeKey); err != nil {
						t.Error(err)
					}
				}
			})
		}
		wg.Wait()
	})
}
