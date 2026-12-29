package enroll

import (
	"errors"
	"strings"
	"testing"

	"github.com/slackhq/nebula/cert"
)

func TestSameCheck(t *testing.T) {
	const code = "0123-4567-89AB-CD1Z"
	for _, typed := range []string{
		code, "0123456789ABCD1Z", " 0123 4567 89ab cd1z\n", "o123-4567-89ab-cdiz", "O123-4567-89AB-CDLZ",
		"0123-4567-89ab-cdlz", "01-23--4567\u00a089AB-CD1Z-",
	} {
		if !SameCheck(code, typed) || !SameCheck(typed, code) {
			t.Errorf("%q refused", typed)
		}
	}
	for _, typed := range []string{
		"", "-", "0123-4567-89AB-CD1", "123-4567-89AB-CD1Z", "0123-4567-89AB-CD1Z0", "0123-4567-89AB-CD1Y",
		"1123-4567-89AB-CD1Z", "0123-4567-98AB-CD1Z", "0123", "0123-4567-89AB-CD1Z\x00", "0123.4567.89AB.CD1Z",
		code + code,
	} {
		if SameCheck(code, typed) || SameCheck(typed, code) {
			t.Errorf("%q accepted", typed)
		}
	}
	// A code that could not be calculated must not match an empty answer.
	for _, c := range []string{"", " ", "----", "0123"} {
		if SameCheck(c, c) {
			t.Errorf("%q accepted as a code", c)
		}
	}
}

func TestSameCheckEveryCharacter(t *testing.T) {
	const code = "WFQG-WM6W-TZKC-FPQQ"
	for i := range code {
		if code[i] == '-' {
			continue
		}
		if SameCheck(code, code[:i]+"2"+code[i+1:]) {
			t.Errorf("character %d is not compared", i)
		}
	}
}

type noFingerprint struct {
	cert.Certificate
	text string
	err  error
}

func (c noFingerprint) Fingerprint() (string, error) { return c.text, c.err }

func TestCACheckWithoutFingerprint(t *testing.T) {
	for _, c := range []cert.Certificate{nil, noFingerprint{err: errors.New("none")}, noFingerprint{text: "x"}} {
		if got := CACheck(c); got != "" {
			t.Errorf("code %q", got)
		}
	}
}

func TestChecksDiffer(t *testing.T) {
	for name, version := range testVersions {
		t.Run(name, func(t *testing.T) {
			a, b := newAuthority(t, version, nil), newAuthority(t, version, nil)
			// The same key and name with another validity is another CA.
			twin := newAuthority(t, version, func(tbs *cert.TBSCertificate) {
				tbs.NotAfter = tbs.NotAfter.AddDate(1, 0, 0)
			})
			codes := []string{CACheck(a), CACheck(b), CACheck(twin)}
			for i, code := range codes {
				if len(code) != 19 || strings.Count(code, "-") != 3 {
					t.Errorf("code %q", code)
				}
				for _, other := range codes[:i] {
					if SameCheck(code, other) {
						t.Errorf("same code %q", code)
					}
				}
			}
		})
	}
}
