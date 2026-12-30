package enroll

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"strings"
	"unicode"

	"github.com/slackhq/nebula/cert"
)

const (
	requestCheckSalt = "bok enroll request check 1"
	caCheckSalt      = "bok enroll ca check 1"

	// The iterations make the search for a key with a similar code expensive. People tend
	// to compare the first and the last group only.
	checkIterations = 65536
	checkBytes      = 10
	checkChars      = 16
)

// Crockford's alphabet has no I, L, O and U. The first two and O are easily confused with
// digits when they are read out or typed.
var checkEncoding = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// CACheck returns the code of a CA certificate, which the user of a phone compares with
// the administrator at the first enrolment. It is empty if the certificate has no
// fingerprint, and SameCheck never accepts an empty code.
func CACheck(ca cert.Certificate) string {
	if ca == nil {
		return ""
	}
	// The fingerprint and not the transmitted bytes: Nebula ignores bytes behind the
	// fields of a certificate, so that an attacker could vary them without effort.
	text, err := ca.Fingerprint()
	if err != nil {
		return ""
	}
	fingerprint, err := hex.DecodeString(text)
	if err != nil {
		return ""
	}
	return checkCode(fingerprint, caCheckSalt)
}

// SameCheck compares a code with the one that somebody has typed. It tolerates lower case,
// other groups, and letters that look like digits.
func SameCheck(code, typed string) bool {
	code = normalCheck(code)
	return len(code) == checkChars && normalCheck(typed) == code
}

func checkCode(value []byte, salt string) string {
	sum, err := pbkdf2.Key(sha256.New, string(value), []byte(salt), checkIterations, checkBytes)
	if err != nil {
		// Only possible if the Go runtime refuses the parameters, for example in FIPS
		// mode. SameCheck does not accept the empty code.
		return ""
	}
	return groups(sum)
}

func normalCheck(code string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || unicode.IsSpace(r) {
			return -1
		}
		switch r = unicode.ToUpper(r); r {
		case 'O':
			return '0'
		case 'I', 'L':
			return '1'
		}
		return r
	}, code)
}

// groups writes 10 bytes like a code.
func groups(b []byte) string {
	text := checkEncoding.EncodeToString(b)
	return strings.Join([]string{text[:4], text[4:8], text[8:12], text[12:]}, "-")
}
