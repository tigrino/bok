package enroll

import (
	"encoding/base64"
	"strconv"
	"strings"
	"unicode"
)

// FormatVersion is the version of all formats, algorithms and context texts together.
// There is no negotiation: request and reply always have the same version. The labels in
// this package that end with a 1 have to change with it.
const FormatVersion = 1

const (
	// maxText is the limit for each text that is read. All other limits of size follow
	// from it, because nothing is compressed.
	maxText = 64 << 10
	// maxReplyText is the limit for a reply that is created. It leaves room for the line
	// breaks that a mail program may add.
	maxReplyText = 60000

	maxVersionDigits = 9
)

const (
	wordRequest = "bokreq"
	wordReply   = "bokrep"
	wordState   = "bokstate"
	wordInvite  = "bokinv"
)

// Strict refuses non-zero unused bits, so that every binary form has exactly one text.
var textEncoding = base64.RawURLEncoding.Strict()

func encodeText(word string, binary []byte) string {
	return word + strconv.Itoa(FormatVersion) + ":" + textEncoding.EncodeToString(binary)
}

// decodeText reads a text form. foreign is the error for a text of another kind.
func decodeText(word, foreign, text string) ([]byte, error) {
	// Before anything else, so that the work for a hostile text is limited.
	if len(text) > maxText {
		return nil, fail(codeFormat, "longer than 64 KiB")
	}
	// Mail programs and messengers wrap long texts and indent them.
	text = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, text)

	rest, ok := strings.CutPrefix(text, word)
	if !ok {
		return nil, fail(codeFormat, foreign)
	}
	version, data, ok := strings.Cut(rest, ":")
	if !ok || !isVersion(version) {
		return nil, fail(codeFormat, foreign)
	}
	if version != strconv.Itoa(FormatVersion) {
		return nil, fail(codeVersion, "made for another version of Bok")
	}

	binary, err := textEncoding.DecodeString(data)
	if err != nil {
		return nil, fail(codeFormat, "damaged")
	}
	return binary, nil
}

func isVersion(s string) bool {
	if len(s) < 1 || len(s) > maxVersionDigits {
		return false
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
