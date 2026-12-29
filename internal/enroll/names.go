package enroll

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxNameChars = 64
	// maxNameBytes is the limit of Nebula for the name in a certificate.
	maxNameBytes = 253
)

// ValidName reports whether a phone may have this name. The name is shown to the
// administrator, who decides by it, and Nebula's firewall rules can refer to it. It must
// therefore contain nothing that is invisible or changes how the text around it looks.
func ValidName(name string) bool {
	if name == "" || len(name) > maxNameBytes || !utf8.ValidString(name) ||
		utf8.RuneCountInString(name) > maxNameChars {
		return false
	}
	for _, r := range name {
		if !visible(r) {
			return false
		}
	}
	first, _ := utf8.DecodeRuneInString(name)
	return !invalidAtStart(first) && !strings.HasSuffix(name, " ")
}

// DisplayName makes a name presentable that did not go through ValidName, such as that of
// a CA. Each character that ValidName would refuse becomes U+FFFD, and the result ends
// after 64 characters.
func DisplayName(name string) string {
	var shown []rune
	// An invalid byte is read as U+FFFD, too.
	for _, r := range name {
		if len(shown) == maxNameChars {
			break
		}
		if !visible(r) {
			r = utf8.RuneError
		}
		shown = append(shown, r)
	}
	if len(shown) == 0 {
		return ""
	}
	if invalidAtStart(shown[0]) {
		shown[0] = utf8.RuneError
	}
	if last := len(shown) - 1; shown[last] == ' ' {
		shown[last] = utf8.RuneError
	}
	return string(shown)
}

// visible reports whether a character is allowed in a name. IsPrint excludes control
// characters, the ones that change the direction of text, and all spaces except U+0020.
func visible(r rune) bool {
	const brailleBlank = '\u2800'
	return unicode.IsPrint(r) && r != brailleBlank &&
		// Letters and marks that are printable by their category, but have no glyph.
		!unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// invalidAtStart: a space is easily overlooked there, and a combining mark would change
// the character in front of the name, such as a quotation mark.
func invalidAtStart(r rune) bool {
	return r == ' ' || unicode.IsMark(r)
}
