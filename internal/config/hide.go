package config

import (
	"bytes"
	"regexp"
	"unicode"
)

// privateKey matches a PEM block whose label ends in "PRIVATE KEY", with real or escaped
// line breaks. Without its last line, the block reaches to the end of the text. The dashes
// of the first line may be missing.
var privateKey = regexp.MustCompile(`(?s)-*BEGIN [A-Za-z0-9 ]*PRIVATE KEY.*?(-----END [A-Za-z0-9 ]*PRIVATE KEY-----|\z)`)

// keyText matches a network key or its beginning. The decoder turns "bok1: KEY" into a
// mapping, and a log line contains its quotes in escaped form. A key that was hidden before
// stays as it is.
var keyText = regexp.MustCompile(`bok1[\\"' ]*:[\\"' ]*(\(hidden\)|[A-Za-z0-9+/=_-]*)`)

// bareKey matches a key without its prefix, which appears where Nebula has split the text
// at the colon. The first two alternatives match texts that can contain the same form but
// are needed: complete PEM blocks, and the public keys of SSH, which all begin with AAAA.
var bareKey = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+-----[A-Za-z0-9+/=\\\s]*-----END [A-Z0-9 ]+-----` +
	`|AAAA[A-Za-z0-9+/]{60,}=*` +
	`|[A-Za-z0-9+/]{43}=`)

// A new expression also needs a text in mayContainKey.

// HideKeys replaces private keys in PEM form and everything that looks like a network key
// or, behind the prefix, like a part of one. The YAML decoder and Nebula quote the
// configuration in their messages, and Nebula prints all of it in test mode.
func HideKeys(text []byte) []byte {
	// First, because a damaged block of another kind could hide the beginning of a
	// private key.
	text = privateKey.ReplaceAllLiteral(text, []byte("(private key hidden)"))
	text = keyText.ReplaceAllLiteral(text, []byte("bok1:(hidden)"))
	return bareKey.ReplaceAllFunc(text, func(match []byte) []byte {
		if len(match) != 44 {
			return match
		}
		return []byte("(hidden)")
	})
}

// Clean makes text safe for logs and terminals. It hides secrets, and shows control
// characters other than newline and tab, and bytes that are not UTF-8, as U+FFFD. With
// control characters, a compromised node could attack the terminal of the administrator.
// Each text must be complete, for example a whole log line.
func Clean(text []byte) []byte {
	return bytes.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return unicode.ReplacementChar
		}
		return r // the replacement character also for bytes that are not UTF-8
	}, HideKeys(text))
}
