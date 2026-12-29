package config

import "regexp"

// keyText matches a network key or its beginning. The decoder turns "bok1: KEY" into a
// mapping, and a log line contains its quotes in escaped form.
var keyText = regexp.MustCompile(`bok1[\\"' ]*:[\\"' ]*[A-Za-z0-9+/=_-]*`)

// bareKey matches a key without its prefix, which appears where Nebula has split the text
// at the colon. The first two alternatives match texts that can contain the same form but
// are needed: PEM blocks, and the public keys of SSH, which all begin with AAAA.
var bareKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----` +
	`|AAAA[A-Za-z0-9+/]{60,}=*` +
	`|[A-Za-z0-9+/]{43}=`)

// HideKeys replaces everything in text that looks like a network key or, behind the
// prefix, like a part of one. The YAML decoder and Nebula quote the configuration in their
// messages, and somebody may have put the key there by mistake.
func HideKeys(text []byte) []byte {
	text = keyText.ReplaceAllLiteral(text, []byte("bok1:(hidden)"))
	return bareKey.ReplaceAllFunc(text, func(match []byte) []byte {
		if len(match) != 44 {
			return match
		}
		return []byte("(hidden)")
	})
}
