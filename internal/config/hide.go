package config

import "regexp"

// keyText matches a network key or its beginning. The decoder turns "bok1: KEY" into a
// mapping, and a log line contains its quotes in escaped form.
var keyText = regexp.MustCompile(`bok1[\\"' ]*:[\\"' ]*[A-Za-z0-9+/=_-]*`)

// HideKeys replaces everything in text that looks like a network key or a part of one.
// The YAML decoder quotes parts of the file in its errors, and somebody may have put the
// key there by mistake.
func HideKeys(text []byte) []byte {
	return keyText.ReplaceAllLiteral(text, []byte("bok1:(hidden)"))
}
