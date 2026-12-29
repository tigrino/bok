//go:build linux

package libbok

import (
	"unicode/utf8"

	bokconfig "github.com/tigrino/bok/internal/config"
)

const (
	maxResult = 4 << 10  // of a text in a result
	maxFilter = 64 << 10 // the filter for secrets is slow
	cutMark   = " [...]"

	// longestKey is more than the length of a key without its prefix. If the text is cut off
	// inside of a key, the filter does not recognise the rest. It recognises the beginning of
	// everything longer.
	longestKey = 48
)

// clean makes a text safe that contains parts of a configuration, a certificate or an error
// of somebody else, and limits its length.
func clean(text string) string {
	cleaned := cleanBytes([]byte(text), maxFilter)
	if len(cleaned) > maxResult {
		cleaned = append(cutAt(cleaned, maxResult-len(cutMark)), cutMark...)
	}
	return string(cleaned)
}

// cleanBytes reads at most limit bytes of the text.
func cleanBytes(text []byte, limit int) []byte {
	if len(text) <= limit {
		return bokconfig.Clean(text)
	}
	cleaned := bokconfig.Clean(text[:limit])
	return append(cutAt(cleaned, len(cleaned)-longestKey), cutMark...)
}

// cutAt returns a copy of the first bytes that ends with a whole character.
func cutAt(text []byte, length int) []byte {
	length = max(length, 0)
	for length > 0 && !utf8.RuneStart(text[length]) {
		length--
	}
	return append(make([]byte, 0, length+len(cutMark)+1), text[:length]...)
}
