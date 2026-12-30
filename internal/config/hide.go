package config

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// rule hides one kind of secret that an expression can describe.
type rule struct {
	secret *regexp.Regexp
	// mark is part of every text that the rule changes. The search for it is much faster
	// than the expression.
	mark string
	hide func(match []byte) []byte
}

// rules are applied in this order. Private keys come first, because a damaged block of
// another kind could hide the beginning of a private key.
var rules = []rule{
	{privateKey, "PRIVATE KEY", always("(private key hidden)")},
	{stateText, "bokstate1", exceptPort("bokstate1:(hidden)")},
	{inviteText, "bokinv1", exceptPort("bokinv1:(hidden)")},
	{partText, "bokpart1", always("bokpart1:(hidden)")},
	{keyText, "bok1", exceptPort("bok1:(hidden)")},
	{bareKey, "=", func(match []byte) []byte {
		if len(match) != 44 {
			return match
		}
		return []byte("(hidden)")
	}},
}

func always(replacement string) func([]byte) []byte {
	return func([]byte) []byte { return []byte(replacement) }
}

// exceptPort keeps the address of a computer whose name ends with the prefix of a key, such
// as bok1:4000 in static_host_map or vpn-bok1:4000. A complete key is never so short, and
// the beginning of one is marked as such.
func exceptPort(replacement string) func([]byte) []byte {
	return func(match []byte) []byte {
		if hostAndPort.Match(match) {
			return match
		}
		return append([]byte(replacement), shortened.Find(match)...)
	}
}

var (
	hostAndPort = regexp.MustCompile(`^[a-z0-9]+:[0-9]{1,5}$`)
	shortened   = regexp.MustCompile(shortenedText + `$`)
)

// shortenedText is behind a value of which only the beginning is shown. The YAML decoder
// shows 7 characters, so with the prefix of a key 2 of the key itself.
const shortenedText = "[\\\\\"'`]*\\.\\.\\."

// privateKey matches a PEM block whose label ends in "PRIVATE KEY", with real or escaped
// line breaks. Without its last line, the block reaches to the end of the text. The dashes
// of the first line may be missing.
var privateKey = regexp.MustCompile(`(?s)-*BEGIN [A-Za-z0-9 ]*PRIVATE KEY.*?(-----END [A-Za-z0-9 ]*PRIVATE KEY-----|\z)`)

// keyText matches a network key or its beginning. The decoder turns "bok1: KEY" into a
// mapping, and a log line contains its quotes in escaped form. A key that was hidden before
// stays as it is.
var keyText = regexp.MustCompile(`bok1` + behindPrefix)

// stateText matches the state of an enrolment, which contains two private keys.
var stateText = regexp.MustCompile(`bokstate1` + behindPrefix)

// inviteText matches an invitation, which contains a private key and the network keys.
var inviteText = regexp.MustCompile(`bokinv1` + behindPrefix)

// partText matches one part of an invitation. The secret stands only behind the third colon.
var partText = regexp.MustCompile("bokpart1:[^\\s\"'`\\\\]*")

const behindPrefix = `[\\"' ]*:[\\"' ]*(\(hidden\)|[A-Za-z0-9+/=_-]*(` + shortenedText + `)?)`

// bareKey matches a key without its prefix, which appears where Nebula has split the text
// at the colon. The first two alternatives match texts that can contain the same form but
// are needed: complete PEM blocks, and the public keys of SSH, which all begin with AAAA.
var bareKey = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+-----[A-Za-z0-9+/=\\\s]*-----END [A-Z0-9 ]+-----` +
	`|AAAA[A-Za-z0-9+/]{60,}=*` +
	`|[A-Za-z0-9+/]{43}=`)

// unpaddedLen is the length of a network key without its prefix and its final "=".
const unpaddedLen = 43

// findUnpadded returns the position of the next network key that has lost its prefix and its
// final "=", or -1. It must stand alone, look random, and be neither a path nor the
// fingerprint of an SSH key, which has the same form and appears in the log.
func findUnpadded[T string | []byte](text T, from int) int {
	for i := from; i < len(text); i++ {
		if !inWord(text[i]) {
			continue
		}
		start := i
		for i < len(text) && inWord(text[i]) {
			i++
		}
		// The letter of an escaped line break or tab does not belong to the word.
		if start > 0 && text[start-1] == '\\' && (text[start] == 'n' || text[start] == 'r' || text[start] == 't') {
			start++
		}
		if i-start != unpaddedLen || !looksRandom(string(text[start:i])) {
			continue
		}
		const fingerprint = "SHA256:"
		if start >= len(fingerprint) && string(text[start-len(fingerprint):start]) == fingerprint {
			continue
		}
		return start
	}
	return -1
}

// inWord also accepts characters that a key does not have, so that a part of a longer
// name is not taken for a key.
func inWord(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		c == '+' || c == '/' || c == '=' || c == '_' || c == '-' || c == '.'
}

func looksRandom(word string) bool {
	const lower, upper, digits = "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"
	return word[0] != '/' && !strings.ContainsAny(word, "=_-.") &&
		strings.ContainsAny(word, lower) && strings.ContainsAny(word, upper) && strings.ContainsAny(word, digits)
}

func hideUnpadded(text []byte) []byte {
	next := findUnpadded(text, 0)
	if next < 0 {
		return text
	}
	var hidden []byte
	end := 0
	for ; next >= 0; next = findUnpadded(text, end) {
		hidden = append(append(hidden, text[end:next]...), "(hidden)"...)
		end = next + unpaddedLen
	}
	return append(hidden, text[end:]...)
}

// HideKeys replaces private keys in PEM form, states of enrolments, and everything that
// looks like a network key or, behind the prefix, like a part of one. The YAML decoder and
// Nebula quote the configuration in their messages, and Nebula prints all of it in test mode.
func HideKeys(text []byte) []byte {
	for _, r := range rules {
		text = r.secret.ReplaceAllFunc(text, r.hide)
	}
	return hideUnpadded(text)
}

// mayContainKey is false only if HideKeys would not change the text.
func mayContainKey(text string) bool {
	return slices.ContainsFunc(rules, func(r rule) bool { return strings.Contains(text, r.mark) }) ||
		findUnpadded(text, 0) >= 0
}

// Clean makes text safe for logs and terminals. It hides secrets, and shows control
// characters other than newline and tab, invisible formatting characters, and bytes that are
// not UTF-8, as U+FFFD. With them, a compromised node could attack the terminal of the
// administrator, or look like another node through the name in its certificate.
// Each text must be complete, for example a whole log line.
func Clean(text []byte) []byte {
	return bytes.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' || unicode.Is(unicode.Cf, r) {
			return unicode.ReplacementChar
		}
		return r // the replacement character also for bytes that are not UTF-8
	}, HideKeys(text))
}
