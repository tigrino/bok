package enroll

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestNames(t *testing.T) {
	const box = "\ufffd"
	emoji := "\U0001f600"
	for _, c := range []struct {
		name, shown string
		valid       bool
	}{
		{name: "phone", valid: true},
		{name: "Tigr's phone 9", valid: true},
		{name: "\u0422\u0435\u043b\u0435\u0444\u043e\u043d", valid: true},
		{name: "\u96fb\u8a71", valid: true},
		{name: "\u05d0b", valid: true},
		{name: "a\u0301b", valid: true},
		{name: "../../etc/x", valid: true},
		{name: "a\"b", valid: true},
		{name: emoji, valid: true},
		{name: "a  b", valid: true},
		{name: box, valid: true},

		{name: strings.Repeat("x", 64), valid: true},
		{name: strings.Repeat("x", 65), shown: strings.Repeat("x", 64)},
		// 253 and 254 bytes, both with 64 characters.
		{name: strings.Repeat(emoji, 63) + "x", valid: true},
		{name: strings.Repeat(emoji, 62) + "\u20ac\u20ac", shown: strings.Repeat(emoji, 62) + "\u20ac\u20ac"},

		{name: "", shown: ""},
		{name: "a\xffb", shown: "a" + box + "b"},
		{name: "a\xed\xa0\x80b", shown: "a" + box + box + box + "b"},

		// Control characters and direction of text.
		{name: "a\nb", shown: "a" + box + "b"},
		{name: "a\x00b", shown: "a" + box + "b"},
		{name: "a\x1b[2Jb", shown: "a" + box + "[2Jb"},
		{name: "a\u009bb", shown: "a" + box + "b"},
		{name: "a\u202eb", shown: "a" + box + "b"},
		{name: "a\u2066b", shown: "a" + box + "b"},
		{name: "a\u200fb", shown: "a" + box + "b"},
		// Zero width, private, unassigned, separators, other spaces.
		{name: "a\u200bb", shown: "a" + box + "b"},
		{name: "a\u200db", shown: "a" + box + "b"},
		{name: "a\ufeffb", shown: "a" + box + "b"},
		{name: "a\u00adb", shown: "a" + box + "b"},
		{name: "a\ue000b", shown: "a" + box + "b"},
		{name: "a\u0378b", shown: "a" + box + "b"},
		{name: "a\U000e0041b", shown: "a" + box + "b"},
		{name: "a\u2028b", shown: "a" + box + "b"},
		{name: "a\u00a0b", shown: "a" + box + "b"},
		{name: "a\u3000b", shown: "a" + box + "b"},
		// Printable by their category, but invisible.
		{name: "a\u115fb", shown: "a" + box + "b"},
		{name: "a\u3164b", shown: "a" + box + "b"},
		{name: "a\u034fb", shown: "a" + box + "b"},
		{name: "a\ufe0fb", shown: "a" + box + "b"},
		{name: "a\U000e0100b", shown: "a" + box + "b"},
		{name: "a\u2800b", shown: "a" + box + "b"},
		// Beginning and end.
		{name: " x", shown: box + "x"},
		{name: "x ", shown: "x" + box},
		{name: " ", shown: box},
		{name: "\u0301x", shown: box + "x"},
		{name: "\u0903x", shown: box + "x"},
		{name: "\u20ddx", shown: box + "x"},
		{name: strings.Repeat("x", 63) + " x", shown: strings.Repeat("x", 63) + box},
	} {
		if got := ValidName(c.name); got != c.valid {
			t.Errorf("ValidName(%+q) = %v", c.name, got)
		}
		want := c.shown
		if c.valid {
			want = c.name
		}
		if got := DisplayName(c.name); got != want {
			t.Errorf("DisplayName(%+q) = %+q, want %+q", c.name, got, want)
		}
	}
}

func FuzzName(f *testing.F) {
	f.Add("phone")
	f.Add(" \u0301\u202e\xff ")
	f.Fuzz(func(t *testing.T, name string) {
		shown := DisplayName(name)
		if ValidName(name) && shown != name {
			t.Fatalf("%+q is shown as %+q", name, shown)
		}
		// 64 characters can have more than 253 bytes.
		if shown != "" && len(shown) <= maxNameBytes && !ValidName(shown) {
			t.Fatalf("%+q is shown as %+q, which is not valid", name, shown)
		}
		if utf8.RuneCountInString(shown) > maxNameChars || (shown == "") != (name == "") {
			t.Fatalf("%+q is shown as %+q", name, shown)
		}
	})
}
