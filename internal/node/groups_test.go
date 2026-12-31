package node

import (
	"slices"
	"strings"
	"testing"
)

func TestDisplayGroups(t *testing.T) {
	many := func(n int) []string {
		groups := make([]string, n)
		for i := range groups {
			groups[i] = "same" // equal ones stay
		}
		return groups
	}
	const key = "bok1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	for name, c := range map[string]struct {
		groups, want []string
		cut          bool
	}{
		"nil":               {nil, []string{}, false},
		"none":              {[]string{}, []string{}, false},
		"empty":             {[]string{""}, []string{""}, false},
		"order":             {[]string{"phones", "family"}, []string{"phones", "family"}, false},
		"64 characters":     {[]string{strings.Repeat("ä", 64)}, []string{strings.Repeat("ä", 64)}, false},
		"65 characters":     {[]string{strings.Repeat("ä", 65)}, []string{strings.Repeat("ä", 64)}, true},
		"line break":        {[]string{"a\nb"}, []string{"a\uFFFDb"}, true},
		"tab":               {[]string{"a\tb"}, []string{"a\uFFFDb"}, true},
		"escape sequence":   {[]string{"\x1b[2J"}, []string{"\uFFFD[2J"}, true},
		"direction":         {[]string{"a\u202eb"}, []string{"a\uFFFDb"}, true},
		"zero width":        {[]string{"a\u200bb"}, []string{"a\uFFFDb"}, true},
		"not UTF-8":         {[]string{"a\xffb"}, []string{"a\uFFFDb"}, true},
		"space at the end":  {[]string{"x "}, []string{"x\uFFFD"}, true},
		"mark at the start": {[]string{"\u0301x"}, []string{"\uFFFDx"}, true},
		"replacement":       {[]string{"\uFFFD"}, []string{"\uFFFD"}, false},
		"network key":       {[]string{"ok", key}, []string{"ok", "bok1:(hidden)"}, true},
		"key behind 60":     {[]string{strings.Repeat("x", 60) + " " + key}, []string{strings.Repeat("x", 60) + " bok"}, true},
		"256":               {many(256), many(256), false},
		"257":               {many(257), many(256), true},
	} {
		before := slices.Clone(c.groups)
		shown, cut := DisplayGroups(c.groups)
		if shown == nil || !slices.Equal(shown, c.want) || cut != c.cut {
			t.Errorf("%s: %q, %v", name, shown, cut)
		}
		if !slices.Equal(c.groups, before) {
			t.Errorf("%s: the groups of the certificate have changed", name)
		}
	}
}
