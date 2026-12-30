package config

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"regexp/syntax"
	"strings"
	"testing"
	"time"
)

func TestHideSecrets(t *testing.T) {
	key, _ := newKey(t)
	bare := strings.TrimPrefix(key, "bok1:")
	block, _ := newPrivateKey("NEBULA X25519 PRIVATE KEY", 32)
	const hidden = "bok1:(hidden)"

	settings := func(key, bare, block string) map[string]any {
		return map[string]any{
			key:                1,
			"preferred_ranges": []any{key, []any{bare}},
			"logging":          map[string]any{"level": block, "other": 5},
			"map":              map[any]any{key: bare, 1: key, true: nil},
			"number":           7,
			"null":             nil,
			"text":             "a: b = c",
			"pki":              map[string]any{"blocklist": []any{key}, "other": block},
			"sshd":             map[string]any{"authorized_users": []any{map[string]any{"user": "a", "keys": block}}},
		}
	}
	// Nebula needs these as they are.
	needed := func(s map[string]any) map[string]any {
		pki, sshd := s["pki"].(map[string]any), s["sshd"].(map[string]any)
		pki["ca"], pki["cert"], pki["key"], sshd["host_key"] = block, []any{block}, block+block, block
		return s
	}
	input := needed(settings(key, bare, block))
	got := HideSecrets(input)
	if want := needed(settings(hidden, "(hidden)", hiddenPrivate+"\n")); !reflect.DeepEqual(got, want) {
		t.Errorf("%v\nwant\n%v", got, want)
	}
	// Other goroutines may be reading the maps.
	if !reflect.DeepEqual(input, needed(settings(key, bare, block))) {
		t.Error("the input was changed")
	}
	if !reflect.DeepEqual(HideSecrets(got), got) {
		t.Error("the second time gives another result")
	}

	for _, s := range []map[string]any{nil, {}, {"pki": nil, "sshd": "text"}, {"pki": []any{1}}, {"pki": map[any]any{"key": 1}}} {
		if got := HideSecrets(s); !reflect.DeepEqual(got, s) {
			t.Errorf("%v becomes %v", s, got)
		}
	}
}

// TestHideSecretsKeepsUsableValues: Nebula works with the result.
func TestHideSecretsKeepsUsableValues(t *testing.T) {
	all := map[string]any{}
	for _, value := range usable {
		all[value] = []any{value, map[string]any{value: value}, map[any]any{value: value}}
	}
	for _, settings := range []map[string]any{
		{"static_host_map": map[string]any{"10.20.30.1": []any{"bok1:4000", "vpn-bok1:4000"}}},
		{"stats": map[string]any{"listen": "bok1:9090", "host": "bok1:9999"}},
		all,
	} {
		if got := HideSecrets(settings); !reflect.DeepEqual(got, settings) {
			t.Errorf("%v\nbecomes\n%v", settings, got)
		}
	}
}

// TestHideSecretsInFirewall: names stay as they are, everything else in a rule does not.
func TestHideSecretsInFirewall(t *testing.T) {
	key, _ := newKey(t)
	bare := strings.TrimPrefix(key, "bok1:")
	names := []any{"bok1:admins", bare, strings.Repeat("aB3", 14) + "a", "bokstate1:x"}
	for _, table := range []string{"inbound", "outbound"} {
		rules := func(other string) map[string]any {
			var list []any
			for _, name := range names {
				list = append(list,
					map[string]any{"group": name, "host": name, "ca_name": name, "ca_sha": name, "port": other},
					map[string]any{"groups": names, "proto": other, "code": other, "cidr": other, "local_cidr": other})
			}
			list = append(list, other, nil, map[string]any{"group": nil}, map[any]any{1: other})
			return map[string]any{"firewall": map[string]any{table: list, "conntrack": map[string]any{"group": other}}}
		}
		if got, want := HideSecrets(rules(key)), rules("bok1:(hidden)"); !reflect.DeepEqual(got, want) {
			t.Errorf("%v\nwant\n%v", got, want)
		}
	}
	for _, s := range []map[string]any{
		{"firewall": nil}, {"firewall": "x"}, {"firewall": map[string]any{"inbound": nil, "outbound": "x"}},
		{"firewall": map[string]any{"inbound": map[string]any{"group": "x"}}}, {"firewall": []any{map[string]any{"group": "x"}}},
	} {
		if got := HideSecrets(s); !reflect.DeepEqual(got, s) {
			t.Errorf("%v becomes %v", s, got)
		}
	}
}

// TestShortcut: a text that the filter would change must get there.
func TestShortcut(t *testing.T) {
	key, _ := newKey(t)
	block, _ := newPrivateKey("PRIVATE KEY", 48)
	for _, text := range []string{key, key[:20], "bok1 : x", strings.TrimPrefix(key, "bok1:"), block, "BEGIN PRIVATE KEY",
		"bokstate1:x", "bokstate1 : x", "plain", "x=y"} {
		if got, want := hideInText(text), string(HideKeys([]byte(text))); got != want {
			t.Errorf("%q becomes %q, want %q", text, got, want)
		}
	}
}

// TestMarks creates texts from the expressions themselves, so that it also covers those
// that are added later.
func TestMarks(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for _, r := range rules {
		expression, err := syntax.Parse(r.secret.String(), syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		changed := 0
		for range 2000 {
			var b strings.Builder
			generate(&b, expression, random)
			text := b.String()
			if !r.secret.MatchString(text) {
				t.Fatalf("%q does not match %s", text, r.secret)
			}
			if got := string(r.secret.ReplaceAllFunc([]byte(text), r.hide)); got == text {
				continue
			}
			changed++
			if !strings.Contains(text, r.mark) || r.mark == "" {
				t.Fatalf("%q does not contain %q", text, r.mark)
			}
			if hideInText(text) != string(HideKeys([]byte(text))) {
				t.Fatalf("%q is not hidden", text)
			}
		}
		if changed < 100 {
			t.Errorf("only %d texts for %s", changed, r.secret)
		}
	}
}

// generate writes a random text that matches an expression.
func generate(b *strings.Builder, e *syntax.Regexp, random *rand.Rand) {
	repeat := func(low, high int) {
		if high < 0 {
			high = low + 3
		}
		for range low + random.IntN(high-low+1) {
			generate(b, e.Sub[0], random)
		}
	}
	switch e.Op {
	case syntax.OpLiteral:
		b.WriteString(string(e.Rune))
	case syntax.OpCharClass:
		i := 2 * random.IntN(len(e.Rune)/2)
		b.WriteRune(e.Rune[i] + rune(random.IntN(int(e.Rune[i+1]-e.Rune[i])+1)))
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		b.WriteRune(rune('a' + random.IntN(26)))
	case syntax.OpCapture:
		generate(b, e.Sub[0], random)
	case syntax.OpConcat:
		for _, sub := range e.Sub {
			generate(b, sub, random)
		}
	case syntax.OpAlternate:
		generate(b, e.Sub[random.IntN(len(e.Sub))], random)
	case syntax.OpStar:
		repeat(0, -1)
	case syntax.OpPlus:
		repeat(1, -1)
	case syntax.OpQuest:
		repeat(0, 1)
	case syntax.OpRepeat:
		repeat(e.Min, e.Max)
	case syntax.OpEndText, syntax.OpEmptyMatch:
	default:
		panic("the test does not know the operation " + e.Op.String())
	}
}

func TestHideSecretsInLongList(t *testing.T) {
	list := make([]any, 100_000)
	for i := range list {
		list[i] = fmt.Sprintf(" %064x ", i)
	}
	settings := map[string]any{"pki": map[string]any{"blocklist": list}}
	start := time.Now()
	got := HideSecrets(settings)
	// Without the shortcut it takes about 5 seconds.
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v", d)
	} else {
		t.Logf("took %v", d)
	}
	if !reflect.DeepEqual(got, settings) {
		t.Error("the list was changed")
	}
}
