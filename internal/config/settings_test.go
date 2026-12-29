package config

import (
	"fmt"
	"reflect"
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

// TestShortcut: a text that the filter would change must get there.
func TestShortcut(t *testing.T) {
	key, _ := newKey(t)
	block, _ := newPrivateKey("PRIVATE KEY", 48)
	for _, text := range []string{key, key[:20], "bok1 : x", strings.TrimPrefix(key, "bok1:"), block, "BEGIN PRIVATE KEY", "plain", "x=y"} {
		if got, want := hideInText(text), string(HideKeys([]byte(text))); got != want {
			t.Errorf("%q becomes %q, want %q", text, got, want)
		}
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
