package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tigrino/bok/internal/codec"
	"github.com/tigrino/bok/internal/transport"
)

func loadKeyFile(t *testing.T, keys string) (*transport.Settings, error) {
	t.Helper()
	return Load(write(t, filepath.Join(t.TempDir(), "config.yml"), "bok: {key_file: "+keys+"}\n"), 0)
}

func TestKeyFileContent(t *testing.T) {
	var text, fingerprint [5]string
	for i := range text {
		text[i], fingerprint[i] = newKey(t)
	}
	a, b := text[0], text[1]
	// The same length as a key but another prefix.
	future := "bok2:" + strings.TrimPrefix(a, "bok1:")

	for name, c := range map[string]struct {
		content string
		keys    []string
		err     string
	}{
		"one key":           {content: a, keys: fingerprint[:1]},
		"four keys":         {content: strings.Join(text[:4], "\n") + "\n", keys: fingerprint[:4]},
		"CRLF":              {content: a + "\r\n" + b + "\r\n", keys: fingerprint[:2]},
		"spaces":            {content: "\n \t\n  " + a + "\t \n\n", keys: fingerprint[:1]},
		"comments":          {content: "# old\n  # " + b + "\n" + a + "\n#" + a, keys: fingerprint[:1]},
		"largest file":      {content: a + strings.Repeat("\n", 64<<10-len(a)), keys: fingerprint[:1]},
		"empty":             {content: "", err: "no key"},
		"only comments":     {content: "# " + a + "\n\n", err: "no key"},
		"five keys":         {content: strings.Join(text[:], "\n"), err: "more than four keys"},
		"repeated key":      {content: "\n" + a + "\n" + b + "\n# x\n " + a, err: "line 5: repeats the key in line 2"},
		"other text":        {content: a + "\nkey\n", err: "line 2: not a bok1 key"},
		"other prefix":      {content: future, err: "line 1: not a bok1 key"},
		"no prefix":         {content: strings.TrimPrefix(a, "bok1:"), err: "line 1: not a bok1 key"},
		"cut key":           {content: a[:len(a)-4], err: "line 1: not a bok1 key"},
		"text behind a key": {content: a + " # mine", err: "line 1: not a bok1 key"},
		"two in a line":     {content: a + " " + b, err: "line 1: not a bok1 key"},
		"CR as line end":    {content: a + "\r" + b, err: "line 1: not a bok1 key"},
		"byte order mark":   {content: "\ufeff" + a, err: "line 1: not a bok1 key"},
		"too large":         {content: a + strings.Repeat("\n", 64<<10+1-len(a)), err: "larger than 64 KiB"},
	} {
		t.Run(name, func(t *testing.T) {
			path := write(t, filepath.Join(t.TempDir(), "keys"), c.content)
			s, err := loadKeyFile(t, path)
			parsed, parseErr := ParseKeys([]byte(c.content))
			secrets, secretsErr := ParseSecrets([]byte(c.content))
			if c.err != "" {
				wantError(t, err, "key file "+path+": "+c.err)
				wantError(t, parseErr, c.err)
				wantError(t, secretsErr, c.err)
				if parsed != nil || secrets != nil {
					t.Error("keys with an error")
				}
				return
			}
			if parseErr != nil || len(parsed) != len(c.keys) {
				t.Errorf("ParseKeys: %d keys, error %v", len(parsed), parseErr)
			}
			if secretsErr != nil || len(secrets) != len(c.keys) {
				t.Fatalf("ParseSecrets: %d keys, error %v", len(secrets), secretsErr)
			}
			for i, secret := range secrets {
				if k, err := codec.Derive(secret); err != nil || k.Fingerprint() != c.keys[i] {
					t.Errorf("ParseSecrets: key %d is another one", i+1)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(s.Keys) != len(c.keys) {
				t.Fatalf("%d keys, want %d", len(s.Keys), len(c.keys))
			}
			for i, k := range s.Keys {
				if k.Fingerprint() != c.keys[i] {
					t.Errorf("key %d has fingerprint %s, want %s", i+1, k.Fingerprint(), c.keys[i])
				}
			}
		})
	}
}

func TestReadSecretFile(t *testing.T) {
	dir := t.TempDir()
	// Any content, because it is also used for the key of a CA.
	for _, content := range []string{"", "a\r\n\x00\xff", strings.Repeat("x", 64<<10)} {
		got, err := ReadSecretFile(write(t, filepath.Join(dir, "file"), content))
		if err != nil || string(got) != content {
			t.Errorf("%d bytes become %d, %v", len(content), len(got), err)
		}
	}
	got, err := ReadSecretFile(write(t, filepath.Join(dir, "file"), strings.Repeat("x", 64<<10+1)))
	wantError(t, err, "larger than 64 KiB")
	if got != nil {
		t.Error("content with an error")
	}
	_, err = ReadSecretFile(filepath.Join(dir, "missing"))
	if err == nil || strings.Contains(err.Error(), dir) {
		t.Errorf("error %v", err)
	}
}

func TestKeyFileType(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	_, err := loadKeyFile(t, missing)
	if err == nil || !strings.HasPrefix(err.Error(), "key file "+missing+": ") ||
		strings.Count(err.Error(), missing) != 1 {
		t.Errorf("error %v", err)
	}

	_, err = loadKeyFile(t, dir)
	wantError(t, err, "key file "+dir+": not a regular file")

	text, _ := newKey(t)
	link := filepath.Join(dir, "link")
	symlink(t, write(t, filepath.Join(dir, "keys"), text), link)
	if _, err := loadKeyFile(t, link); err != nil {
		t.Error(err)
	}
}

func TestKeyFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no file modes")
	}
	text, _ := newKey(t)
	dir := t.TempDir()
	path := write(t, filepath.Join(dir, "keys"), text)
	link := filepath.Join(dir, "link")
	symlink(t, path, link)
	for _, c := range []struct {
		mode os.FileMode
		text string
	}{
		{0o600, ""}, {0o640, ""}, {0o660, ""}, {0o601, ""},
		{0o644, "0644"}, {0o602, "0602"}, {0o606, "0606"}, {0o604, "0604"},
	} {
		if err := os.Chmod(path, c.mode); err != nil {
			t.Fatal(err)
		}
		// The mode of the target counts.
		for _, p := range []string{path, link} {
			_, err := loadKeyFile(t, p)
			if c.text != "" {
				wantError(t, err, "key file "+p+": accessible to all users (mode "+c.text+")")
			} else if err != nil {
				t.Errorf("mode %04o: %v", c.mode, err)
			}
		}
	}
}
