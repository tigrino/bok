package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"
)

const hiddenPrivate = "(private key hidden)"

// newPrivateKey returns a PEM block and the texts that must not appear in any output.
func newPrivateKey(label string, length int) (block string, secrets []string) {
	secret := make([]byte, length)
	rand.Read(secret)
	block = string(pem.EncodeToMemory(&pem.Block{Type: label, Bytes: secret}))
	body := base64.StdEncoding.EncodeToString(secret)
	for i := 0; i+16 <= len(body); i += 16 {
		secrets = append(secrets, body[i:i+16])
	}
	return block, secrets
}

func TestHidePrivateKeys(t *testing.T) {
	certificate := string(pem.EncodeToMemory(&pem.Block{Type: "NEBULA CERTIFICATE V2", Bytes: make([]byte, 128)}))
	other := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: make([]byte, 96)}))
	for _, key := range []struct {
		label  string
		length int
	}{
		{"NEBULA X25519 PRIVATE KEY", 32},
		{"NEBULA P256 PRIVATE KEY", 32},
		{"NEBULA ED25519 PRIVATE KEY", 64},
		{"NEBULA ED25519 ENCRYPTED PRIVATE KEY", 150},
		{"NEBULA ECDSA P256 PRIVATE KEY", 32},
		{"PRIVATE KEY", 48},
		{"OPENSSH PRIVATE KEY", 300},
		{"RSA PRIVATE KEY", 1200},
	} {
		block, secrets := newPrivateKey(key.label, key.length)
		line := strings.TrimSuffix(block, "\n")
		escaped := strings.ReplaceAll(line, "\n", `\n`)
		cut := line[:strings.Index(line, "-----END")]
		for name, c := range map[string]struct{ text, want string }{
			"alone":            {block, hiddenPrivate + "\n"},
			"between":          {"a\n" + block + "b\n" + block + "c", "a\n" + hiddenPrivate + "\nb\n" + hiddenPrivate + "\nc"},
			"indented":         {"key: |\n    " + strings.ReplaceAll(line, "\n", "\n    ") + "\nb: 1", "key: |\n    " + hiddenPrivate + "\nb: 1"},
			"CRLF":             {strings.ReplaceAll(line, "\n", "\r\n") + " b", hiddenPrivate + " b"},
			"escaped":          {`msg="key: ` + escaped + `\nb: 1"`, `msg="key: ` + hiddenPrivate + `\nb: 1"`},
			"escaped twice":    {`"` + strings.ReplaceAll(escaped, `\n`, `\\n`) + `"`, `"` + hiddenPrivate + `"`},
			"no last line":     {"a " + cut, "a " + hiddenPrivate},
			"damaged end":      {cut + "----END " + key.label + "-----\nb", hiddenPrivate},
			"two, first cut":   {cut + line + " b", hiddenPrivate + " b"},
			"no dashes":        {strings.Replace(line, "-----BEGIN", "BEGIN", 1), hiddenPrivate},
			"after a block":    {certificate + block, certificate + hiddenPrivate + "\n"},
			"after a cut one":  {certificate[:100] + "\n" + block, certificate[:100] + "\n" + hiddenPrivate + "\n"},
			"in another block": {strings.Replace(other, "\n", "\n"+block, 1), strings.Replace(other, "\n", "\n"+hiddenPrivate+"\n", 1)},
			"only the label":   {"-----BEGIN " + key.label, hiddenPrivate},
		} {
			got := string(HideKeys([]byte(c.text)))
			if got != c.want {
				t.Errorf("%s, %s: %q\nbecomes %q\nwant    %q", key.label, name, c.text, got, c.want)
			}
			for _, secret := range secrets {
				if strings.Contains(got, secret) {
					t.Errorf("%s, %s: a part of the key is visible", key.label, name)
				}
			}
		}
	}

	// A message about a key is not a key.
	for _, text := range []string{"no valid PEM private key", "-----END NEBULA X25519 PRIVATE KEY-----", "the PRIVATE KEY"} {
		if got := string(HideKeys([]byte(text))); got != text {
			t.Errorf("%q becomes %q", text, got)
		}
	}
}

// TestDamagedBlockHidesNothing checks that the beginning of a block does not protect
// secrets between it and the end of another one.
func TestDamagedBlockHidesNothing(t *testing.T) {
	text, _ := newKey(t)
	secret := strings.TrimPrefix(text, "bok1:")
	in := "-----BEGIN CERTIFICATE-----\nAAAA\nkey_file: /x/" + secret + "\n-----END CERTIFICATE-----\n"
	want := strings.Replace(in, secret, "(hidden)", 1)
	if got := string(HideKeys([]byte(in))); got != want {
		t.Errorf("becomes %q", got)
	}
}

func TestClean(t *testing.T) {
	key, _ := newKey(t)
	private, _ := newPrivateKey("NEBULA X25519 PRIVATE KEY", 32)
	in := "\x1b[2J" + key + "\x07\n\t" + strings.ReplaceAll(private, "\n", "\r\n") + "\xff\u009b"
	want := "\ufffd[2Jbok1:(hidden)\ufffd\n\t" + hiddenPrivate + "\ufffd\n\ufffd\ufffd"
	if got := string(Clean([]byte(in))); got != want {
		t.Errorf("becomes %q, want %q", got, want)
	}
}
