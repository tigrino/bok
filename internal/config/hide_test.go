package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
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

// usable are values with a meaning in the configuration of Nebula that look a little like
// a secret.
var usable = []string{
	"bok1:4000", "bok1:1", "bok1:65535", "vpn-bok1:4000", "bokstate1:4000", "my-bokstate1:65535",
	"bok1", "bok1.example.com:4000", "bok1-west.example.com:4000", "bok10:4000", "bok1x:4000", "/etc/bok1/keys", "group-bok1",
	strings.Repeat("0123456789abcdef", 4),       // fingerprint
	"SHA256:" + strings.Repeat("aB3", 14) + "a", // fingerprint of an SSH key
	"ssh-ed25519 " + "AAAAC3NzaC1lZDI1NTE5AAAAI" + strings.Repeat("b", 43) + " somebody@bok1",
	"/usr/share/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z",
	"/usr/lib/Abc1/Defghijklmnopqrstuvwxyz0123456789", // 43 characters
	// Also with 43 characters, but a key has none of these signs.
	"Vpn1-" + strings.Repeat("ab", 19), "Vpn1." + strings.Repeat("ab", 19), "Vpn1_" + strings.Repeat("ab", 19), "Vpn1=" + strings.Repeat("ab", 19),
	strings.Repeat("abcdefg0", 5) + "abc", strings.Repeat("ABCDEFG0", 5) + "ABC",
	strings.Repeat("abcDEFgh", 5) + "abc", strings.Repeat("aB3", 14), strings.Repeat("aB3d", 11),
	"/etc/bok/PRIVATE KEY.pem", "department=sales", "\\\\.\\pipe\\bok1",
}

func TestUsableValuesStay(t *testing.T) {
	for _, value := range usable {
		// Alone, and in the forms of a log or of the printed configuration.
		for _, format := range []string{"%s", "%q", "a: [%q, %q]\n", "msg=\"%s and %s\" x=%s\n", `{"a":"%s","b":"%s"}`, "map[%s:[%s]]", "(%s)", "%s, %s"} {
			text := strings.ReplaceAll(strings.ReplaceAll(format, "%q", strconv.Quote(value)), "%s", value)
			if format == "map[%s:[%s]]" && !strings.Contains(value, ":") {
				continue // "bok1:" with something behind it, which could be a part of a key
			}
			if got := string(HideKeys([]byte(text))); got != text {
				t.Errorf("%q becomes %q", text, got)
			}
		}
	}
	// What is no port is a part of a key.
	for text, want := range map[string]string{
		"bok1:123456":     "bok1:(hidden)",
		"bok1:4000a":      "bok1:(hidden)",
		"bok1:4000/a":     "bok1:(hidden)",
		"bok1:4000=":      "bok1:(hidden)",
		"bok1:":           "bok1:(hidden)",
		"bok1: 4000":      "bok1:(hidden)",
		"x-bok1:4000a":    "x-bok1:(hidden)",
		"bokstate1:4000a": "bokstate1:(hidden)",
	} {
		if got := string(HideKeys([]byte(text))); got != want {
			t.Errorf("%q becomes %q, want %q", text, got, want)
		}
	}
}

// TestHideShortenedKeys: the YAML decoder shows the beginning of a value, and the rest of a
// key can then look like a port.
func TestHideShortenedKeys(t *testing.T) {
	for _, key := range []string{"4123456789", "41/bcdef", "4", "41", "bcdef"} {
		for length := range len(key) + 1 {
			for _, dots := range []string{"...", `"...`, `\"...`, "`...", "'..."} {
				for _, prefix := range []string{"bok1", "vpn-bok1", "bokstate1", `x \"bok1`} {
					in := "`" + prefix + ":" + key[:length] + dots + "` x"
					want := "`" + prefix + ":(hidden)" + dots + "` x"
					got := string(HideKeys([]byte(in)))
					if got != want {
						t.Errorf("%q becomes %q, want %q", in, got, want)
					}
					if again := string(HideKeys([]byte(got))); again != got {
						t.Errorf("%q becomes %q the second time", got, again)
					}
				}
			}
		}
	}
	// The decoder itself, with a key that begins with digits.
	for _, digits := range []string{"4", "41", "412", "41234", "412345"} {
		key := "bok1:" + digits + strings.Repeat("a", 43-len(digits)) + "="
		var into struct{ X map[string]int }
		err := yaml.Unmarshal([]byte("x: "+key), &into)
		if err == nil || !strings.Contains(err.Error(), "bok1:"+digits[:min(2, len(digits))]) {
			t.Fatalf("the decoder no longer shows the beginning: %v", err)
		}
		if got := string(HideKeys([]byte(err.Error()))); !strings.Contains(got, "bok1:(hidden)...") {
			t.Errorf("%s", got)
		}
	}
}

func TestHideUnpaddedKeys(t *testing.T) {
	key := strings.Repeat("aB3", 14) + "+"
	for text, want := range map[string]string{
		key:                             "(hidden)",
		key + " " + key:                 "(hidden) (hidden)",
		`"` + key + `",'` + key + `'`:   `"(hidden)",'(hidden)'`,
		"x: " + key + "\n":              "x: (hidden)\n",
		`x\n` + key + `\ty`:             `x\n(hidden)\ty`,
		`x\t` + key + `\r\n`:            `x\t(hidden)\r\n`,
		"sha256:" + key:                 "sha256:(hidden)",
		"[" + key + "]:4000":            "[(hidden)]:4000",
		"\u00e9" + key + "\u00e9":       "\u00e9(hidden)\u00e9",
		"SHA256:" + key + " " + key:     "SHA256:" + key + " (hidden)",
		key[:42] + "/":                  "(hidden)",
		"/" + key[:42]:                  "/" + key[:42],
		key + "a":                       key + "a",
		key[:42]:                        key[:42],
		key + "=":                       "(hidden)",
		key + "==":                      "(hidden)=",
		"x=" + key:                      "x=" + key,
		"x_" + key:                      "x_" + key,
		"x-" + key:                      "x-" + key,
		key + "_x":                      key + "_x",
		key + "-x":                      key + "-x",
		key + "." + key:                 key + "." + key,
		strings.Repeat("a", 42) + "B":   strings.Repeat("a", 42) + "B",
		"SHA256:bok1:" + key:            "SHA256:bok1:(hidden)",
		strings.Repeat(key+"\n", 3)[1:]: key[1:] + "\n(hidden)\n(hidden)\n",
	} {
		if got := string(HideKeys([]byte(text))); got != want {
			t.Errorf("%q becomes %q, want %q", text, got, want)
		}
		if got := hideInText(text); got != want {
			t.Errorf("the shortcut turns %q into %q, want %q", text, got, want)
		}
	}
	// The blocks of certificates have lines of base64, too.
	for length := 60; length < 200; length++ {
		block, _ := newPrivateKey("NEBULA CERTIFICATE V2", length)
		for _, text := range []string{block, strings.ReplaceAll(block, "\n", `\n`), strings.ReplaceAll(block, "\n", `\r\n`), strings.ReplaceAll(block, "\n", "\n    ")} {
			if got := string(HideKeys([]byte(text))); got != text {
				t.Errorf("a certificate with %d bytes was changed:\n%s", length, got)
			}
		}
	}
	// Most random keys, but not those without a digit or with a slash at the beginning.
	missed := 0
	for range 5000 {
		text, _ := newKey(t)
		if bare := strings.TrimSuffix(strings.TrimPrefix(text, "bok1:"), "="); string(HideKeys([]byte(bare))) == bare {
			missed++
		}
	}
	if missed > 5000/20 {
		t.Errorf("%d of 5000 keys are visible", missed)
	} else {
		t.Logf("%d of 5000 keys are visible", missed)
	}
}

func TestHideStates(t *testing.T) {
	secret := make([]byte, 71)
	rand.Read(secret)
	data := base64.RawURLEncoding.EncodeToString(secret)
	const hidden = "bokstate1:(hidden)"
	for text, want := range map[string]string{
		"bokstate1:" + data:                      hidden,
		"# old: bokstate1:" + data + "\nbok: {}": "# old: " + hidden + "\nbok: {}",
		"bokstate1:" + data[:10] + " x":          hidden + " x",
		"bokstate1:":                             hidden,
		"{bokstate1: " + data + "}":              "{" + hidden + "}",
		`{\"bokstate1\": \"` + data + `\"}`:      `{\"` + hidden + `\"}`,
		hidden:                                   hidden,
		"bokstate12:" + data:                     "bokstate12:" + data,
		"bokreq1:" + data:                        "bokreq1:" + data,
	} {
		if got := string(HideKeys([]byte(text))); got != want {
			t.Errorf("%q becomes %q, want %q", text, got, want)
		}
	}
}

func TestHideInvitations(t *testing.T) {
	secret := make([]byte, 200)
	rand.Read(secret)
	data := base64.RawURLEncoding.EncodeToString(secret)
	for text, want := range map[string]string{
		"bokinv1:" + data:                                       "bokinv1:(hidden)",
		"x bokinv1:" + data + "\nbok: {}":                       "x bokinv1:(hidden)\nbok: {}",
		"bokpart1:7W2T:2/9:" + data[:84]:                        "bokpart1:(hidden)",
		"bokpart1:7234:12/64:" + data[:84] + " x":               "bokpart1:(hidden) x",
		"bokpart1:7234":                                         "bokpart1:(hidden)",
		`a="bokpart1:7234:1/2:` + data[:84] + `" b=1`:           `a="bokpart1:(hidden)" b=1`,
		`\"bokpart1:7W2T:1/2:` + data[:84] + `\"`:               `\"bokpart1:(hidden)\"`,
		"bokpart1:7W2T:1/2:bokinv1:" + data[:76]:                "bokpart1:(hidden)",
		"bokpart1:(hidden) bokinv1:(hidden)":                    "bokpart1:(hidden) bokinv1:(hidden)",
		"bokpart1:7W2T:1/2:" + data[:9] + "\nbokpart1:7W2T:2/2": "bokpart1:(hidden)\nbokpart1:(hidden)",
	} {
		if got := string(HideKeys([]byte(text))); got != want {
			t.Errorf("%q becomes %q, want %q", text, got, want)
		}
	}
}

func TestClean(t *testing.T) {
	key, _ := newKey(t)
	private, _ := newPrivateKey("NEBULA X25519 PRIVATE KEY", 32)
	// Characters that change the direction of text or are invisible.
	for text, want := range map[string]string{
		"a\u202eb\u2066c":                      "a\ufffdb\ufffdc",
		"a\u200bb\u200dc":                      "a\ufffdb\ufffdc",
		"a\u00adb\ufeffc":                      "a\ufffdb\ufffdc",
		"a\U000e0041b":                         "a\ufffdb",
		"\u05d0\u0301 \u96fb\u8a71 \U0001f600": "\u05d0\u0301 \u96fb\u8a71 \U0001f600",
	} {
		if got := string(Clean([]byte(text))); got != want {
			t.Errorf("%+q becomes %+q, want %+q", text, got, want)
		}
	}

	in := "\x1b[2J" + key + "\x07\n\t" + strings.ReplaceAll(private, "\n", "\r\n") + "\xff\u009b"
	want := "\ufffd[2Jbok1:(hidden)\ufffd\n\t" + hiddenPrivate + "\ufffd\n\ufffd\ufffd"
	if got := string(Clean([]byte(in))); got != want {
		t.Errorf("becomes %q, want %q", got, want)
	}
}
