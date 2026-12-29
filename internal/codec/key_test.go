package codec

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
)

func TestDecodeKeyRefuses(t *testing.T) {
	refuse := func(text, what string) {
		t.Helper()
		secret, err := DecodeKey(text)
		if err != ErrKeyFormat || secret != [KeyLen]byte{} {
			t.Errorf("%s: DecodeKey(%q) = %x, %v", what, text, secret, err)
		}
	}
	encoded := strings.TrimPrefix(vectorText, "bok1:")

	for n := range vectorText {
		refuse(vectorText[:n], "cut off")
	}
	for n := 1; n <= 8; n++ {
		refuse(vectorText+strings.Repeat("A", n), "too long")
		refuse(vectorText+strings.Repeat("=", n), "too long")
	}
	for n := range 60 {
		if n != KeyLen {
			refuse("bok1:"+keyEncoding.EncodeToString(pattern(n)), fmt.Sprintf("key of %d bytes", n))
		}
	}
	for _, prefix := range []string{"", "bok1", "bok2:", "Bok1:", "BOK1:", "bok1;", "bok:", "bok10:", " bok1:"} {
		refuse(prefix+encoded, "prefix")
	}
	// Every character that is not in the alphabet, at the first and a middle place.
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for c := range 256 {
		if strings.IndexByte(alphabet, byte(c)) >= 0 {
			continue
		}
		for _, i := range []int{0, 21} {
			refuse("bok1:"+encoded[:i]+string([]byte{byte(c)})+encoded[i+1:], "alphabet")
		}
	}
	// The last character before the padding has two unused bits.
	for _, c := range "9+/" {
		refuse("bok1:"+encoded[:42]+string(c)+"=", "unused bits")
	}
	for _, space := range []string{" ", "\t", "\n", "\r", "\r\n"} {
		refuse(vectorText+space, "white space after the key")
		refuse(space+vectorText, "white space before the key")
		refuse(vectorText[:49-len(space)]+space, "white space instead of the end")
		refuse(vectorText[:20]+space+vectorText[20:], "white space in the key")
		refuse(vectorText[:20]+space+vectorText[20+len(space):], "white space in the key")
	}
}

func TestKeyTextRoundTrip(t *testing.T) {
	for _, fill := range []byte{0x00, 0xff, 0xfb, 0x5a} {
		secret := [KeyLen]byte(bytes.Repeat([]byte{fill}, KeyLen))
		text := EncodeKey(secret)
		if got, err := DecodeKey(text); err != nil || got != secret || len(text) != 49 {
			t.Errorf("%x: text %q, decoded %x, %v", secret, text, got, err)
		}
	}
}

// traces returns the forms in which the value could appear in a text. The start of the
// value is enough, because the output may contain separators or line breaks.
func traces(value []byte) map[string]string {
	start := value[:9]
	quoted := fmt.Sprintf("%q", start)
	return map[string]string{
		"raw":          string(start),
		"quoted":       quoted[1 : len(quoted)-1],
		"hex":          hex.EncodeToString(value[:4]),
		"spaced hex":   fmt.Sprintf("% x", start),
		"decimal":      strings.Trim(fmt.Sprint(start), "[]"),
		"decimal list": strings.ReplaceAll(strings.Trim(fmt.Sprint(start), "[]"), " ", ","),
		"Go syntax":    strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", start), "[]byte{"), "}"),
		"base64":       base64.StdEncoding.EncodeToString(start),
		"base64 (URL)": base64.URLEncoding.EncodeToString(start),
	}
}

func TestKeyRevealsNothing(t *testing.T) {
	k := vectorKey(t)
	secret := vectorSecret()
	forbidden := map[string]string{}
	add := func(name string, value []byte) {
		for form, text := range traces(value) {
			forbidden[name+", "+form] = text
		}
	}
	add("secret", secret[:])
	for name, text := range map[string]string{
		"K_outer": vectorOuterKey, "K_inner": vectorInnerKey, "K_seal": vectorSealKey,
	} {
		value := fromHex(t, text)
		add(name, value)
		// AES keeps its key as 32-bit words.
		forbidden[name+", word"] = fmt.Sprint(binary.BigEndian.Uint32(value))
		forbidden[name+", swapped word"] = fmt.Sprint(binary.LittleEndian.Uint32(value))
	}
	check := func(what, output string) {
		t.Helper()
		if strings.Contains(output, "PANIC") {
			t.Errorf("%s panics: %s", what, output)
		}
		lower := strings.ToLower(output)
		for name, text := range forbidden {
			if strings.Contains(output, text) || strings.Contains(lower, text) {
				t.Errorf("%s contains %s", what, name)
			}
		}
	}

	type exported struct {
		Pointer *Key
		Value   Key
		Any     any
	}
	type unexported struct {
		pointer *Key
		value   Key
		any     any
		list    []*Key
	}
	values := []any{
		k, *k, &k, (*Key)(nil), Key{},
		[]*Key{k, nil}, []Key{*k}, [1]*Key{k}, map[string]*Key{"k": k}, []any{k, *k},
		exported{k, *k, k}, &exported{k, *k, *k}, exported{},
		unexported{k, *k, k, []*Key{k}}, &unexported{k, *k, *k, []*Key{k}}, unexported{},
	}
	for _, value := range values {
		for _, verb := range "vsxXqdobcUtefgTpw!" {
			for _, flags := range []string{"", "+", "#", " ", "0", "-", "+#", "# ", "100", ".3"} {
				format := "%" + flags + string(verb)
				check(fmt.Sprintf("%s of %T", format, value), fmt.Sprintf(format, value))
			}
		}
		check(fmt.Sprintf("Sprint of %T", value), fmt.Sprint(value))

		var out bytes.Buffer
		slog.New(slog.NewTextHandler(&out, nil)).Info("text", "key", value, slog.Group("g", "key", value))
		slog.New(slog.NewJSONHandler(&out, nil)).Info("json", "key", value, slog.Group("g", "key", value))
		check(fmt.Sprintf("slog of %T", value), out.String())
	}

	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q", "%d", "%100v"} {
		for _, value := range []any{k, *k} {
			if got := fmt.Sprintf(format, value); got != vectorFingerprint {
				t.Errorf("%s of %T = %q, want the fingerprint", format, value, got)
			}
		}
	}
}

// The mode is fixed when a program starts, so the test runs itself again.
func TestDeriveInFIPSMode(t *testing.T) {
	const child = "BOK_TEST_FIPS_CHILD"
	if os.Getenv(child) != "" {
		if k, err := Derive(vectorSecret()); err == nil || k != nil {
			t.Fatal("Derive works in FIPS mode")
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDeriveInFIPSMode$")
	cmd.Env = append(os.Environ(), child+"=1", "GODEBUG=fips140=only")
	out, err := cmd.CombinedOutput()
	if bytes.Contains(out, []byte("panic: fips140: ")) {
		t.Skipf("no FIPS mode on this platform: %s", out)
	}
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestConcurrentUse(t *testing.T) {
	k := vectorKey(t)
	dest := netip.MustParseAddrPort("203.0.113.10:23817")
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			sealed, opened := make([]byte, 0, 5000), make([]byte, 0, 5000)
			for i := range 200 {
				// Sizes on both sides of the scratch capacity.
				n := 64 + (g*331+i*97)%4000
				for _, plain := range [][]byte{dataPacket(n), relayedPacket(n)} {
					b := bytes.Clone(plain)
					if !k.Mask(b) || !k.Unmask(b) || !bytes.Equal(b, plain) {
						t.Errorf("masked round trip of %d bytes fails", n)
						return
					}
				}
				nonce := testNonce()
				nonce[0], nonce[1] = byte(g), byte(i)
				e := Envelope{KindPacket, uint32(i), DestHash(dest), pattern(n)}
				datagram, err := k.Seal(sealed, nonce, e, i)
				if err != nil {
					t.Error(err)
					return
				}
				if got, ok := k.Open(opened, datagram); !ok || !equalEnvelope(got, e) {
					t.Errorf("sealed round trip of %d bytes fails", n)
					return
				}
				if k.Fingerprint() != vectorFingerprint {
					t.Error("fingerprint has changed")
					return
				}
			}
		})
	}
	wg.Wait()
}
