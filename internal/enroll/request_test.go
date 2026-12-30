package enroll

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/slackhq/nebula/cert"
)

func TestNewRequest(t *testing.T) {
	a, stateA := newPhone(t, "")
	b, stateB := newPhone(t, "")
	if a.NodeKey == b.NodeKey || a.encryptionKey == b.encryptionKey || stateA == stateB {
		t.Fatal("keys are used twice")
	}
	if len(a.Text()) != 102 {
		t.Errorf("request with %d characters", len(a.Text()))
	}

	// The same node key, but always a new encryption key.
	s, err := readState(stateA)
	if err != nil {
		t.Fatal(err)
	}
	key := string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, s.nodeKey.Bytes()))
	c, stateC := newPhone(t, key)
	if c.NodeKey != a.NodeKey || c.encryptionKey == a.encryptionKey {
		t.Fatal("wrong keys with an existing node key")
	}
	again, err := readState(stateC)
	if err != nil || !again.existingKey || s.existingKey {
		t.Fatalf("existing key %v and %v, %v", s.existingKey, again.existingKey, err)
	}
}

func TestNewRequestRefuses(t *testing.T) {
	random := make([]byte, 64)
	rand.Read(random)
	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const text = "node key: not a private key for Curve25519"
	for name, key := range map[string]string{
		"other text": "x",
		"space":      " ",
		"P256":       string(cert.MarshalPrivateKeyToPEM(cert.Curve_P256, p256.Bytes())),
		"public key": string(cert.MarshalPublicKeyToPEM(cert.Curve_CURVE25519, random[:32])),
		"CA key":     string(cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, random)),
		"short":      string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, random[:31])),
		"long":       string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, random[:33])),
	} {
		t.Run(name, func(t *testing.T) {
			r, state, err := NewRequest("phone", key)
			wantError(t, err, codeKey, text)
			if r != nil || state != "" {
				t.Fatal("result with an error")
			}
			_, _, err = NewRequest("a\nb", key)
			wantError(t, err, codeName, "name: not allowed")
		})
	}
	r, state, err := NewRequest("a\nb", "")
	wantError(t, err, codeName, "name: not allowed")
	if r != nil || state != "" {
		t.Fatal("result with an error")
	}
}

func TestParseRequest(t *testing.T) {
	r, _ := newPhone(t, "")
	raw := r.binary()
	named := func(name string) []byte {
		return append(append(slices.Clone(raw[:64]), byte(len(name))), name...)
	}
	for name, c := range map[string]struct {
		binary []byte
		err    string
	}{
		"valid":             {binary: raw},
		"shortest name":     {binary: named("x")},
		"longest name":      {binary: named(strings.Repeat("\U0001f600", 63) + "x")},
		"empty":             {err: "damaged"},
		"no name":           {binary: named(""), err: "content: name not allowed"},
		"name too long":     {binary: named(strings.Repeat("\U0001f600", 62) + "\u20ac\u20ac"), err: "content: name not allowed"},
		"65 characters":     {binary: named(strings.Repeat("x", 65)), err: "content: name not allowed"},
		"line break":        {binary: named("a\nb"), err: "content: name not allowed"},
		"direction of text": {binary: named("a\u202eb"), err: "content: name not allowed"},
		"invalid UTF-8":     {binary: named("a\xff"), err: "content: name not allowed"},
		"one byte more":     {binary: append(slices.Clone(raw), 'x'), err: "damaged"},
		"one byte less":     {binary: raw[:len(raw)-1], err: "damaged"},
		"only the keys":     {binary: raw[:64], err: "damaged"},
		"node key zero":     {binary: append(make([]byte, 32), raw[32:]...), err: "damaged"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ParseRequest(encodeText(wordRequest, c.binary))
			if c.err != "" {
				wantError(t, err, codeFormat, c.err)
				return
			}
			if err != nil || !bytes.Equal(got.binary(), c.binary) {
				t.Fatalf("%+v, %v", got, err)
			}
		})
	}
	for text, want := range map[string][2]string{
		"":                         {codeFormat, "not a request of Bok"},
		"bokrep1:" + r.Text()[8:]:  {codeFormat, "not a request of Bok"},
		"bokreq2:" + r.Text()[8:]:  {codeVersion, "made for another version of Bok"},
		r.Text() + "=":             {codeFormat, "damaged"},
		strings.Repeat(" ", 1<<17): {codeFormat, "longer than 64 KiB"},
	} {
		_, err := ParseRequest(text)
		wantError(t, err, want[0], want[1])
	}
}

// The points of low order, also in the forms that are not reduced.
func TestLowOrder(t *testing.T) {
	r, _ := newPhone(t, "")
	last := func(b byte) []byte { return append(append([]byte{b}, bytes.Repeat([]byte{0xff}, 30)...), 0x7f) }
	keys := [][]byte{
		make([]byte, 32), append([]byte{1}, make([]byte, 31)...),
		fromHex(t, "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
		fromHex(t, "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
		last(0xec), last(0xed), last(0xee),
	}
	for _, key := range keys {
		for _, high := range []byte{0, 0x80} { // X25519 ignores this bit
			for _, at := range []int{0, 32} {
				raw := r.binary()
				copy(raw[at:], key)
				raw[at+31] |= high
				_, err := ParseRequest(encodeText(wordRequest, raw))
				wantError(t, err, codeFormat, "damaged")
			}
		}
	}
	for _, key := range [][]byte{append([]byte{9}, make([]byte, 31)...), last(0xeb), r.NodeKey[:]} {
		if lowOrder([32]byte(key)) {
			t.Errorf("%x refused", key)
		}
	}
}

// Every changed bit is refused or gives another hash and therefore another code.
func TestChangedRequest(t *testing.T) {
	r, _ := newPhone(t, "")
	raw := r.binary()
	seen := map[[32]byte]string{r.hash: "original"}
	for i := range raw {
		for bit := range 8 {
			changed := slices.Clone(raw)
			changed[i] ^= 1 << bit
			got, err := ParseRequest(encodeText(wordRequest, changed))
			if err != nil {
				checkErrorText(t, err)
				continue
			}
			place := fmt.Sprintf("byte %d, bit %d", i, bit)
			if other, ok := seen[got.hash]; ok {
				t.Errorf("%s: same hash as %s", place, other)
			}
			seen[got.hash] = place
			// One for each field, because a code takes 10 ms.
			if bit == 0 && (i == 0 || i == 32 || i == 65) && SameCheck(got.Check(), r.Check()) {
				t.Errorf("%s: same code", place)
			}
		}
	}
	text := r.Text()
	for i := range text {
		if _, err := ParseRequest(text[:i]); err == nil {
			t.Errorf("accepted after %d characters", i)
		}
	}
}

func TestState(t *testing.T) {
	ca := newAuthority(t, cert.Version2, nil)
	r, state := newPhone(t, "")
	reply := mustSeal(t, r, ca.reply(t, r), ca.key)
	raw := fromText(t, state, "bokstate1:")
	edit := func(f func(b []byte) []byte) string {
		return encodeText(wordState, f(slices.Clone(raw)))
	}
	for name, state := range map[string]string{
		"empty":           "",
		"request":         r.Text(),
		"other version":   "bokstate2:" + state[10:],
		"too long":        state + strings.Repeat(" ", maxText),
		"padding":         state + "=",
		"unknown flag":    edit(func(b []byte) []byte { b[0] = 2; return b }),
		"one byte more":   edit(func(b []byte) []byte { return append(b, 'x') }),
		"one byte less":   edit(func(b []byte) []byte { return b[:len(b)-1] }),
		"no name":         edit(func(b []byte) []byte { b[65] = 0; return b[:66] }),
		"name with a tab": edit(func(b []byte) []byte { b[66] = '\t'; return b }),
	} {
		t.Run(name, func(t *testing.T) {
			// Also with a reply that is refused by the next step.
			for _, reply := range []string{reply, "x"} {
				_, err := Open(state, reply, "")
				wantError(t, err, codeInternal, "state: damaged")
			}
		})
	}
	for i := range state {
		_, err := Open(state[:i], reply, "")
		wantError(t, err, codeInternal, "state: damaged")
	}
	// A state opens every reply for its request, as often as needed.
	for range 2 {
		mustOpen(t, "\n"+state+"\n", reply, "")
	}
	second := ca.reply(t, r)
	second.Config = "bok: {}\n"
	if o := mustOpen(t, state, mustSeal(t, r, second, ca.key), ""); o.Config != second.Config {
		t.Fatal("another configuration")
	}
}
