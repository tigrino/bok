package enroll

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
)

func newInvitation(tb testing.TB, ca authority, others ...authority) *Invitation {
	tb.Helper()
	var i Invitation
	rand.Read(i.NodeKey[:])
	s, err := newState(false, i.NodeKey[:], make([]byte, 32), "phone")
	if err != nil {
		tb.Fatal(err)
	}
	i.Reply = *ca.reply(tb, s.request, others...)
	return &i
}

// form writes an invitation with form 0 without any check. The content is changed before it
// is signed.
func (i *Invitation) form(tb testing.TB, key ed25519.PrivateKey, label string, edit func([]byte) []byte) string {
	tb.Helper()
	content := change(edit, contentOf(tb, &Request{hash: i.NodeKey}, &i.Reply))
	signature, err := key.Sign(nil, content, &ed25519.Options{Context: label})
	if err != nil {
		tb.Fatal(err)
	}
	return encodeText(wordInvite, slices.Concat([]byte{0}, content, signature))
}

func TestInvitation(t *testing.T) {
	for name, version := range testVersions {
		t.Run(name, func(t *testing.T) {
			ca, second := newAuthority(t, version, nil), newAuthority(t, version, nil)
			i := newInvitation(t, ca, second)
			i.Created = i.Created.Add(time.Millisecond)
			open, err := i.Text(ca.key)
			if err != nil {
				t.Fatal(err)
			}
			file, password, err := i.SealFile(ca.key)
			if err != nil {
				t.Fatal(err)
			}
			if !regexp.MustCompile(`^([0-9A-HJKMNP-TV-Z]{4}-){3}[0-9A-HJKMNP-TV-Z]{4}$`).MatchString(password) {
				t.Error("form of the password")
			}
			again, other, err := i.SealFile(ca.key)
			if err != nil || again == file || other == password {
				t.Error("the same file or password twice")
			}
			i.Created = i.Created.Truncate(time.Second)
			for _, known := range []string{"", ca.pem(t), second.pem(t) + ca.pem(t)} {
				for _, c := range []struct {
					text     string
					scanned  bool
					password string
				}{
					{open, true, ""}, {open, true, "ignored"}, {file, false, password}, {file, true, password},
					{file, false, " " + strings.ToLower(strings.ReplaceAll(password, "-", " "))}, {file[:50] + "\r\n  " + file[50:], false, password},
				} {
					o, err := OpenInvitation(c.text, c.scanned, c.password, known)
					if err != nil {
						t.Fatal(err)
					}
					equalReply(t, &o.Reply, &i.Reply)
					if o.Known != (known != "") || fingerprint(t, o.Signer) != fingerprint(t, ca) ||
						o.NodeKey != string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, i.NodeKey[:])) {
						t.Error("known, signer or node key")
					}
				}
			}
		})
	}
}

func TestInvitationErrors(t *testing.T) {
	ca, foreign := newAuthority(t, cert.Version2, nil), newAuthority(t, cert.Version2, nil)
	i, theirs := newInvitation(t, ca), newInvitation(t, foreign)
	text, err := i.Text(ca.key)
	if err != nil {
		t.Fatal(err)
	}
	file, password, err := i.SealFile(ca.key)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPassword, _ := i.SealFile(ca.key)
	request, _ := newPhone(t, "")
	reply := mustSeal(t, request, ca.reply(t, request), ca.key)
	sealed := fromText(t, file, "bokinv1:")
	reform := func(form byte) string { return encodeText(wordInvite, append([]byte{form}, sealed[1:]...)) }
	otherKey := *i
	otherKey.NodeKey[7] ^= 1
	twice := *i
	twice.NetworkKeys = append(slices.Clone(i.NetworkKeys), i.NetworkKeys[0])
	noIssuer := *i
	noIssuer.CAs = []cert.Certificate{foreign.Certificate}
	isCA := *i
	isCA.Cert = ca.Certificate
	last := func(b []byte) []byte { return append(b[:len(b)-1:len(b)-1], b[len(b)-1]^1) }
	const notEncrypted = "the invitation is not encrypted, it must be scanned from the screen"
	const wrong = "wrong password, or the invitation is damaged"
	const otherCA = "not signed by a CA of this network"

	for name, c := range map[string]struct {
		text       string
		scanned    bool
		password   string
		known      string
		code, want string
	}{
		"empty":                {"", true, "", "", codeFormat, "not an invitation of Bok"},
		"reply":                {reply, true, "", "", codeFormat, "not an invitation of Bok"},
		"part":                 {"bokpart1:AAAA:1/1:" + text, true, "", "", codeFormat, "not an invitation of Bok"},
		"too long":             {text + strings.Repeat(" ", maxText), true, "", "", codeFormat, "longer than 64 KiB"},
		"version":              {"bokinv2:" + text[8:], true, "", "", codeVersion, "made for another version of Bok"},
		"nothing":              {"bokinv1:", true, "", "", codeFormat, "damaged"},
		"unknown form":         {reform(2), true, password, "", codeFormat, "damaged"},
		"short file":           {encodeText(wordInvite, sealed[:32]), false, password, "", codeFormat, "damaged"},
		"shortest file":        {encodeText(wordInvite, sealed[:33]), false, password, "", codePasswordWrong, wrong},
		"not scanned":          {text, false, "", "", codeNotEncrypted, notEncrypted},
		"not scanned, known":   {text, false, password, ca.pem(t), codeNotEncrypted, notEncrypted},
		"no password":          {file, false, "", "", codePasswordNeeded, "the invitation needs a password"},
		"no password, scanned": {file, true, "", "", codePasswordNeeded, "the invitation needs a password"},
		"wrong password":       {file, false, otherPassword, "", codePasswordWrong, wrong},
		"short password":       {file, false, password[:18], "", codePasswordWrong, wrong},
		"no letter of it":      {file, false, "U" + password[1:], "", codePasswordWrong, wrong},
		"changed file":         {encodeText(wordInvite, last(slices.Clone(sealed))), false, password, "", codePasswordWrong, wrong},
		"file as open":         {reform(0), true, "", "", codeFormat, ""},
		"foreign CA":           {theirs.form(t, foreign.key, inviteLabel, nil), true, "", ca.pem(t), codeOtherCA, otherCA},
		"unusable known CA":    {text, true, "", "x", codeCA, "known_ca: not usable"},
		"signature of a reply": {i.form(t, ca.key, replyLabel, nil), true, "", "", codeOtherCA, otherCA},
		"foreign signature":    {i.form(t, foreign.key, inviteLabel, nil), true, "", ca.pem(t), codeOtherCA, otherCA},
		"other node key":       {otherKey.form(t, ca.key, inviteLabel, nil), true, "", "", codeFormat, "content: certificate belongs to another node key"},
		"repeated key":         {twice.form(t, ca.key, inviteLabel, nil), true, "", "", codeFormat, "content: network key appears twice"},
		"no issuer":            {noIssuer.form(t, ca.key, inviteLabel, nil), true, "", "", codeFormat, "content: CA of the certificate is missing"},
		"zero byte":            {i.form(t, ca.key, inviteLabel, func(b []byte) []byte { return append(b, 0) }), true, "", "", codeFormat, "content: configuration is not a text"},
		"only a signature":     {encodeText(wordInvite, make([]byte, 65)), true, "", "", codeFormat, "content: damaged"},
		"no signature":         {encodeText(wordInvite, make([]byte, 64)), true, "", "", codeFormat, "content: damaged"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := OpenInvitation(c.text, c.scanned, c.password, c.known)
			if c.want == "" {
				checkErrorText(t, err)
				return
			}
			wantError(t, err, c.code, c.want)
		})
	}
	if _, err := Open("", text, ""); err == nil {
		t.Error("an invitation is accepted as a reply")
	}

	// Nothing that a phone refuses is created.
	for name, c := range map[string]struct {
		i    *Invitation
		key  ed25519.PrivateKey
		want string
	}{
		"foreign key": {i, foreign.key, "CA key: does not belong to the CA of the certificate"},
		"no key":      {i, nil, "CA key: does not belong to the CA of the certificate"},
		"node key":    {&otherKey, ca.key, "content: certificate belongs to another node key"},
		"keys":        {&twice, ca.key, "content: network key appears twice"},
	} {
		if _, err := c.i.Text(c.key); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v", name, err)
		}
		if file, password, err := c.i.SealFile(c.key); err == nil || err.Error() != c.want || file != "" || password != "" {
			t.Errorf("%s: %v", name, err)
		}
	}
	large := *i
	large.Config = strings.Repeat("#", 45000)
	if _, err := large.Text(ca.key); err == nil || err.Error() != "the invitation is too large" {
		t.Error(err)
	}
}

// TestInvitationExpired: a network whose certificates have expired must still be recognised,
// because that is when it is renewed.
func TestInvitationExpired(t *testing.T) {
	ca := newAuthority(t, cert.Version2, func(tbs *cert.TBSCertificate) {
		tbs.NotBefore, tbs.NotAfter = time.Now().Add(-48*time.Hour).Truncate(time.Second), time.Now().Add(-24*time.Hour).Truncate(time.Second)
	})
	i := newInvitation(t, ca)
	text, err := i.Text(ca.key)
	if err != nil {
		t.Fatal(err)
	}
	if o, err := OpenInvitation(text, true, "", ca.pem(t)); err != nil || !o.Known {
		t.Error(err)
	}
}

func TestInvitationDamaged(t *testing.T) {
	ca := newAuthority(t, cert.Version2, nil)
	i := newInvitation(t, ca)
	text, err := i.Text(ca.key)
	if err != nil {
		t.Fatal(err)
	}
	binary := fromText(t, text, "bokinv1:")
	for n := range binary {
		for _, b := range [][]byte{binary[:n], slices.Concat(binary[:n], []byte{binary[n] ^ 0x10}, binary[n+1:])} {
			_, err := OpenInvitation(encodeText(wordInvite, b), true, "", ca.pem(t))
			checkErrorText(t, err)
		}
	}
}

func TestParts(t *testing.T) {
	for _, length := range []int{1, 83, 84, 85, 900, 64 * 84} {
		text := "bokinv1:" + strings.Repeat("aB3_", length)
		text = text[:length]
		parts, err := Parts(text)
		if err != nil {
			t.Fatal(err)
		}
		joined := ""
		for n, part := range parts {
			m := regexp.MustCompile(`^bokpart1:([0-9A-HJKMNP-TV-Z]{4}):(\d+)/(\d+):(.{1,84})$`).FindStringSubmatch(part)
			if m == nil || m[2] != fmt.Sprint(n+1) || m[3] != fmt.Sprint(len(parts)) || !strings.HasPrefix(parts[0], "bokpart1:"+m[1]) || len(part) > 104 {
				t.Fatalf("part %q", part)
			}
			joined += m[4]
		}
		if joined != text || len(parts) != (length+83)/84 {
			t.Errorf("length %d", length)
		}
	}
	if _, err := Parts(strings.Repeat("a", 64*84+1)); err == nil {
		t.Error("more than 64 parts")
	}
}

func TestInvitationIsNotPrinted(t *testing.T) {
	i := newInvitation(t, newAuthority(t, cert.Version2, nil))
	for _, text := range []string{fmt.Sprint(*i), fmt.Sprintf("%+v %#v %x", i, *i, *i)} {
		if strings.Contains(text, fmt.Sprintf("%x", i.NodeKey[:4])) || strings.Contains(text, fmt.Sprint(i.NodeKey[0], i.NodeKey[1], i.NodeKey[2])) {
			t.Error("the private key is printed")
		}
	}
	if text, err := i.MarshalText(); err != nil || !bytes.Equal(text, []byte(withheld)) {
		t.Error("the content is written as text")
	}
}
