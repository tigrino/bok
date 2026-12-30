package enroll

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/slackhq/nebula/cert"
)

// Whatever is printed or logged by mistake must not show a key.
func TestSecretsAreNotPrinted(t *testing.T) {
	ca := newAuthority(t, cert.Version2, nil)
	r, state := newPhone(t, "")
	p := ca.reply(t, r)
	for i := range p.NetworkKeys[0] {
		p.NetworkKeys[0][i] = byte(0x90 + i)
	}
	o := mustOpen(t, state, mustSeal(t, r, p, ca.key), "")
	private, _, _, err := cert.UnmarshalPrivateKeyFromPEM([]byte(o.NodeKey))
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	loggers := []*slog.Logger{slog.New(slog.NewTextHandler(&out, nil)), slog.New(slog.NewJSONHandler(&out, nil))}
	type nested struct {
		O  Opened
		P  *Opened
		R  Reply
		M  map[string]*Reply
		E  any
		RQ *Request
	}
	all := nested{O: *o, P: o, R: *p, M: map[string]*Reply{"x": p}, E: []any{*o, p}, RQ: r}
	for _, v := range []any{o, *o, &o.Reply, o.Reply, p, *p, all, &all, []*Opened{o}, r, *r} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%c", "%t", "%T"} {
			fmt.Fprintf(&out, verb+"\n", v)
		}
		fmt.Fprintln(&out, v)
		for _, l := range loggers {
			l.Info("message", "value", v)
			l.With("value", v).WithGroup("group").Info("message", slog.Any("value", v))
		}
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(data)
	}
	if n := strings.Count(out.String(), withheld); n < 50 {
		t.Errorf("only %d values were printed", n)
	}

	text := strings.ToLower(out.String())
	for _, secret := range [][]byte{private, p.NetworkKeys[0][:]} {
		// Eight bytes from the middle are enough to recognise it.
		part := secret[9:18]
		for name, form := range map[string]string{
			"hex":     hex.EncodeToString(part),
			"base64":  base64.StdEncoding.EncodeToString(part),
			"decimal": strings.Trim(fmt.Sprint(part), "[]"),
			"list":    strings.ReplaceAll(strings.Trim(fmt.Sprint(part), "[]"), " ", ","),
			"Go":      strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", part), "[]byte{"), "}"),
		} {
			if strings.Contains(text, strings.ToLower(form)) {
				t.Errorf("a key is printed in the form %s", name)
			}
		}
		// Not in lower case, because ToLower turns all bytes that are not UTF-8 into the same
		// character, and the public keys are printed as well.
		if bytes.Contains(out.Bytes(), part) {
			t.Error("a key is printed in the form raw")
		}
	}
	if strings.Contains(text, "private key") {
		t.Error("the private key is printed")
	}
}

// The names, the known CA and the state contain a mark that no error may show.
func TestErrorsContainNoInput(t *testing.T) {
	const mark = "MARKER"
	rename := func(tbs *cert.TBSCertificate) { tbs.Name = mark; tbs.Groups = []string{mark} }
	for name, version := range testVersions {
		t.Run(name, func(t *testing.T) {
			s := newScene(t, version)
			s.ca, s.foreign = newAuthority(t, version, rename), newAuthority(t, version, rename)
			for _, f := range s.faults() {
				a := s.attempt(t)
				a.reply.Config = mark
				a.reply.Cert = s.ca.issue(t, s.request.NodeKey, rename)
				f.apply(t, a)
				_, err := a.open(t)
				checkErrorText(t, err)
				if text := fmt.Sprintf("%v %+v %#v", err, err, err); strings.Contains(text, mark) {
					t.Errorf("%s: %s", f.name, text)
				}
			}
		})
	}
	for _, text := range []string{mark, "bokreq1:" + mark + "!", "bokreq" + mark + ":", "bokreq7:" + mark} {
		_, err := ParseRequest(text)
		checkErrorText(t, err)
	}
	_, _, err := NewRequest(mark+"\n", "")
	wantError(t, err, codeName, "name: not allowed")
	_, _, err = NewRequest("phone", mark)
	wantError(t, err, codeKey, "node key: not a private key for Curve25519")
}
