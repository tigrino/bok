//go:build linux

package libbok

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/slackhq/nebula/cert"
)

type failureResult struct{ Code, Error string }

// checkFails expects a code and a text that begins with want. Start must refuse the same
// arguments with the same text.
func checkFails(t *testing.T, config, keys, pki, code, want string) {
	t.Helper()
	l := newLibrary(hooks{})
	got := parse[failureResult](t, l.Check(config, keys, pki))
	if got.Code != code || !strings.HasPrefix(got.Error, want) {
		t.Errorf("check: %+v, want %s, %s", got, code, want)
	}
	fd, other := newTun(t)
	defer other.Close()
	if text := l.Start(config, keys, pki, fd, -1); text != got.Error {
		t.Errorf("start: %q, check: %q", text, got.Error)
	}
	l.Stop()
	occupy(t, fd)()
}

func TestPKIArgument(t *testing.T) {
	const refused = "pki: not a JSON object with the texts ca, cert and key"
	id, key := newIdentity(t), newNetworkKey()
	for _, pki := range []string{
		"x", "null", "[]", `"text"`, "1", "{", "{} {}",
		`{"ca": 1}`, `{"ca": ["x"]}`, `{"CA": "x"}`, `{"other": "x"}`, `{"other": null}`,
	} {
		checkFails(t, text(nil), key, pki, "internal", refused)
	}

	// Missing fields and null leave the options of the configuration as they are.
	options, err := json.Marshal(id.options())
	must(t, err)
	for _, pki := range []string{"", "{}", `{"ca": null, "key": null}`} {
		if got := new(Library).Check(with("pki", string(options)), key, pki); strings.Contains(got, `"error"`) {
			t.Errorf("%s: %s", pki, got)
		}
	}
	// The others stay when one is replaced.
	other := newIdentity(t)
	checkFails(t, with("pki", string(options)), key, toJSON(map[string]string{"ca": other.ca}), "cert", "pki.cert: could not find ca")
	// A section that is not a mapping is replaced as well.
	if got := new(Library).Check(with("pki", "text"), key, id.pki()); strings.Contains(got, `"error"`) {
		t.Error(got)
	}
}

func (i identity) options() map[string]string {
	return map[string]string{"ca": i.ca, "cert": i.cert, "key": i.key}
}

func TestCertificateErrors(t *testing.T) {
	ca := newAuthority(t, -hour, year)
	keys := newNodeKeys(t)
	good := ca.sign(t, request{keys: keys})
	expiredCA := newAuthority(t, -3*hour, -hour)
	lateCA := newAuthority(t, hour, year)
	signing := string(cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, make([]byte, 64)))
	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	must(t, err)
	fingerprint, err := func() (string, error) {
		crt, _, err := cert.UnmarshalCertificateFromPEM([]byte(good.cert))
		must(t, err)
		return crt.Fingerprint()
	}()
	must(t, err)

	const notPEM = ": must be a PEM text, not a file"
	broken := strings.Replace(good.cert, "\n", "\nAAAA", 1)
	for _, test := range []struct {
		name       string
		id         identity
		code, want string
	}{
		{"no ca", identity{"", good.cert, good.key}, "ca", "pki.ca: missing"},
		{"ca is a path", identity{"/etc/bok/ca.crt", good.cert, good.key}, "ca", "pki.ca" + notPEM},
		{"ca is not a CA", identity{good.cert, good.cert, good.key}, "ca", "pki.ca: "},
		{"ca is broken", identity{"-----BEGIN NEBULA CERTIFICATE V2-----\nxx", good.cert, good.key}, "ca", "pki.ca: "},
		{"no cert", identity{good.ca, "", good.key}, "cert", "pki.cert: missing"},
		{"cert is a path", identity{good.ca, "phone.crt", good.key}, "cert", "pki.cert" + notPEM},
		{"cert is a CA", identity{good.ca, good.ca, good.key}, "cert", "pki.cert: this is the certificate of a CA"},
		{"cert is broken", identity{good.ca, broken, good.key}, "cert", "pki.cert: "},
		{"cert is a key", identity{good.ca, good.key, good.key}, "cert", "pki.cert: "},
		{"two certs", identity{good.ca, good.cert + good.cert, good.key}, "cert", "pki.cert: more than one certificate of the same version"},
		{"another ca", identity{newIdentity(t).ca, good.cert, good.key}, "cert", "pki.cert: could not find ca"},
		{"no key", identity{good.ca, good.cert, ""}, "key", "pki.key: missing"},
		{"key is a path", identity{good.ca, good.cert, "/etc/bok/phone.key"}, "key", "pki.key" + notPEM},
		{"key in a module", identity{good.ca, good.cert, "pkcs11:id=1"}, "key", "pki.key" + notPEM},
		{"another key", identity{good.ca, good.cert, newIdentity(t).key}, "key", "pki.key: "},
		{"key of a CA", identity{good.ca, good.cert, signing}, "key", "pki.key: "},
		{"key of another curve", identity{good.ca, good.cert, string(cert.MarshalPrivateKeyToPEM(cert.Curve_P256, p256.Bytes()))}, "key", "pki.key: "},
		{"expired", ca.sign(t, request{from: -hour / 2, to: -hour / 4}), "cert_expired", "pki.cert: the certificate has expired on 20"},
		{"not yet valid", ca.sign(t, request{from: hour / 2, to: hour}), "cert_not_yet_valid", "pki.cert: the certificate is not valid before 20"},
		{"expired ca", expiredCA.sign(t, request{from: -2 * hour, to: -2*hour + hour/2}), "cert_expired", "pki.ca: the certificate of the CA has expired on 20"},
		{"ca not yet valid", lateCA.sign(t, request{from: 2 * hour, to: 3 * hour}), "cert_not_yet_valid", "pki.ca: the certificate of the CA is not valid before 20"},
	} {
		t.Run(test.name, func(t *testing.T) {
			checkFails(t, text(nil), newNetworkKey(), test.id.pki(), test.code, test.want)
		})
	}
	t.Run("block list", func(t *testing.T) {
		blocked := with("pki", `{blocklist: [" `+strings.ToUpper(fingerprint)+`"]}`)
		checkFails(t, blocked, newNetworkKey(), good.pki(), "cert", "pki.cert: certificate is in the block list")
	})
	t.Run("not a text", func(t *testing.T) {
		for _, value := range []string{"1", "[-----BEGIN]", "{-----BEGIN: 1}"} {
			checkFails(t, with("pki", "{ca: "+value+"}"), newNetworkKey(), "", "ca", "pki.ca"+notPEM)
		}
		checkFails(t, with("pki", "{ca: null}"), newNetworkKey(), "", "ca", "pki.ca: missing")
	})
}

func TestTwoVersions(t *testing.T) {
	ca := newAuthority(t, -hour, year)
	keys := newNodeKeys(t)
	sign := func(r request) string { return ca.sign(t, r).cert }
	v1 := sign(request{version: cert.Version1, keys: keys, name: "one"})
	v2 := sign(request{keys: keys, name: "two"})
	id := ca.sign(t, request{keys: keys})
	name := func(crt string) string {
		id.cert = crt
		got := parse[checkResult](t, newLibrary(hooks{}).Check(text(nil), newNetworkKey(), id.pki()))
		return got.Certificate.Name + got.Error
	}
	for crt, want := range map[string]string{v1: "one", v2: "two", v1 + v2: "two", v2 + v1: "two"} {
		if got := name(crt); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	fails := func(crt, code, want string) {
		t.Helper()
		id.cert = crt
		checkFails(t, text(nil), newNetworkKey(), id.pki(), code, want)
	}
	// Both are checked, not only the one that is used.
	fails(sign(request{version: cert.Version1, keys: keys, to: -hour / 4})+v2, "cert_expired", "pki.cert: ")
	const apart = "pki.cert: the certificates of the two versions do not belong together"
	fails(sign(request{version: cert.Version1})+v2, "cert", apart)
	fails(sign(request{version: cert.Version1, keys: keys, network: "10.20.30.8/24"})+v2, "cert", apart)
}
