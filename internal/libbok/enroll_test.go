//go:build linux

package libbok

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"

	"github.com/tigrino/bok/internal/codec"
	"github.com/tigrino/bok/internal/enroll"
)

type requestResult struct {
	Request, Check, State string
	Code, Error           string
}

type openResult struct {
	Network, Config, Keys string
	CACheck               string `json:"ca_check"`
	Known                 bool
	Created               time.Time
	PKI                   struct{ CA, Cert, Key string }
	Code, Error           string
}

// answer does what "bok enroll" does.
func (a *authority) answer(t testing.TB, request, config, key string, others ...*authority) string {
	t.Helper()
	r, err := enroll.ParseRequest(request)
	must(t, err)
	id := a.sign(t, signRequest(r))
	crt, _, err := cert.UnmarshalCertificateFromPEM([]byte(id.cert))
	must(t, err)
	secret, err := codec.DecodeKey(key)
	must(t, err)
	p := &enroll.Reply{
		Created: time.Unix(1798588800, 0), CAs: []cert.Certificate{a.crt}, Cert: crt,
		NetworkKeys: [][codec.KeyLen]byte{secret}, Config: config,
	}
	for _, other := range others {
		p.CAs = append(p.CAs, other.crt)
	}
	text, err := r.Seal(p, a.key)
	must(t, err)
	return text
}

func signRequest(r *enroll.Request) request {
	return request{name: r.Name, keys: &nodeKeys{public: r.NodeKey[:]}}
}

func (l *Library) mustRequest(t testing.TB, nodeKey string) requestResult {
	t.Helper()
	r := parse[requestResult](t, l.EnrollRequest("phone", nodeKey))
	if r.Error != "" {
		t.Fatal(r.Error)
	}
	return r
}

func TestEnrol(t *testing.T) {
	l := newLibrary(hooks{})
	ca, next := newAuthority(t, -hour, year), newAuthority(t, -hour, year)
	// Longer than the other texts in results, which are cut.
	key, config := newNetworkKey(), text(nil)+strings.Repeat("# <comment> & \u00fc\n", 1500)
	r := l.mustRequest(t, "")
	parsed, err := enroll.ParseRequest(r.Request)
	must(t, err)
	if parsed.Name != "phone" || !enroll.SameCheck(parsed.Check(), r.Check) || !strings.HasPrefix(r.State, "bokstate1:") {
		t.Fatalf("request %s, code %s", r.Request, r.Check)
	}
	reply := ca.answer(t, r.Request, config, key, next)

	// The first enrolment, then the same reply for a network that the phone knows.
	var o openResult
	for _, known := range []string{"", next.pem + ca.pem} {
		o = parse[openResult](t, l.EnrollOpen(r.State, reply, known))
		if o.Error != "" {
			t.Fatal(o.Error)
		}
		if o.Known != (known != "") || o.Network != "test-ca" || o.CACheck != enroll.CACheck(ca.crt) ||
			o.Created != time.Unix(1798588800, 0).UTC() || o.Config != config || o.Keys != key+"\n" || o.PKI.CA != ca.pem+next.pem {
			t.Fatalf("known %v, network %q, code %s, created %v", o.Known, o.Network, o.CACheck, o.Created)
		}
	}
	id := identity{o.PKI.CA, o.PKI.Cert, o.PKI.Key}
	checked := parse[checkResult](t, l.Check(o.Config, o.Keys, id.pki()))
	if checked.Error != "" || checked.Certificate.Name != "phone" {
		t.Fatalf("Check refuses the result: %+v", checked)
	}

	// A renewal with the same node key.
	again := l.mustRequest(t, o.PKI.Key)
	renewed := parse[openResult](t, l.EnrollOpen(again.State, next.answer(t, again.Request, "", key), o.PKI.CA))
	if renewed.Error != "" || !renewed.Known || renewed.PKI.Key != o.PKI.Key || renewed.PKI.CA != next.pem || renewed.Config != "" {
		t.Fatalf("renewal: %s", renewed.Error)
	}
}

func TestEnrolErrors(t *testing.T) {
	l := newLibrary(hooks{})
	ca, foreign := newAuthority(t, -hour, year), newAuthority(t, -hour, year)
	key := newNetworkKey()
	r, other := l.mustRequest(t, ""), l.mustRequest(t, "")
	known := l.mustRequest(t, ca.sign(t, request{}).key)
	reply := ca.answer(t, r.Request, "", key)

	refused := func(name, result, code, text string) {
		t.Helper()
		if got, want := result, failure(code, text); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	refused("name", l.EnrollRequest("a\nb", ""), "name", "name: not allowed")
	refused("no name", l.EnrollRequest("", ""), "name", "name: not allowed")
	refused("node key", l.EnrollRequest("phone", "x"), "key", "node key: not a private key for Curve25519")

	refused("another text", l.EnrollOpen(r.State, "x", ""), "format", "not a reply of Bok")
	refused("no reply", l.EnrollOpen(r.State, "", ""), "format", "not a reply of Bok")
	refused("damaged", l.EnrollOpen(r.State, reply[:len(reply)-4], ""), "format", "damaged")
	refused("too long", l.EnrollOpen(r.State, strings.Repeat("x", 10<<20), ""), "format", "longer than 64 KiB")
	refused("version", l.EnrollOpen(r.State, "bokrep2"+reply[7:], ""), "version", "made for another version of Bok")
	refused("another request", l.EnrollOpen(other.State, reply, ""), "other_device", "made for another request")
	refused("foreign CA", l.EnrollOpen(r.State, reply, foreign.pem), "other_ca", "not signed by a CA of this network")
	refused("no known_ca", l.EnrollOpen(known.State, ca.answer(t, known.Request, "", key), ""), "other_ca",
		"known_ca is needed for a request with an existing node key")
	refused("known_ca", l.EnrollOpen(r.State, reply, "x"), "ca", "known_ca: not usable")
	refused("state", l.EnrollOpen("x", reply, ""), "internal", "state: damaged")

	// Errors that Open never returns.
	refused("other error", enrollFailure(errFor("x")), "internal", "internal error: x")
	refused("no code", noCode(), "internal", "internal error: no code")
}

type errFor string

func (e errFor) Error() string { return string(e) }

// The name of the CA comes from an attacker at the first enrolment.
func TestEnrolNetworkName(t *testing.T) {
	l := newLibrary(hooks{})
	for name, want := range map[string]string{
		"a\x1b[2J\u202eb":                       "a\ufffd[2J\ufffdb",
		" a\u2800b":                             "\ufffda\ufffdb",
		strings.Repeat("x", 70):                 strings.Repeat("x", 64),
		"bok1:" + strings.Repeat("A", 43) + "=": "bok1:(hidden)",
	} {
		ca := newAuthority(t, -hour, year)
		tbs := cert.TBSCertificate{
			Version: cert.Version2, Name: name, IsCA: true,
			NotBefore: ca.crt.NotBefore(), NotAfter: ca.crt.NotAfter(), PublicKey: ca.crt.PublicKey(),
		}
		var err error
		ca.crt, err = tbs.Sign(nil, cert.Curve_CURVE25519, ca.key)
		must(t, err)
		r := l.mustRequest(t, "")
		if o := parse[openResult](t, l.EnrollOpen(r.State, ca.answer(t, r.Request, "", newNetworkKey()), "")); o.Network != want {
			t.Errorf("network %q, want %q", o.Network, want)
		}
	}
}

// TestEnrolWithNode: the functions do not depend on the node and do not disturb it.
func TestEnrolWithNode(t *testing.T) {
	n := newTestNode(t, hooks{})
	n.mustStart()
	log := n.logText()
	ca := newAuthority(t, -hour, year)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			r := parse[requestResult](t, n.EnrollRequest("phone", ""))
			reply := ca.answer(t, r.Request, "", n.key)
			if o := parse[openResult](t, n.EnrollOpen(r.State, reply, ca.pem)); o.Error != "" || !o.Known {
				t.Errorf("known %v, error %q", o.Known, o.Error)
			}
			if o := parse[openResult](t, n.EnrollOpen(r.State, reply, n.id.ca)); o.Code != "other_ca" {
				t.Errorf("code %q", o.Code)
			}
		})
	}
	wg.Wait()
	if n.state() != running || n.logText() != log {
		t.Errorf("state %s, new lines in the log: %q", n.state(), strings.TrimPrefix(n.logText(), log))
	}
}

// TestEnrolSecrets plants keys in every argument. They may only appear in the fields that
// are made for them.
func TestEnrolSecrets(t *testing.T) {
	planted, parts := secrets(t)
	l := newLibrary(hooks{})
	ca := newAuthority(t, -hour, year)
	key := newNetworkKey()
	r := l.mustRequest(t, "")
	reply := ca.answer(t, r.Request, "", key)
	planted = append(planted, r.State)
	// The state begins with the node key. Behind the first byte, base64 has other limits.
	parts = append(parts, r.State[12:32], r.State[60:80], key[5:25])
	search := func(where, result string) {
		t.Helper()
		for i, part := range parts {
			if strings.Contains(result, part) {
				t.Errorf("secret %d in the result of %s: %s", i, where, result)
			}
		}
	}
	for i, secret := range planted {
		search("the request, name", l.EnrollRequest(secret, ""))
		if i != 2 { // a valid node key belongs into the state
			search("the request, node key", l.EnrollRequest("phone", secret))
		}
		search("the reply, state", l.EnrollOpen(secret+"x", reply, ""))
		search("the reply, reply", l.EnrollOpen(r.State, secret, ""))
		search("the reply, reply", l.EnrollOpen(r.State, "bokrep1:"+secret, ""))
		search("the reply, known_ca", l.EnrollOpen(r.State, reply, secret))
	}

	// Without the fields for them, a success shows no secret either.
	o := parse[openResult](t, l.EnrollOpen(r.State, reply, ""))
	node := strings.Split(o.PKI.Key, "\n")[1]
	parts = append(parts, node[:20])
	result := l.EnrollOpen(r.State, reply, "")
	if strings.Count(result, key) != 1 || strings.Count(result, node) != 1 {
		t.Error("a key is missing or appears twice")
	}
	search("a success", strings.NewReplacer(key, "", node, "").Replace(result))
	search("a new request", strings.Replace(toJSON(r), r.State, "", 1))
}

// TestInviteOpen: the protection against a replaced file depends on scanned.
func TestInviteOpen(t *testing.T) {
	l := newLibrary(hooks{})
	ca, foreign := newAuthority(t, -hour, year), newAuthority(t, -hour, year)
	key := newNetworkKey()
	secret, err := codec.DecodeKey(key)
	must(t, err)
	id := ca.sign(t, request{name: "phone"})
	crt, _, err := cert.UnmarshalCertificateFromPEM([]byte(id.cert))
	must(t, err)
	private, _, _, err := cert.UnmarshalPrivateKeyFromPEM([]byte(id.key))
	must(t, err)
	i := &enroll.Invitation{Reply: enroll.Reply{
		Created: time.Unix(1798588800, 0), CAs: []cert.Certificate{ca.crt}, Cert: crt,
		NetworkKeys: [][codec.KeyLen]byte{secret}, Config: text(nil),
	}, NodeKey: [32]byte(private)}
	open, err := i.Text(ca.key)
	must(t, err)
	file, password, err := i.SealFile(ca.key)
	must(t, err)

	for name, c := range map[string]struct {
		text            string
		scanned         bool
		password, known string
		code            string
	}{
		"scanned":               {open, true, "", "", ""},
		"scanned, known":        {open, true, "", ca.pem, ""},
		"file":                  {file, false, password, "", ""},
		"file, known":           {file, false, password, ca.pem, ""},
		"open text from a file": {open, false, "", "", "not_encrypted"},
		"file, foreign":         {file, false, password, foreign.pem, "other_ca"},
		"no password":           {file, false, "", "", "password_needed"},
		"wrong password":        {file, false, "0000-0000-0000-0000", "", "password_wrong"},
		"not an invitation":     {"x", true, "", "", "format"},
	} {
		o := parse[openResult](t, l.InviteOpen(c.text, c.scanned, c.password, c.known))
		if o.Code != c.code {
			t.Errorf("%s: code %q, %s", name, o.Code, o.Error)
		}
		if c.code == "" && (o.Known != (c.known != "") || o.Keys != key+"\n" || o.PKI.CA != ca.pem || o.PKI.Cert != id.cert ||
			o.PKI.Key != id.key || o.Config != i.Config || o.Network != "test-ca" || o.Created != i.Created.UTC()) {
			t.Errorf("%s: another content", name)
		}
	}
}
