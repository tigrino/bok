package names

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
)

const day = 24 * time.Hour

// start is the present time in the tests.
var start = time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)

func must[T any](t testing.TB) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// authority is a CA.
type authority struct {
	t   testing.TB
	crt cert.Certificate
	key []byte
}

func newAuthority(t testing.TB, version cert.Version, curve cert.Curve) *authority {
	t.Helper()
	a := &authority{t: t}
	var public []byte
	if curve == cert.Curve_P256 {
		key := must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
		a.key, public = must[[]byte](t)(key.Bytes()), must[[]byte](t)(key.PublicKey.Bytes())
	} else {
		var err error
		if public, a.key, err = ed25519.GenerateKey(rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	tbs := &cert.TBSCertificate{
		Version: version, Name: "example-ca", IsCA: true, Curve: curve, PublicKey: public,
		NotBefore: start.Add(-1000 * day), NotAfter: start.Add(5000 * day),
	}
	a.crt = must[cert.Certificate](t)(tbs.Sign(nil, curve, a.key))
	return a
}

func newCA(t testing.TB) *authority { return newAuthority(t, cert.Version2, cert.Curve_CURVE25519) }

func (a *authority) pool() *cert.CAPool {
	p := cert.NewCAPool()
	if err := p.AddCA(a.crt); err != nil {
		a.t.Fatal(err)
	}
	return p
}

// sign returns a certificate that is valid from and to these numbers of days from start.
func (a *authority) sign(name, networks string, from, to float64, change ...func(*cert.TBSCertificate)) cert.Certificate {
	a.t.Helper()
	at := func(days float64) time.Time {
		return start.Add(time.Duration(days * float64(day))).Truncate(time.Second)
	}
	tbs := &cert.TBSCertificate{
		Version: a.crt.Version(), Name: name, Curve: a.crt.Curve(), PublicKey: make([]byte, 32),
		NotBefore: at(from), NotAfter: at(to),
	}
	rand.Read(tbs.PublicKey)
	for _, network := range strings.Fields(networks) {
		tbs.Networks = append(tbs.Networks, netip.MustParsePrefix(network))
	}
	for _, f := range change {
		f(tbs)
	}
	return must[cert.Certificate](a.t)(tbs.Sign(a.crt, a.crt.Curve(), a.key))
}

func version1(tbs *cert.TBSCertificate) { tbs.Version = cert.Version1 }

// listOf makes a list without any checks.
func listOf(t testing.TB, certificates ...cert.Certificate) *List {
	t.Helper()
	var data []byte
	for _, c := range certificates {
		data = append(data, entryOf(t, c)...)
	}
	l, skipped, err := ParseList(data)
	if err != nil || skipped != 0 {
		t.Fatalf("list: %d skipped, %v", skipped, err)
	}
	return l
}

func entryOf(t testing.TB, c cert.Certificate) []byte {
	t.Helper()
	b := must[[]byte](t)(c.Marshal())
	return append([]byte{byte(c.Version()), byte(len(b) >> 8), byte(len(b))}, b...)
}

func fingerprintOf(t testing.TB, c cert.Certificate) string {
	t.Helper()
	return must[string](t)(c.Fingerprint())
}

func addrsOf(text string) []netip.Addr {
	var addrs []netip.Addr
	for _, a := range strings.Fields(text) {
		addrs = append(addrs, netip.MustParseAddr(a))
	}
	return addrs
}
