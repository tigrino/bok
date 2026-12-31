package node

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/noiseutil"
	"github.com/slackhq/nebula/udp"

	"github.com/tigrino/bok/internal/codec"
	"github.com/tigrino/bok/internal/transport"
)

// signer signs certificates of any curve and version with any groups.
type signer struct {
	t       *testing.T
	curve   cert.Curve
	version cert.Version
	ca      cert.Certificate
	key     []byte
}

func newSigner(t *testing.T, curve cert.Curve, version cert.Version) *signer {
	t.Helper()
	s := &signer{t: t, curve: curve, version: version}
	var public []byte
	if curve == cert.Curve_P256 {
		key := must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
		exchange := must[*ecdh.PrivateKey](t)(key.ECDH())
		public, s.key = exchange.PublicKey().Bytes(), exchange.Bytes()
	} else {
		var private ed25519.PrivateKey
		var err error
		if public, private, err = ed25519.GenerateKey(rand.Reader); err != nil {
			t.Fatal(err)
		}
		s.key = private
	}
	now := time.Now().Truncate(time.Second)
	tbs := cert.TBSCertificate{
		Version: version, Curve: curve, Name: "example-ca", IsCA: true, PublicKey: public, NotBefore: now.Add(-day), NotAfter: now.Add(day),
	}
	s.ca = must[cert.Certificate](t)(tbs.Sign(nil, curve, s.key))
	return s
}

// node returns a certificate and its private key.
func (s *signer) node(name string, groups []string, unsafe ...netip.Prefix) (cert.Certificate, []byte) {
	s.t.Helper()
	curve := ecdh.X25519()
	if s.curve == cert.Curve_P256 {
		curve = ecdh.P256()
	}
	key := must[*ecdh.PrivateKey](s.t)(curve.GenerateKey(rand.Reader))
	tbs := cert.TBSCertificate{
		Version: s.version, Curve: s.curve, Name: name, Groups: groups, UnsafeNetworks: unsafe, Networks: []netip.Prefix{netip.MustParsePrefix("10.20.30.5/24")},
		PublicKey: key.PublicKey().Bytes(), NotBefore: s.ca.NotBefore(), NotAfter: s.ca.NotAfter(),
	}
	return must[cert.Certificate](s.t)(tbs.Sign(s.ca, s.curve, s.key)), key.Bytes()
}

// sized returns a certificate with Curve25519 whose datagram has this length. It has one group more
// than those given.
func (s *signer) sized(length int, groups ...string) cert.Certificate {
	s.t.Helper()
	fill := 500
	for range 5 {
		c, _ := s.node("nas.bok", append([]string{strings.Repeat("g", fill)}, groups...))
		n := must[int](s.t)(handshake.DatagramLen(c))
		if n == length {
			return c
		}
		fill += length - n
	}
	s.t.Fatalf("no certificate for %d bytes", length)
	return nil
}

func pemOf(t *testing.T, certificates ...cert.Certificate) string {
	t.Helper()
	var text strings.Builder
	for _, c := range certificates {
		text.Write(must[[]byte](t)(c.MarshalPEM()))
	}
	return text.String()
}

// TestDatagramLen compares the calculation with real messages. If it fails after an upgrade of Nebula,
// the handshake has changed, and handshake/bok.go in the patch has to follow.
func TestDatagramLen(t *testing.T) {
	const relay = header.Len + 16
	for _, curve := range []cert.Curve{cert.Curve_CURVE25519, cert.Curve_P256} {
		for _, version := range []cert.Version{cert.Version1, cert.Version2} {
			s := newSigner(t, curve, version)
			for _, groups := range [][]string{nil, {"phones"}, manyGroups(95), manyGroups(700), {strings.Repeat("x", 900)}} {
				c, key := s.node("nas.bok", groups)
				dh := noise.DH25519
				if curve == cert.Curve_P256 {
					dh = noiseutil.DHP256
				}
				credential := handshake.NewCredential(c, must[[]byte](t)(c.MarshalForHandshakes()), key, noise.NewCipherSuite(dh, noiseutil.CipherAESGCM, noise.HashSHA256))
				machine := func(initiator bool) *handshake.Machine {
					return must[*handshake.Machine](t)(handshake.NewMachine(version, func(cert.Version) *handshake.Credential { return credential },
						func(c cert.Certificate) (*cert.CachedCertificate, error) {
							return &cert.CachedCertificate{Certificate: c}, nil
						},
						func() (uint32, error) { return math.MaxUint32, nil }, initiator, header.HandshakeIXPSK0))
				}
				first := must[[]byte](t)(machine(true).Initiate(nil))
				second, _, err := machine(false).ProcessPacket(nil, first)
				if err != nil {
					t.Fatal(err)
				}
				want := len(second) + relay + codec.Overhead
				if got := must[int](t)(handshake.DatagramLen(c)); got != want || len(first) >= len(second) {
					t.Errorf("%v, version %d, %d groups: %d, but the messages have %d and %d bytes", curve, version, len(groups), got, len(first), len(second))
				}
			}
		}
	}
}

func manyGroups(n int) []string {
	groups := make([]string, n)
	for i := range groups {
		groups[i] = fmt.Sprintf("group%05d", i)
	}
	return groups
}

const (
	oneText   = "Some lines take only 1232, and there this node may not connect."
	twoText   = "Above 1452 they can be sent in pieces, and where these are dropped, this node never connects."
	threeText = "Nodes with default settings receive at most 9001, so this node may not connect to any of them."
)

func sizeText(groups, networks, length int, effect string) string {
	return fmt.Sprintf(`the certificate "nas.bok" is large (groups: %d, networks: %d). The first packets of a connection have up to %d bytes. %s `+
		"Use fewer or shorter groups, or fewer networks.", groups, networks, length, effect)
}

func TestSizeWarning(t *testing.T) {
	s := newSigner(t, cert.Curve_CURVE25519, cert.Version2)
	for length, effect := range map[int]string{
		1232: "", 1233: oneText, 1452: oneText, 1453: twoText, udp.MTU: twoText, udp.MTU + 1: threeText,
	} {
		want := ""
		if effect != "" {
			want = sizeText(1, 1, length, effect)
		}
		if got := handshake.SizeWarning(s.sized(length)); got != want {
			t.Errorf("%d: %s", length, got)
		}
	}
}

// TestSizeWarningText has a name and networks that need care.
func TestSizeWarningText(t *testing.T) {
	c, _ := newSigner(t, cert.Curve_CURVE25519, cert.Version2).node("nas-ä\n", manyGroups(95),
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"))
	got := handshake.SizeWarning(c)
	if want := `the certificate "nas-\u00e4\n" is large (groups: 95, networks: 4). `; !strings.HasPrefix(got, want) {
		t.Error(got)
	}
}

// withUnknownCurve changes the number of the curve P256 in the text of a certificate of version 2.
func withUnknownCurve(t *testing.T, text string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(text))
	// The curve, and the beginning of the public key behind it.
	before, after := []byte{0x81, 1, 1, 0x82, 65, 4}, []byte{0x81, 1, 9, 0x82, 65, 4}
	if bytes.Count(block.Bytes, before) != 1 {
		t.Fatal("the curve was not found")
	}
	block.Bytes = bytes.Replace(block.Bytes, before, after, 1)
	text = string(pem.EncodeToMemory(block))
	if c, _, err := cert.UnmarshalCertificateFromPEM([]byte(text)); err != nil || cert.CheckKnownCurve(c) == nil {
		t.Fatalf("not a certificate with an unknown curve: %v", err)
	}
	return text
}

// fillerTo returns text of this length without a certificate that anybody knows. A single gap would
// end the scanner of Nebula after 128 KiB.
func fillerTo(length int) string {
	const begin, end = "-----BEGIN NEBULA CERTIFICATE V9-----\n", "-----END NEBULA CERTIFICATE V9-----\n"
	block := begin + strings.Repeat("AAAA\n", 10000) + end
	text := strings.Repeat(block, length/len(block))
	return text + strings.Repeat("\n", length-len(text))
}

func TestOwnCertificate(t *testing.T) {
	one, two := newSigner(t, cert.Curve_CURVE25519, cert.Version1), newSigner(t, cert.Curve_CURVE25519, cert.Version2)
	small, _ := two.node("nas.bok", nil)
	large, larger := one.sized(1300), two.sized(1500)
	first, second := sizeText(1, 1, 1300, oneText), sizeText(1, 1, 1500, twoText)
	curve, _ := newSigner(t, cert.Curve_P256, cert.Version2).node("nas.bok", manyGroups(200))
	otherCurve := withUnknownCurve(t, pemOf(t, curve))
	alike := two.sized(1300, "phones") // as long as large, but with two groups
	unknown := strings.ReplaceAll(pemOf(t, larger), "CERTIFICATE V2", "CERTIFICATE V9")
	damaged := strings.Replace(pemOf(t, larger), "\n", "\nAAAA", 1)
	for name, c := range map[string]struct{ text, want string }{
		"small":                    {pemOf(t, small), ""},
		"large":                    {pemOf(t, larger), second},
		"both versions":            {pemOf(t, large, small), first},
		"the largest one":          {pemOf(t, large, larger), second},
		"the largest one is first": {pemOf(t, larger, large), second},
		"unknown version":          {unknown + pemOf(t, large), first},
		"only an unknown version":  {unknown, ""},
		"damaged":                  {damaged + pemOf(t, large), first},
		"nothing":                  {"", ""},
		"something else":           {"x\n", ""},
		"unknown curve":            {otherCurve + pemOf(t, large), first},
		"only an unknown curve":    {otherCurve, ""},
		"equal, version 1 first":   {pemOf(t, large, alike), first},
		"equal, version 2 first":   {pemOf(t, alike, large), sizeText(2, 1, 1300, oneText)},
		"other text in front":      {"# nas\n" + pemOf(t, large), first},
		"behind a long gap":        {pemOf(t, large) + strings.Repeat("\n", 128<<10) + pemOf(t, larger), first}, // Nebula stops there
		"ends at 1 MiB":            {pemOf(t, small) + fillerTo(1<<20-len(pemOf(t, small, large))) + pemOf(t, large), first},
		"ends behind 1 MiB":        {pemOf(t, small) + fillerTo(1<<20+10-len(pemOf(t, small, large))) + pemOf(t, large), ""},
	} {
		check := func(where, value string) {
			t.Helper()
			n := config.NewC(slog.New(slog.DiscardHandler))
			n.Settings = map[string]any{"pki": map[string]any{"cert": value}, "listen": map[string]any{"port": 4242}}
			got := Warnings(n, &transport.Settings{})
			if c.want == "" && len(got) != 1 || c.want != "" && (len(got) != 2 || got[1] != c.want) {
				t.Errorf("%s, %s: %q", name, where, got)
			}
		}
		path := filepath.Join(t.TempDir(), "node.crt")
		if err := os.WriteFile(path, []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		check("file", path)
		if strings.Contains(c.text, "-----BEGIN") && len(c.text) <= maxCertificateFile {
			check("text", c.text)
		}
	}
	for name, path := range map[string]string{"missing": "missing.crt", "directory": t.TempDir(), "empty": ""} {
		n := config.NewC(slog.New(slog.DiscardHandler))
		n.Settings = map[string]any{"pki": map[string]any{"cert": path}}
		if got := Warnings(n, &transport.Settings{}); len(got) != 0 {
			t.Errorf("%s: %q", name, got)
		}
	}
}
