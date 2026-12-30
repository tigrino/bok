//go:build linux

package libbok

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
)

const maxPKI = 1 << 20

// parsePKI reads the argument pki. The result has the names of the options in the section
// of the same name.
func parsePKI(text string) (map[string]string, error) {
	if text == "" {
		return nil, nil
	}
	if len(text) > maxPKI {
		return nil, coded(codeInternal, errors.New("pki: larger than 1 MiB"))
	}
	// The message of the decoder is not used, because it can quote the input.
	refused := coded(codeInternal, errors.New("pki: not a JSON object with the texts ca, cert and key"))
	var fields map[string]*string
	if err := json.Unmarshal([]byte(text), &fields); err != nil || fields == nil {
		return nil, refused
	}
	options := make(map[string]string)
	for name, value := range fields {
		if name != "ca" && name != "cert" && name != "key" {
			return nil, refused
		}
		if value != nil {
			options[name] = *value
		}
	}
	return options, nil
}

// trusted are the certificates of the node, the one from which Nebula takes the networks first,
// and the CAs with the block list.
type trusted struct {
	pool         *cert.CAPool
	certificates []cert.Certificate
}

// checkCertificates reads the certificates and the private key by the rules of Nebula's
// pki.go. It also checks that a CA has signed the certificate, which Nebula leaves to the
// other nodes.
func checkCertificates(c *config.C, now time.Time) (*trusted, error) {
	t, err := readTrusted(c)
	if err != nil {
		return nil, err
	}
	for _, crt := range t.certificates {
		if err := verify(t.pool, crt, now); err != nil {
			return nil, err
		}
	}

	text, err := pemOption(c, "pki.key")
	if err != nil {
		return nil, coded(codeKey, err)
	}
	key, _, curve, err := cert.UnmarshalPrivateKeyFromPEM(text)
	if err != nil {
		return nil, coded(codeKey, fmt.Errorf("pki.key: %w", err))
	}
	for _, crt := range t.certificates {
		if err := crt.VerifyPrivateKey(curve, key); err != nil {
			return nil, coded(codeKey, fmt.Errorf("pki.key: %w", err))
		}
	}
	return t, nil
}

// readTrusted does not verify the certificates yet.
func readTrusted(c *config.C) (*trusted, error) {
	text, err := pemOption(c, "pki.ca")
	if err != nil {
		return nil, coded(codeCA, err)
	}
	pool, err := cert.NewCAPoolFromPEM(text)
	if pool == nil {
		return nil, coded(codeCA, fmt.Errorf("pki.ca: %w", err))
	}
	if len(pool.CAs) == 0 {
		return nil, coded(codeCA, errors.New("pki.ca: no usable certificate"))
	}
	// Nebula refuses a list with invalid entries later, with a text of its own.
	for _, entry := range c.GetStringSlice("pki.blocklist", nil) {
		fingerprint := strings.ToLower(strings.TrimSpace(entry))
		if b, err := hex.DecodeString(fingerprint); err == nil && len(b) == sha256.Size {
			pool.BlocklistFingerprint(fingerprint)
		}
	}

	if text, err = pemOption(c, "pki.cert"); err != nil {
		return nil, coded(codeCert, err)
	}
	certificates, err := parseCertificates(text)
	if err != nil {
		return nil, coded(codeCert, fmt.Errorf("pki.cert: %w", err))
	}
	return &trusted{pool, certificates}, nil
}

// pemOption refuses everything that Nebula would take for the name of a file or of a key
// in a hardware module.
func pemOption(c *config.C, option string) ([]byte, error) {
	value := c.Get(option)
	if value == nil || value == "" {
		return nil, fmt.Errorf("%s: missing", option)
	}
	text, ok := value.(string)
	if !ok || !strings.Contains(text, "-----BEGIN") {
		return nil, fmt.Errorf("%s: must be a PEM text, not a file", option)
	}
	return []byte(text), nil
}

// parseCertificates returns one or two certificates for this node, the one with the higher
// version first.
func parseCertificates(text []byte) ([]cert.Certificate, error) {
	var found []cert.Certificate
	scanner := cert.NewPEMScanner(bytes.NewReader(text))
	for scanner.Scan() {
		crt, _, err := cert.UnmarshalCertificateFromPEM(scanner.Bytes())
		if errors.Is(err, cert.ErrUnknownVersion) {
			continue // Nebula ignores it as well
		}
		if err != nil {
			return nil, err
		}
		if cert.CheckKnownCurve(crt) != nil {
			continue
		}
		if crt.IsCA() {
			return nil, errors.New("this is the certificate of a CA")
		}
		if len(crt.Networks()) == 0 {
			return nil, errors.New("the certificate contains no network")
		}
		found = append(found, crt)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	slices.SortStableFunc(found, func(a, b cert.Certificate) int { return int(b.Version()) - int(a.Version()) })
	switch len(found) {
	case 0:
		return nil, errors.New("no usable certificate")
	case 1:
		return found, nil
	}
	a, b := found[0], found[1]
	if len(found) > 2 || a.Version() == b.Version() {
		return nil, errors.New("more than one certificate of the same version")
	}
	if !slices.Equal(a.PublicKey(), b.PublicKey()) || a.Curve() != b.Curve() || a.Networks()[0] != b.Networks()[0] {
		return nil, errors.New("the certificates of the two versions do not belong together")
	}
	return found, nil
}

// verify checks one certificate of this node against the CAs and the block list.
func verify(pool *cert.CAPool, crt cert.Certificate, now time.Time) error {
	_, err := pool.VerifyCertificate(now, crt)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, cert.ErrExpired):
		return outsideValidity("pki.cert: the certificate", crt, now)
	case errors.Is(err, cert.ErrRootExpired):
		if signer, err := pool.GetCAForCert(crt); err == nil {
			return outsideValidity("pki.ca: the certificate of the CA", signer.Certificate, now)
		}
	}
	return coded(codeCert, fmt.Errorf("pki.cert: %w", err))
}

// verifyOnce is like verify, but accepts a certificate that has expired, for which the names of
// hosts can still be shown.
func verifyOnce(pool *cert.CAPool, crt cert.Certificate, now time.Time) error {
	if now.Before(crt.NotBefore()) {
		return verify(pool, crt, now)
	}
	if _, err := pool.VerifyCertificate(crt.NotBefore(), crt); err != nil {
		return coded(codeCert, fmt.Errorf("pki.cert: %w", err))
	}
	return nil
}

// outsideValidity separates the two cases for which Nebula has one error. A certificate
// that is not valid yet usually means that the clock is wrong.
func outsideValidity(name string, crt cert.Certificate, now time.Time) error {
	if now.Before(crt.NotBefore()) {
		return coded(codeNotYetValid, fmt.Errorf("%s is not valid before %s", name, utc(crt.NotBefore())))
	}
	return coded(codeExpired, fmt.Errorf("%s has expired on %s", name, utc(crt.NotAfter())))
}

func utc(t time.Time) string { return t.UTC().Format(time.RFC3339) }
