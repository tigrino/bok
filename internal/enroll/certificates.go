package enroll

import (
	"bytes"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"slices"

	"github.com/slackhq/nebula/cert"
)

// parseCertificate returns nil if Nebula cannot read the certificate, if it has another
// curve, or if binary is not the form that Nebula itself would write.
func parseCertificate(version cert.Version, binary []byte) cert.Certificate {
	var banner string
	switch version {
	case cert.Version1:
		banner = cert.CertificateBanner
	case cert.Version2:
		banner = cert.CertificateV2Banner
	default:
		return nil
	}
	// Nebula has no exported function that reads the complete binary form.
	text := pem.EncodeToMemory(&pem.Block{Type: banner, Bytes: binary})
	c, _, err := cert.UnmarshalCertificateFromPEM(text)
	if err != nil || c.Curve() != cert.Curve_CURVE25519 {
		return nil
	}
	// Nebula ignores bytes behind the fields, and unknown fields of version 1.
	again, err := c.Marshal()
	if err != nil || !bytes.Equal(again, binary) {
		return nil
	}
	return c
}

// poolOf checks the CA certificates of a reply and returns them with the signer of the
// reply, which is the issuer of its certificate.
func poolOf(p *Reply) (pool *cert.CAPool, signer cert.Certificate, err error) {
	pool = cert.NewCAPool()
	for i, ca := range p.CAs {
		// AddCA also checks the length of the public key, which verifySignature needs. An
		// expired CA is no reason to refuse, because validity is not judged here.
		if err := pool.AddCA(ca); err != nil && !errors.Is(err, cert.ErrExpired) {
			return nil, nil, fail(codeFormat, "content: CA certificate not usable")
		}
		// The pool is a map by fingerprint.
		if len(pool.CAs) != i+1 {
			return nil, nil, fail(codeFormat, "content: CA certificate appears twice")
		}
	}
	issuer := pool.CAs[p.Cert.Issuer()]
	if issuer == nil {
		return nil, nil, fail(codeFormat, "content: CA of the certificate is missing")
	}
	return pool, issuer.Certificate, nil
}

// checkKnown requires that the signer is one of the CAs that the phone already has. A CA
// with the same name or even the same key is a different one.
func checkKnown(knownCA string, signer cert.Certificate) error {
	// Nebula reports expired and unsupported certificates as an error, too, but returns a
	// pool with the usable ones then.
	pool, _ := cert.NewCAPoolFromPEM([]byte(knownCA))
	if pool == nil || len(pool.CAs) == 0 {
		return fail(codeCA, "known_ca: not usable")
	}
	fingerprint, err := signer.Fingerprint()
	if err != nil || pool.CAs[fingerprint] == nil {
		return errOtherCA()
	}
	return nil
}

// checkCertificate checks the certificate of the phone, except for its validity today.
func checkCertificate(pool *cert.CAPool, c cert.Certificate, nodeKey [32]byte) error {
	// VerifyCertificate does not look at IsCA.
	if c.IsCA() {
		return fail(codeFormat, "content: certificate is a CA")
	}
	if _, err := pool.VerifyCertificate(c.NotBefore(), c); err != nil {
		return fail(codeFormat, "content: certificate not issued correctly")
	}
	if !bytes.Equal(c.PublicKey(), nodeKey[:]) {
		return fail(codeFormat, "content: certificate belongs to another node key")
	}
	return nil
}

// sign appends the signature to the content. The label is the context of the signature. It
// separates replies, invitations and certificates, which have a plain Ed25519 signature
// with the same key. None can be valid as another.
func sign(content []byte, signer cert.Certificate, caKey ed25519.PrivateKey, label string) ([]byte, error) {
	otherKey := fail(codeKey, "CA key: does not belong to the CA of the certificate")
	// Sign panics for a key of another length.
	if len(caKey) != ed25519.PrivateKeySize {
		return nil, otherKey
	}
	signature, err := caKey.Sign(nil, content, &ed25519.Options{Context: label})
	if err != nil {
		return nil, fail(codeInternal, "internal error: signature")
	}
	if !verifySignature(signer, content, signature, label) {
		return nil, otherKey
	}
	return slices.Concat(content, signature), nil
}

// verifySignature panics if the public key has a wrong length. poolOf has checked it.
func verifySignature(signer cert.Certificate, content, signature []byte, label string) bool {
	return ed25519.VerifyWithOptions(signer.PublicKey(), content, signature, &ed25519.Options{Context: label}) == nil
}

// splitSignature returns ok false if the plaintext is too short for a signature.
func splitSignature(plaintext []byte) (content, signature []byte, ok bool) {
	end := len(plaintext) - ed25519.SignatureSize
	if end < 0 {
		return nil, nil, false
	}
	return plaintext[:end], plaintext[end:], true
}
