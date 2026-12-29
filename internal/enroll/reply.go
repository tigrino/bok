package enroll

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/tigrino/bok/internal/codec"
)

const (
	replyLabel = "bok enroll reply 1"

	identifierLen = 8  // of the request hash, in clear
	enclosureLen  = 32 // encapsulated key of HPKE
	tagLen        = 16
)

// Reply is the content of a reply.
type Reply struct {
	Created     time.Time            // whole seconds, Seal drops the fraction
	CAs         []cert.Certificate   // 1 to 4
	Cert        cert.Certificate     // its issuer is the signer of the reply
	NetworkKeys [][codec.KeyLen]byte // 1 to 4, the first one is used for sending
	Config      string
}

const withheld = "enrolment reply, content withheld"

// Format writes a fixed text, so that the network keys cannot get into a log. It also
// applies to Opened, whose private key it protects in the same way. Package fmt does not
// call it for a value in an unexported field or for the verb p, so do not print those.
func (p Reply) Format(f fmt.State, _ rune) {
	io.WriteString(f, withheld)
}

// MarshalText does the same for JSON and for the handlers of slog.
func (p Reply) MarshalText() ([]byte, error) {
	return []byte(withheld), nil
}

// Seal checks the reply like Open, signs it with the key of the issuer of Cert and
// encrypts it for the phone.
func (r *Request) Seal(p *Reply, caKey ed25519.PrivateKey) (string, error) {
	content, err := writeContent(r.hash, p)
	if err != nil {
		return "", err
	}
	binaryLen := identifierLen + enclosureLen + len(content) + ed25519.SignatureSize + tagLen
	if len(encodeText(wordReply, nil))+textEncoding.EncodedLen(binaryLen) > maxReplyText {
		return "", errTooLarge()
	}

	// Checks the finished bytes and not p, so that a reply that the phone refuses is never
	// created.
	finished, pool, signer, err := r.checkContent(content)
	if err != nil {
		return "", err
	}
	if err := checkCertificate(pool, finished.Cert, r.NodeKey); err != nil {
		return "", err
	}

	otherKey := fail(codeKey, "CA key: does not belong to the CA of the certificate")
	// Sign panics for a key of another length.
	if len(caKey) != ed25519.PrivateKeySize {
		return "", otherKey
	}
	signature, err := caKey.Sign(nil, content, signOptions)
	if err != nil {
		return "", fail(codeInternal, "internal error: signature")
	}
	if !verifySignature(signer, content, signature) {
		return "", otherKey
	}
	return r.encrypt(append(content, signature...))
}

// checkContent reads the content and checks everything that does not depend on the
// signature or on the CAs that the phone knows.
func (r *Request) checkContent(content []byte) (*Reply, *cert.CAPool, cert.Certificate, error) {
	hash, p, err := readContent(content)
	if err != nil {
		return nil, nil, nil, err
	}
	// The signature covers the hash. Without this comparison, the recipient of a reply
	// could encrypt it again for another phone.
	if hash != r.hash {
		return nil, nil, nil, errOtherDevice()
	}
	pool, signer, err := poolOf(p)
	if err != nil {
		return nil, nil, nil, err
	}
	return p, pool, signer, nil
}

func (r *Request) encrypt(plaintext []byte) (string, error) {
	unusable := fail(codeFormat, "encryption key of the request: not usable")
	key, err := hpke.DHKEM(ecdh.X25519()).NewPublicKey(r.encryptionKey[:])
	if err != nil {
		return "", unusable
	}
	sealed, err := hpke.Seal(key, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), replyInfo(r.hash), plaintext)
	if err != nil {
		// A key of low order, with which everybody could read the reply.
		return "", unusable
	}
	return encodeText(wordReply, slices.Concat(r.hash[:identifierLen], sealed)), nil
}

func (s *state) decrypt(sealed []byte) ([]byte, error) {
	key, err := hpke.NewDHKEMPrivateKey(s.encryptionKey)
	if err != nil {
		return nil, fail(codeInternal, "internal error: decryption")
	}
	plaintext, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), replyInfo(s.request.hash), sealed)
	if err != nil {
		return nil, fail(codeFormat, "damaged")
	}
	return plaintext, nil
}

func replyInfo(hash [sha256.Size]byte) []byte {
	return append([]byte(replyLabel), hash[:]...)
}

func errTooLarge() error {
	return fail(codeFormat, "the reply is too large")
}

func errOtherDevice() error {
	return fail(codeOtherDevice, "made for another request")
}

func errOtherCA() error {
	return fail(codeOtherCA, "not signed by a CA of this network")
}
