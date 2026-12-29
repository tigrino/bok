package enroll

import (
	"bytes"
	"crypto/ed25519"

	"github.com/slackhq/nebula/cert"
)

// Opened is a reply that has passed all checks. If Known is false, it proves nothing
// before the user has compared CACheck(Signer).
type Opened struct {
	Reply
	Signer  cert.Certificate
	Known   bool   // Signer is in knownCA
	NodeKey string // private, PEM
}

// Open decrypts a reply with the state of its request and checks it. knownCA contains the
// CA certificates that the phone has for this network, as PEM text. It is empty at the
// first enrolment.
//
// The order of the checks is part of the interface (DESIGN 13.5), because the first one
// that fails decides what the user is told.
func Open(state, reply, knownCA string) (*Opened, error) {
	own, err := readState(state)
	if err != nil {
		return nil, err
	}
	return own.open(reply, knownCA)
}

func (s *state) open(reply, knownCA string) (*Opened, error) {
	binary, err := decodeText(wordReply, "not a reply of Bok", reply)
	if err != nil {
		return nil, err
	}
	if len(binary) < identifierLen+enclosureLen+tagLen {
		return nil, fail(codeFormat, "damaged")
	}
	// Only for a better message. The proof follows with the hash in the signed content.
	identifier, sealed := binary[:identifierLen], binary[identifierLen:]
	if !bytes.Equal(identifier, s.request.hash[:identifierLen]) {
		return nil, errOtherDevice()
	}

	// Protects against an app that forgets to pass the CA of a known network.
	if s.existingKey && knownCA == "" {
		return nil, fail(codeOtherCA, "known_ca is needed for a request with an existing node key")
	}

	plaintext, err := s.decrypt(sealed)
	if err != nil {
		return nil, err
	}
	return s.openPlaintext(plaintext, knownCA)
}

// openPlaintext does everything behind the decryption. Its input may still be hostile:
// everybody who has the request can encrypt for the phone.
func (s *state) openPlaintext(plaintext []byte, knownCA string) (*Opened, error) {
	if len(plaintext) < ed25519.SignatureSize {
		return nil, fail(codeFormat, "content: damaged")
	}
	end := len(plaintext) - ed25519.SignatureSize
	content, signature := plaintext[:end], plaintext[end:]
	p, pool, signer, err := s.request.checkContent(content)
	if err != nil {
		return nil, err
	}

	if knownCA != "" {
		if err := checkKnown(knownCA, signer); err != nil {
			return nil, err
		}
	}
	if !verifySignature(signer, content, signature) {
		return nil, errOtherCA()
	}
	// The node key in the request was calculated from the private one in the state, so
	// this also proves that the certificate fits the private key.
	if err := checkCertificate(pool, p.Cert, s.request.NodeKey); err != nil {
		return nil, err
	}

	return &Opened{
		Reply:   *p,
		Signer:  signer,
		Known:   knownCA != "",
		NodeKey: string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, s.nodeKey.Bytes())),
	}, nil
}
