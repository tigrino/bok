package enroll

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"slices"

	"github.com/slackhq/nebula/cert"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	inviteLabel = "bok invite 1"
	fileLabel   = "bok invite file 1"

	formOpen      = 0
	formEncrypted = 1

	saltLen = 16

	// partLen is the number of characters of the invitation in one QR code. With what
	// stands in front of them there are 104, and version 5 has room for 106.
	partLen  = 84
	maxParts = 64
)

// Invitation is everything that a phone needs to join, with the private key that the
// administrator has created for it (DESIGN 14). It must not be printed.
type Invitation struct {
	Reply
	NodeKey [32]byte // private, X25519
}

// Text checks the invitation like OpenInvitation and signs it with the key of the issuer of
// Cert. The result is not encrypted, so it is only for the screen.
func (i *Invitation) Text(caKey ed25519.PrivateKey) (string, error) {
	plaintext, err := i.plaintext(caKey)
	if err != nil {
		return "", err
	}
	return inviteText(append([]byte{formOpen}, plaintext...))
}

// SealFile does the same and encrypts the result with a new password. It chooses the password
// itself, so that nobody can take a weak one.
func (i *Invitation) SealFile(caKey ed25519.PrivateKey) (text, password string, err error) {
	plaintext, err := i.plaintext(caKey)
	if err != nil {
		return "", "", err
	}
	random := make([]byte, checkBytes+saltLen)
	rand.Read(random)
	password, salt := groups(random[:checkBytes]), random[checkBytes:]
	aead, err := fileCipher(normalCheck(password), salt)
	if err != nil {
		return "", "", err
	}
	form := []byte{formEncrypted}
	// The key is used only once, so the nonce may be constant.
	sealed := aead.Seal(nil, make([]byte, aead.NonceSize()), plaintext, form)
	if text, err = inviteText(slices.Concat(form, salt, sealed)); err != nil {
		return "", "", err
	}
	return text, password, nil
}

func inviteText(binary []byte) (string, error) {
	text := encodeText(wordInvite, binary)
	if len(text) > maxReplyText {
		return "", fail(codeFormat, "the invitation is too large")
	}
	return text, nil
}

// plaintext checks the finished bytes, so that an invitation that the phone refuses is
// never created.
func (i *Invitation) plaintext(caKey ed25519.PrivateKey) ([]byte, error) {
	content, err := writeContent(i.NodeKey, &i.Reply)
	if err != nil {
		return nil, err
	}
	finished, err := readInvitation(content)
	if err != nil {
		return nil, err
	}
	if err := finished.checkCertificate(); err != nil {
		return nil, err
	}
	return sign(content, finished.signer, caKey, inviteLabel)
}

// fileCipher needs the password without hyphens.
func fileCipher(password string, salt []byte) (cipher.AEAD, error) {
	unusable := fail(codeInternal, "internal error: encryption")
	key, err := pbkdf2.Key(sha256.New, password, slices.Concat([]byte(fileLabel), salt), checkIterations, chacha20poly1305.KeySize)
	if err != nil {
		return nil, unusable
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, unusable
	}
	return aead, nil
}

// readInvite is the content of an invitation whose signature was not checked yet.
type readInvite struct {
	Invitation
	pool   *cert.CAPool
	signer cert.Certificate
}

func readInvitation(content []byte) (*readInvite, error) {
	nodeKey, p, err := readContent(content)
	if err != nil {
		return nil, err
	}
	pool, signer, err := poolOf(p)
	if err != nil {
		return nil, err
	}
	return &readInvite{Invitation{*p, nodeKey}, pool, signer}, nil
}

func (r *readInvite) checkCertificate() error {
	private, err := ecdh.X25519().NewPrivateKey(r.NodeKey[:])
	if err != nil {
		return fail(codeInternal, "internal error: node key")
	}
	return checkCertificate(r.pool, r.Cert, [32]byte(private.PublicKey().Bytes()))
}

// OpenInvitation opens an invitation and checks it. scanned is true if the text comes
// directly from the camera. knownCA is empty for a new network, otherwise it contains the CA
// certificates that the phone has for this one.
//
// The order of the checks is part of the interface (DESIGN 14.2).
func OpenInvitation(text string, scanned bool, password, knownCA string) (*Opened, error) {
	binary, err := decodeText(wordInvite, "not an invitation of Bok", text)
	if err != nil {
		return nil, err
	}
	damaged := fail(codeFormat, "damaged")
	if len(binary) == 0 {
		return nil, damaged
	}
	plaintext := binary[1:]
	switch binary[0] {
	case formOpen:
		// An attacker could otherwise replace an encrypted file by an open one, and nobody
		// would ask for the password.
		if !scanned {
			return nil, fail(codeNotEncrypted, "the invitation is not encrypted, it must be scanned from the screen")
		}
	case formEncrypted:
		if len(plaintext) < saltLen+chacha20poly1305.Overhead {
			return nil, damaged
		}
		if plaintext, err = decryptFile(plaintext, password); err != nil {
			return nil, err
		}
	default:
		return nil, damaged
	}

	content, signature, ok := splitSignature(plaintext)
	if !ok {
		return nil, fail(codeFormat, "content: damaged")
	}
	r, err := readInvitation(content)
	if err != nil {
		return nil, err
	}
	if knownCA != "" {
		if err := checkKnown(knownCA, r.signer); err != nil {
			return nil, err
		}
	}
	if !verifySignature(r.signer, content, signature, inviteLabel) {
		return nil, errOtherCA()
	}
	if err := r.checkCertificate(); err != nil {
		return nil, err
	}
	return &Opened{
		Reply:   r.Reply,
		Signer:  r.signer,
		Known:   knownCA != "",
		NodeKey: string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, r.NodeKey[:])),
	}, nil
}

func decryptFile(sealed []byte, password string) ([]byte, error) {
	if password == "" {
		return nil, fail(codePasswordNeeded, "the invitation needs a password")
	}
	wrong := fail(codePasswordWrong, "wrong password, or the invitation is damaged")
	password = normalCheck(password)
	if _, err := checkEncoding.DecodeString(password); err != nil || len(password) != checkChars {
		return nil, wrong
	}
	aead, err := fileCipher(password, sealed[:saltLen])
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, make([]byte, aead.NonceSize()), sealed[saltLen:], []byte{formEncrypted})
	if err != nil {
		return nil, wrong
	}
	return plaintext, nil
}

// Parts splits an invitation for a sequence of small QR codes (DESIGN 14.4). Each call uses
// another identifier.
func Parts(text string) ([]string, error) {
	count := (len(text) + partLen - 1) / partLen
	if count > maxParts {
		return nil, fail(codeFormat, "the invitation is too large for QR codes, use -file")
	}
	random := make([]byte, 5)
	rand.Read(random)
	identifier := checkEncoding.EncodeToString(random)[:4]
	parts := make([]string, count)
	for i := range parts {
		piece := text[i*partLen : min((i+1)*partLen, len(text))]
		parts[i] = fmt.Sprintf("bokpart%d:%s:%d/%d:%s", FormatVersion, identifier, i+1, count, piece)
	}
	return parts, nil
}
