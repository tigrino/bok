package enroll

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"

	"github.com/slackhq/nebula/cert"
	"golang.org/x/crypto/cryptobyte"
)

const requestLabel = "bok enroll request 1"

// Request is a valid request. Its fields must not be changed.
type Request struct {
	Name    string
	NodeKey [32]byte // public, X25519

	encryptionKey [32]byte // public, X25519
	hash          [sha256.Size]byte
}

// NewRequest creates a request. nodeKey is the PEM text of an existing private key, or
// empty for a new one. state contains the private keys. Open needs it for the reply.
func NewRequest(name, nodeKey string) (r *Request, state string, err error) {
	if !ValidName(name) {
		return nil, "", fail(codeName, "name: not allowed")
	}
	node := make([]byte, 32)
	if nodeKey == "" {
		rand.Read(node)
	} else {
		private, err := parseNodeKey(nodeKey)
		if err != nil {
			return nil, "", err
		}
		node = private.Bytes()
	}
	// A new one for each request, so that a reply can only be read with its state.
	encryption := make([]byte, 32)
	rand.Read(encryption)

	s, err := newState(nodeKey != "", node, encryption, name)
	if err != nil {
		return nil, "", err
	}
	return s.request, s.text(), nil
}

// parseNodeKey reads a private key as PEM text.
func parseNodeKey(text string) (*ecdh.PrivateKey, error) {
	key, _, curve, err := cert.UnmarshalPrivateKeyFromPEM([]byte(text))
	if err == nil && curve == cert.Curve_CURVE25519 {
		if private, err := ecdh.X25519().NewPrivateKey(key); err == nil {
			return private, nil
		}
	}
	return nil, fail(codeKey, "node key: not a private key for Curve25519")
}

// ParseRequest reads the text form of a request and checks it.
func ParseRequest(text string) (*Request, error) {
	binary, err := decodeText(wordRequest, "not a request of Bok", text)
	if err != nil {
		return nil, err
	}
	var node, encryption [32]byte
	var name cryptobyte.String
	s := cryptobyte.String(binary)
	if !s.CopyBytes(node[:]) || !s.CopyBytes(encryption[:]) ||
		!s.ReadUint8LengthPrefixed(&name) || !s.Empty() {
		return nil, fail(codeFormat, "damaged")
	}
	if lowOrder(node) || lowOrder(encryption) {
		return nil, fail(codeFormat, "damaged")
	}
	if !ValidName(string(name)) {
		return nil, fail(codeFormat, "content: name not allowed")
	}
	return newRequest(string(name), node, encryption), nil
}

// lowOrder reports whether every exchange with this public key gives the same result, which
// everybody knows. No phone creates such a key.
func lowOrder(key [32]byte) bool {
	public, err := ecdh.X25519().NewPublicKey(key[:])
	if err != nil {
		return true
	}
	// The private key does not matter. X25519 makes each one a multiple of 8, and with it
	// exactly the points of low order become zero, which is an error.
	private, err := ecdh.X25519().NewPrivateKey(make([]byte, 32))
	if err != nil {
		return true
	}
	_, err = private.ECDH(public)
	return err != nil
}

// newRequest needs a valid name.
func newRequest(name string, node, encryption [32]byte) *Request {
	r := &Request{Name: name, NodeKey: node, encryptionKey: encryption}
	r.hash = sha256.Sum256(append([]byte(requestLabel), r.binary()...))
	return r
}

// Text returns the text form, which the phone sends to the administrator.
func (r *Request) Text() string {
	return encodeText(wordRequest, r.binary())
}

// Check returns the code of the request, which the administrator gets from the user over
// another channel. It covers the complete request. Each call takes some 10 ms.
func (r *Request) Check() string {
	return checkCode(r.hash[:], requestCheckSalt)
}

func (r *Request) binary() []byte {
	b := make([]byte, 0, 65+len(r.Name))
	b = append(b, r.NodeKey[:]...)
	b = append(b, r.encryptionKey[:]...)
	b = append(b, byte(len(r.Name)))
	return append(b, r.Name...)
}
