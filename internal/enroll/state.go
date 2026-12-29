package enroll

import (
	"crypto/ecdh"

	"golang.org/x/crypto/cryptobyte"
)

// state is what the phone keeps until the reply arrives.
type state struct {
	// existingKey: the node key is older than the request. The phone then belongs to a
	// network already, so that Open insists on knowing its CA.
	existingKey   bool
	nodeKey       *ecdh.PrivateKey
	encryptionKey *ecdh.PrivateKey
	request       *Request // calculated from the other fields and the name
}

// newState needs a valid name.
func newState(existingKey bool, node, encryption []byte, name string) (*state, error) {
	nodeKey, err := ecdh.X25519().NewPrivateKey(node)
	if err != nil {
		return nil, fail(codeInternal, "internal error: node key")
	}
	encryptionKey, err := ecdh.X25519().NewPrivateKey(encryption)
	if err != nil {
		return nil, fail(codeInternal, "internal error: encryption key")
	}
	return &state{
		existingKey:   existingKey,
		nodeKey:       nodeKey,
		encryptionKey: encryptionKey,
		request: newRequest(name,
			[32]byte(nodeKey.PublicKey().Bytes()),
			[32]byte(encryptionKey.PublicKey().Bytes())),
	}, nil
}

func (s *state) text() string {
	name := s.request.Name
	b := make([]byte, 0, 66+len(name))
	if s.existingKey {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	b = append(b, s.nodeKey.Bytes()...)
	b = append(b, s.encryptionKey.Bytes()...)
	b = append(b, byte(len(name)))
	b = append(b, name...)
	return encodeText(wordState, b)
}

// readState has one error for everything, because the state comes from the storage of the
// app and not from a person who could correct it.
func readState(text string) (*state, error) {
	damaged := fail(codeInternal, "state: damaged")
	binary, err := decodeText(wordState, "", text)
	if err != nil {
		return nil, damaged
	}
	var existingKey uint8
	var node, encryption []byte
	var name cryptobyte.String
	s := cryptobyte.String(binary)
	if !s.ReadUint8(&existingKey) || existingKey > 1 ||
		!s.ReadBytes(&node, 32) || !s.ReadBytes(&encryption, 32) ||
		!s.ReadUint8LengthPrefixed(&name) || !s.Empty() || !ValidName(string(name)) {
		return nil, damaged
	}
	return newState(existingKey == 1, node, encryption, string(name))
}
