//go:build linux

package libbok

import (
	"crypto/ecdh"
	"crypto/rand"

	"github.com/slackhq/nebula/cert"

	"github.com/tigrino/bok/internal/codec"
)

// GenerateNetworkKey returns a new network key, the same line as "bok keygen". The result
// is empty after an internal error, so that nobody takes the text of the error for a key.
func (l *Library) GenerateNetworkKey() (result string) {
	defer catch(func(string) { result = "" })
	var secret [codec.KeyLen]byte
	rand.Read(secret[:]) // never returns an error
	return codec.EncodeKey(secret)
}

// GenerateNodeKeys returns a new key pair for Curve25519 as JSON.
func (l *Library) GenerateNodeKeys() (result string) {
	defer catch(func(text string) { result = failure(codeInternal, text) })
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return failure(codeInternal, err.Error())
	}
	return toJSON(struct {
		PrivateKey string `json:"private_key"`
		PublicKey  string `json:"public_key"`
	}{
		string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, key.Bytes())),
		string(cert.MarshalPublicKeyToPEM(cert.Curve_CURVE25519, key.PublicKey().Bytes())),
	})
}
