package codec

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

// KeyLen is the length of a network key in bytes.
const KeyLen = 32

const (
	keyPrefix  = "bok1:"
	keyTextLen = len(keyPrefix) + 44
)

// ErrKeyFormat is returned by DecodeKey. It never contains the input, which could be a
// key with a typing error.
var ErrKeyFormat = errors.New("not a bok1 key")

// Strict refuses non-zero unused bits, so that every key has exactly one text form.
var keyEncoding = base64.StdEncoding.Strict()

// EncodeKey returns the text form of a network key.
func EncodeKey(secret [KeyLen]byte) string {
	return keyPrefix + keyEncoding.EncodeToString(secret[:])
}

// DecodeKey reads the text form of a network key. It accepts no white space.
func DecodeKey(text string) (secret [KeyLen]byte, err error) {
	// The decoder skips line breaks, so only the length check rules them out.
	encoded, ok := strings.CutPrefix(text, keyPrefix)
	if !ok || len(text) != keyTextLen {
		return secret, ErrKeyFormat
	}
	decoded, err := keyEncoding.DecodeString(encoded)
	if err != nil || len(decoded) != KeyLen {
		return secret, ErrKeyFormat
	}
	return [KeyLen]byte(decoded), nil
}

// Key converts packets with the values derived from one network key. It is immutable,
// and all methods may be called concurrently.
type Key struct {
	// The ciphers contain the derived keys. Package fmt ignores Format if a Key is in an
	// unexported field, and then follows pointers for some verbs. It cannot look into a
	// function.
	ciphers     func() *ciphers
	fingerprint string
}

type ciphers struct {
	outer  cipher.Block // header of masked packets
	inner  cipher.AEAD  // body of relayed packets
	sealed cipher.AEAD
}

// Derive prepares a network key for use. It fails only if the Go runtime refuses an
// algorithm, for example in FIPS mode.
func Derive(secret [KeyLen]byte) (*Key, error) {
	outerKey, err := expand(secret, "bok1 header", 32)
	if err != nil {
		return nil, err
	}
	innerKey, err := expand(secret, "bok1 relayed body", 32)
	if err != nil {
		return nil, err
	}
	sealKey, err := expand(secret, "bok1 sealed", chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	fingerprint, err := expand(secret, "bok1 fingerprint", 6)
	if err != nil {
		return nil, err
	}

	outer, err := aes.NewCipher(outerKey)
	if err != nil {
		return nil, fmt.Errorf("header cipher: %w", err)
	}
	innerBlock, err := aes.NewCipher(innerKey)
	if err != nil {
		return nil, fmt.Errorf("body cipher: %w", err)
	}
	inner, err := cipher.NewGCM(innerBlock)
	if err != nil {
		return nil, fmt.Errorf("body cipher: %w", err)
	}
	sealed, err := chacha20poly1305.NewX(sealKey)
	if err != nil {
		return nil, fmt.Errorf("sealing cipher: %w", err)
	}

	c := &ciphers{outer: outer, inner: inner, sealed: sealed}
	return &Key{
		ciphers:     func() *ciphers { return c },
		fingerprint: hex.EncodeToString(fingerprint),
	}, nil
}

func expand(secret [KeyLen]byte, label string, length int) ([]byte, error) {
	value, err := hkdf.Key(sha256.New, secret[:], nil, label, length)
	if err != nil {
		return nil, fmt.Errorf("key derivation: %w", err)
	}
	return value, nil
}

// Fingerprint identifies the network key in logs and in the status. It reveals nothing
// about the key.
func (k *Key) Fingerprint() string {
	return k.fingerprint
}

// Format writes the fingerprint for every verb, so that a Key cannot get into a log. It
// has a value receiver because it must also apply to a Key that is not a pointer.
func (k Key) Format(f fmt.State, _ rune) {
	io.WriteString(f, k.fingerprint)
}
