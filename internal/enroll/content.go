package enroll

import (
	"crypto/sha256"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/slackhq/nebula/cert"
	"github.com/tigrino/bok/internal/codec"
	"golang.org/x/crypto/cryptobyte"
)

const (
	maxCAs         = 4
	maxNetworkKeys = 4
)

// The content is the part of the plaintext in front of the signature. It begins with the hash
// of the request in a reply, and with the private node key in an invitation.

// writeContent checks only what would otherwise be written in a wrong form. Seal reads the
// result again, and that finds everything else.
func writeContent(first [sha256.Size]byte, p *Reply) ([]byte, error) {
	created := p.Created.Unix()
	if created < 0 || created > math.MaxUint32 {
		return nil, fail(codeFormat, "content: time of creation out of range")
	}
	if len(p.CAs) < 1 || len(p.CAs) > maxCAs {
		return nil, fail(codeFormat, "content: needs 1 to 4 CA certificates")
	}
	if len(p.NetworkKeys) < 1 || len(p.NetworkKeys) > maxNetworkKeys {
		return nil, fail(codeFormat, "content: needs 1 to 4 network keys")
	}

	var b cryptobyte.Builder
	b.AddBytes(first[:])
	b.AddUint32(uint32(created))
	b.AddUint8(uint8(len(p.CAs)))
	for _, c := range append(slices.Clone(p.CAs), p.Cert) {
		if c == nil {
			return nil, fail(codeFormat, "content: certificate missing")
		}
		binary, err := c.Marshal()
		if err != nil {
			return nil, fail(codeFormat, "content: certificate not usable")
		}
		b.AddUint8(uint8(c.Version()))
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(binary) })
	}
	b.AddUint8(uint8(len(p.NetworkKeys)))
	for _, key := range p.NetworkKeys {
		b.AddBytes(key[:])
	}
	b.AddBytes([]byte(p.Config))
	content, err := b.Bytes()
	if err != nil {
		// A certificate is longer than its length field can express.
		return nil, errTooLarge()
	}
	return content, nil
}

// readContent accepts only what writeContent creates. Everybody who has the request can
// send a text that is decrypted correctly, so the input may be hostile.
func readContent(content []byte) (hash [sha256.Size]byte, p *Reply, err error) {
	damaged := fail(codeFormat, "content: damaged")
	s := cryptobyte.String(content)
	var created uint32
	var count uint8
	if !s.CopyBytes(hash[:]) || !s.ReadUint32(&created) ||
		!s.ReadUint8(&count) || count < 1 || count > maxCAs {
		return hash, nil, damaged
	}
	p = &Reply{Created: time.Unix(int64(created), 0).UTC()}

	for range count {
		c := readCertificate(&s)
		if c == nil {
			return hash, nil, fail(codeFormat, "content: CA certificate not usable")
		}
		p.CAs = append(p.CAs, c)
	}
	if p.Cert = readCertificate(&s); p.Cert == nil {
		return hash, nil, fail(codeFormat, "content: certificate not usable")
	}

	if !s.ReadUint8(&count) || count < 1 || count > maxNetworkKeys {
		return hash, nil, damaged
	}
	for range count {
		var key [codec.KeyLen]byte
		if !s.CopyBytes(key[:]) {
			return hash, nil, damaged
		}
		if slices.Contains(p.NetworkKeys, key) {
			return hash, nil, fail(codeFormat, "content: network key appears twice")
		}
		p.NetworkKeys = append(p.NetworkKeys, key)
	}

	p.Config = string(s)
	// NUL would end the text at the C interface of the library.
	if !utf8.ValidString(p.Config) || strings.ContainsRune(p.Config, 0) {
		return hash, nil, fail(codeFormat, "content: configuration is not a text")
	}
	return hash, p, nil
}

// readCertificate returns nil if there is no usable certificate at the start of s.
func readCertificate(s *cryptobyte.String) cert.Certificate {
	var version uint8
	var binary cryptobyte.String
	if !s.ReadUint8(&version) || !s.ReadUint16LengthPrefixed(&binary) {
		return nil
	}
	return parseCertificate(cert.Version(version), binary)
}
