package names

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"iter"

	"github.com/slackhq/nebula/cert"
)

// List is a list of certificates as it was made or received. It is never changed. It keeps only
// its bytes, because a certificate needs much more memory once it is read, and somebody else can
// have made the list.
type List struct {
	data    []byte
	hash    [32]byte
	count   int
	skipped int
}

// entryHeader is the version and the length in front of each certificate.
const entryHeader = 3

// The errors never contain input.
var (
	errTooLarge = errors.New("too large")
	errDamaged  = errors.New("damaged")
)

func newList(data []byte, count, skipped int) *List {
	return &List{data, sha256.Sum256(data), count, skipped}
}

// ParseList reads a list. skipped is the number of entries that are not a usable certificate of a
// node. They stay in Bytes and count for Hash. Nobody has verified the others yet.
func ParseList(data []byte) (l *List, skipped int, err error) {
	if len(data) > MaxList {
		return nil, 0, errTooLarge
	}
	if err := checkEntries(data); err != nil {
		return nil, 0, err
	}
	count := 0
	for c := range entries(data) {
		if c == nil {
			skipped++
		} else {
			count++
		}
	}
	return newList(bytes.Clone(data), count, skipped), skipped, nil
}

// Bytes returns the form for storage and transfer. The caller must not change it.
func (l *List) Bytes() []byte { return l.data }

// Hash returns the SHA-256 of Bytes.
func (l *List) Hash() [32]byte { return l.hash }

// Len returns the number of certificates.
func (l *List) Len() int { return l.count }

// Skipped returns the number of entries that are not a usable certificate.
func (l *List) Skipped() int { return l.skipped }

// Certificates reads the certificates. They are new with each call.
func (l *List) Certificates() []cert.Certificate {
	all := make([]cert.Certificate, 0, l.count)
	for c := range l.each() {
		all = append(all, c)
	}
	return all
}

// each reads one certificate after the other, so that not all of them are in memory at once.
func (l *List) each() iter.Seq[cert.Certificate] {
	return func(yield func(cert.Certificate) bool) {
		for c := range entries(l.data) {
			if c != nil && !yield(c) {
				return
			}
		}
	}
}

// nextEntry splits the first entry off. ok is false if it is not complete or has a wrong length.
func nextEntry(data []byte) (version cert.Version, binary, rest []byte, ok bool) {
	if len(data) < entryHeader {
		return 0, nil, nil, false
	}
	length := int(data[1])<<8 | int(data[2])
	if length < 1 || length > MaxCertificate || length > len(data)-entryHeader {
		return 0, nil, nil, false
	}
	end := entryHeader + length
	return cert.Version(data[0]), data[entryHeader:end], data[end:], true
}

func checkEntries(data []byte) error {
	for len(data) > 0 {
		var ok bool
		if _, _, data, ok = nextEntry(data); !ok {
			return errDamaged
		}
	}
	return nil
}

// entries returns nil for each entry that is not a usable certificate of a node. checkEntries must
// have accepted the data.
func entries(data []byte) iter.Seq[cert.Certificate] {
	return func(yield func(cert.Certificate) bool) {
		for len(data) > 0 {
			version, binary, rest, ok := nextEntry(data)
			if !ok || !yield(parseCertificate(version, binary)) {
				return
			}
			data = rest
		}
	}
}

// appendEntry returns nil if the certificate does not fit into an entry.
func appendEntry(data []byte, c cert.Certificate) []byte {
	b, err := c.Marshal()
	if err != nil || len(b) < 1 || len(b) > MaxCertificate {
		return nil
	}
	data = append(data, byte(c.Version()))
	data = binary.BigEndian.AppendUint16(data, uint16(len(b)))
	return append(data, b...)
}

// isTooLarge reports whether a certificate does not fit into an entry.
func isTooLarge(c cert.Certificate) bool {
	b, err := c.Marshal()
	return err == nil && len(b) > MaxCertificate
}

// parseCertificate returns nil if Nebula cannot read the certificate, if it is that of a CA, or if
// binary is not the form that Nebula itself would write.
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
	if err != nil || c.IsCA() || !c.Curve().Known() {
		return nil
	}
	// Nebula ignores bytes behind the fields, and unknown fields of version 1.
	again, err := c.Marshal()
	if err != nil || !bytes.Equal(again, binary) {
		return nil
	}
	return c
}

// isNewer reports whether a is newer than b. Of two different certificates, exactly one is.
func isNewer(a, b signed) bool {
	return cmp.Or(
		a.crt.NotBefore().Compare(b.crt.NotBefore()),
		cmp.Compare(a.crt.Version(), b.crt.Version()),
		cmp.Compare(a.fingerprint, b.fingerprint),
	) > 0
}

// signed is a certificate with its fingerprint, which takes time to calculate.
type signed struct {
	crt         cert.Certificate
	fingerprint string
}
