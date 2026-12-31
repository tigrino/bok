package enroll

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/slackhq/nebula/cert"
)

// An update is a package with the content of a reply for a node that is in the network already
// (DESIGN 17). Lighthouses hand it out, so everything in front of the signature is encrypted for the
// node or may be read by everybody.

const (
	updateMagic = "bokupd1\n"
	updateLabel = "bok update 1"
	digestLabel = "bok update content 1"

	// UpdateHeaderLen is the length of the part that is not encrypted.
	UpdateHeaderLen = len(updateMagic) + 32 + 4 + sha256.Size
	// MaxUpdate is the greatest length of a package.
	MaxUpdate = 64 << 10

	minUpdate = UpdateHeaderLen + enclosureLen + tagLen + ed25519.SignatureSize
)

// The codes of the errors of an update. They are the words with which a node reports the problem to its
// lighthouses (DESIGN 17.8).
const (
	CodeDamaged     = "damaged"
	CodeOtherCA     = codeOtherCA
	CodeContent     = "content"
	CodeCertificate = "certificate"
)

// UpdateHeader is the readable part of a package. Nothing in it is certain before Verify.
type UpdateHeader struct {
	NodeKey [32]byte          // public, for whom it is
	Created time.Time         // whole seconds
	Signer  [sha256.Size]byte // fingerprint of the CA certificate
}

// Update is a package that was read, but not checked.
type Update struct {
	UpdateHeader
	data []byte
}

// ReadUpdateHeader reads the header at the beginning of a package. data can be longer.
func ReadUpdateHeader(data []byte) (h UpdateHeader, err error) {
	if len(data) < UpdateHeaderLen || string(data[:len(updateMagic)]) != updateMagic {
		return h, errDamagedUpdate()
	}
	rest := data[len(updateMagic):]
	rest = rest[copy(h.NodeKey[:], rest):]
	h.Created = time.Unix(int64(binary.BigEndian.Uint32(rest)), 0).UTC()
	copy(h.Signer[:], rest[4:])
	return h, nil
}

// ReadUpdate looks only at the length and the header. The result keeps data, which must not be changed
// any more.
func ReadUpdate(data []byte) (*Update, error) {
	if len(data) < minUpdate || len(data) > MaxUpdate {
		return nil, errDamagedUpdate()
	}
	h, err := ReadUpdateHeader(data)
	if err != nil {
		return nil, err
	}
	return &Update{h, data}, nil
}

// Bytes returns the whole package. It must not be changed.
func (u *Update) Bytes() []byte { return u.data }

// FindSigner returns the CA certificate that the header names. cas are those that are trusted. An
// expired one counts, as for a reply.
func (h *UpdateHeader) FindSigner(cas *cert.CAPool) (cert.Certificate, error) {
	if ca := cas.CAs[hex.EncodeToString(h.Signer[:])]; ca != nil && ca.Certificate.Curve() == cert.Curve_CURVE25519 {
		return ca.Certificate, nil
	}
	return nil, errOtherCA()
}

// Verify checks that one of the CAs has signed the package. Nobody else can create one that gets
// beyond this.
func (u *Update) Verify(cas *cert.CAPool) error {
	signer, err := u.FindSigner(cas)
	if err != nil {
		return err
	}
	content, signature, _ := splitSignature(u.data)
	if !verifySignature(signer, content, signature, updateLabel) {
		return errDamagedUpdate()
	}
	return nil
}

// Open decrypts the content and checks it. It must only be called after Verify. nodeKey is the private
// key of the node as PEM text, and present its certificate in use.
func (u *Update) Open(nodeKey string, present cert.Certificate) (*Opened, error) {
	private, err := parseNodeKey(nodeKey)
	if err != nil {
		return nil, err
	}
	key, err := hpke.NewDHKEMPrivateKey(private)
	if err != nil {
		return nil, fail(codeInternal, "internal error: decryption")
	}
	sealed := u.data[UpdateHeaderLen : len(u.data)-ed25519.SignatureSize]
	content, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), u.info(), sealed)
	if err != nil {
		return nil, fail(CodeContent, "content: not encrypted for this node")
	}
	p, signer, err := u.checkContent(content, present)
	if err != nil {
		return nil, err
	}
	return &Opened{
		Reply:   *p,
		Signer:  signer,
		Known:   true,
		NodeKey: string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, private.Bytes())),
	}, nil
}

func (u *Update) info() []byte { return append([]byte(updateLabel), u.data[:UpdateHeaderLen]...) }

// checkContent checks the plaintext against the header and the certificate in use.
func (h *UpdateHeader) checkContent(content []byte, present cert.Certificate) (*Reply, cert.Certificate, error) {
	receiver, p, err := readContent(content)
	if err != nil {
		return nil, nil, withCode(CodeContent, err)
	}
	pool, signer, err := poolOf(p)
	if err != nil {
		return nil, nil, withCode(CodeContent, err)
	}
	fingerprint, err := signer.Fingerprint()
	if err != nil || receiver != h.NodeKey || !p.Created.Equal(h.Created) || fingerprint != hex.EncodeToString(h.Signer[:]) {
		return nil, nil, fail(CodeContent, "content: does not belong to the header")
	}
	if err := checkCertificate(pool, p.Cert, h.NodeKey); err != nil {
		return nil, nil, withCode(CodeCertificate, err)
	}
	if !isSameNode(p.Cert, present) {
		return nil, nil, fail(CodeCertificate, "content: certificate has another name or other networks")
	}
	return p, signer, nil
}

// isSameNode reports whether two certificates have the same key, name and networks. Groups may differ,
// because this is how a node gets others.
func isSameNode(a, b cert.Certificate) bool {
	return bytes.Equal(a.PublicKey(), b.PublicKey()) && a.Name() == b.Name() && sameNetworks(a.Networks(), b.Networks()) && sameNetworks(a.UnsafeNetworks(), b.UnsafeNetworks())
}

func sameNetworks(a, b []netip.Prefix) bool {
	return slices.Equal(sorted(a), sorted(b))
}

func sorted(networks []netip.Prefix) []netip.Prefix {
	return slices.SortedFunc(slices.Values(networks), netip.Prefix.Compare)
}

// SealUpdate makes the package for the node that has the certificate p.Cert. It checks the content as
// Open does, except for the decryption, which only the node can do.
func SealUpdate(p *Reply, present cert.Certificate, caKey ed25519.PrivateKey) ([]byte, error) {
	content, err := updateContent(p)
	if err != nil {
		return nil, err
	}
	_, signer, err := poolOf(p)
	if err != nil {
		return nil, err
	}
	header, err := newUpdateHeader(p, signer)
	if err != nil {
		return nil, err
	}
	h, err := ReadUpdateHeader(header)
	if err != nil {
		return nil, err
	}
	// The finished bytes and not p, so that no package is created that the node refuses.
	if _, _, err := h.checkContent(content, present); err != nil {
		return nil, err
	}

	unusable := fail(CodeCertificate, "certificate: its key cannot be used for encryption")
	key, err := hpke.DHKEM(ecdh.X25519()).NewPublicKey(h.NodeKey[:])
	if err != nil {
		return nil, unusable
	}
	info := append([]byte(updateLabel), header...)
	sealed, err := hpke.Seal(key, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, content)
	if err != nil {
		return nil, unusable // a key of low order
	}
	data, err := sign(slices.Concat(header, sealed), signer, caKey, updateLabel)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxUpdate {
		return nil, fail(codeFormat, "the package is too large")
	}
	return data, nil
}

// UpdateDigest returns a hash of everything in a package. It covers the network keys, so nobody without
// them can use it to guess the rest.
func UpdateDigest(p *Reply) ([sha256.Size]byte, error) {
	content, err := updateContent(p)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(append([]byte(digestLabel), content...)), nil
}

func updateContent(p *Reply) ([]byte, error) {
	if p.Cert == nil || len(p.Cert.PublicKey()) != 32 {
		return nil, fail(CodeCertificate, "content: certificate not usable")
	}
	return writeContent([32]byte(p.Cert.PublicKey()), p)
}

func newUpdateHeader(p *Reply, signer cert.Certificate) ([]byte, error) {
	text, err := signer.Fingerprint()
	if err != nil {
		return nil, fail(CodeContent, "content: CA certificate not usable")
	}
	fingerprint, err := hex.DecodeString(text)
	if err != nil || p.Created.Unix() < 0 || p.Created.Unix() > math.MaxUint32 {
		return nil, fail(CodeContent, "content: time of creation out of range")
	}
	header := append([]byte(updateMagic), p.Cert.PublicKey()...)
	header = binary.BigEndian.AppendUint32(header, uint32(p.Created.Unix()))
	return append(header, fingerprint...), nil
}

// withCode replaces the code of an error of this package.
func withCode(code string, err error) error {
	if e, ok := err.(*Error); ok {
		return fail(code, e.Text)
	}
	return err
}

func errDamagedUpdate() error { return fail(CodeDamaged, "damaged") }
