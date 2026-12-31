//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/tigrino/bok/internal/enroll"
)

// clockTolerance is how far the clock of a phone may be behind. Otherwise the phone would
// refuse a certificate that it gets at once.
const clockTolerance = 5 * time.Minute

func (e *enrolment) checkCAs() error {
	pool := cert.NewCAPool()
	for i, ca := range e.cas {
		if curve := ca.Curve(); curve != cert.Curve_CURVE25519 {
			return fmt.Errorf("CA certificate: uses the curve %s, enrolment needs Curve25519", curve)
		}
		if err := pool.AddCA(ca); err != nil && !errors.Is(err, cert.ErrExpired) {
			return fmt.Errorf("CA certificate: number %d is not the certificate of a CA", i+1)
		}
		if len(pool.CAs) != i+1 {
			return fmt.Errorf("CA certificate: number %d appears twice", i+1)
		}
	}
	return checkValidity("CA certificate", e.cas[0], e.now)
}

func checkValidity(what string, c cert.Certificate, now time.Time) error {
	if now.Before(c.NotBefore()) {
		return fmt.Errorf("%s: not valid yet", what)
	}
	if c.Expired(now) {
		return fmt.Errorf("%s: expired", what)
	}
	return nil
}

// determineContent sets the content of the certificate.
func (e *enrolment) determineContent() error {
	if e.existing != nil {
		return e.useExisting()
	}
	networks, err := parseNetworks(e.networks)
	if err != nil {
		return err
	}
	if err := checkVersion(e.cas[0], networks); err != nil {
		return err
	}
	groups, err := parseGroups(e.groups)
	if err != nil {
		return err
	}
	name := e.request.Name
	if e.given["name"] {
		name = e.name
	}
	if !enroll.ValidName(name) || !displayable(name) {
		return errors.New("name: not allowed, use -name")
	}
	return e.setContent(name, networks, groups, e.request.NodeKey[:])
}

func checkVersion(ca cert.Certificate, networks []netip.Prefix) error {
	if ca.Version() == cert.Version1 && (len(networks) != 1 || !networks[0].Addr().Is4()) {
		return errors.New("networks: a CA of version 1 allows exactly one IPv4 address")
	}
	return nil
}

// setContent adds the validity.
func (e *enrolment) setContent(name string, networks []netip.Prefix, groups []string, publicKey []byte) error {
	ca := e.cas[0]
	from := e.now.Add(-clockTolerance)
	if from.Before(ca.NotBefore()) {
		from = ca.NotBefore()
	}
	if e.duration <= 0 {
		return errors.New("duration: must be positive")
	}
	to := e.now.Add(e.duration)
	if to.After(ca.NotAfter()) {
		if e.given["duration"] {
			return errors.New("duration: longer than the validity of the CA")
		}
		to = ca.NotAfter()
	}
	e.content = cert.TBSCertificate{
		Version:   ca.Version(),
		Name:      name,
		Networks:  networks,
		Groups:    groups,
		NotBefore: from,
		NotAfter:  to,
		PublicKey: publicKey,
		Curve:     cert.Curve_CURVE25519,
	}
	return nil
}

func parseNetworks(list string) ([]netip.Prefix, error) {
	var networks []netip.Prefix
	for i, entry := range strings.Split(list, ",") {
		network, err := netip.ParsePrefix(strings.TrimSpace(entry))
		if err != nil {
			return nil, fmt.Errorf("networks: entry %d is not an address with a prefix length", i+1)
		}
		networks = append(networks, network)
	}
	return networks, nil
}

func parseGroups(list string) ([]string, error) {
	if list == "" {
		return nil, nil
	}
	groups := strings.Split(list, ",")
	for i, group := range groups {
		if groups[i] = strings.TrimSpace(group); groups[i] == "" {
			return nil, fmt.Errorf("groups: entry %d is empty", i+1)
		}
		if !displayable(groups[i]) {
			return nil, fmt.Errorf("groups: entry %d is not allowed", i+1)
		}
	}
	return groups, nil
}

// useExisting checks the certificate from -cert and takes over its content. checkTemplate
// compares it with the block list, and summary checks its names.
func (e *enrolment) useExisting() error {
	c := e.existing
	if err := checkValidity("certificate", c, e.now); err != nil {
		return err
	}
	pool := cert.NewCAPool()
	if err := pool.AddCA(e.cas[0]); err != nil {
		return fmt.Errorf("CA certificate: %w", err)
	}
	if _, err := pool.VerifyCertificate(e.now, c); err != nil || c.IsCA() {
		return errors.New("certificate: was not issued by the first CA certificate")
	}
	if !bytes.Equal(c.PublicKey(), e.request.NodeKey[:]) {
		return errors.New("certificate: does not belong to the node key of this request")
	}
	e.content = cert.TBSCertificate{
		Version:        c.Version(),
		Name:           c.Name(),
		Networks:       c.Networks(),
		UnsafeNetworks: c.UnsafeNetworks(),
		Groups:         c.Groups(),
		NotBefore:      c.NotBefore(),
		NotAfter:       c.NotAfter(),
		PublicKey:      c.PublicKey(),
		Curve:          cert.Curve_CURVE25519,
	}
	return nil
}

// openCAKey returns the private key of the first CA certificate and asks for the
// passphrase if it is encrypted.
func (e *enrolment) openCAKey() (ed25519.PrivateKey, error) {
	key, _, _, err := cert.UnmarshalSigningPrivateKeyFromPEM(e.caKeyText)
	if errors.Is(err, cert.ErrPrivateKeyEncrypted) {
		key, err = e.decryptCAKey()
	}
	if err != nil {
		return nil, err
	}
	return e.checkCAKey(key)
}

var errWrongPassphrase = errors.New("CA key: wrong passphrase or damaged file")

// checkCAKey makes sure that a private key belongs to the CA that signs.
func (e *enrolment) checkCAKey(key []byte) (ed25519.PrivateKey, error) {
	// Also compares the two halves of the key, because only the second one is public. A key
	// for P256 has only one half.
	if !bytes.Equal(ed25519.NewKeyFromSeed(key[:ed25519.SeedSize]), key) ||
		!bytes.Equal(key[ed25519.SeedSize:], e.cas[0].PublicKey()) {
		return nil, errors.New("CA key: does not belong to the first CA certificate")
	}
	return key, nil
}

func (e *enrolment) decryptCAKey() ([]byte, error) {
	if e.terminal == nil {
		return nil, errors.New("CA key: needs a passphrase, but there is no terminal")
	}
	var problem string // of the last attempt
	for attempt := range maxAttempts {
		if attempt > 0 {
			e.terminal.print(problem)
		}
		passphrase, pasted, err := e.terminal.ask("Passphrase of the CA key: ", true)
		if err != nil {
			return nil, err
		}
		if pasted {
			problem = pastedText + "Type the passphrase.\n"
			continue
		}
		problem = "Wrong passphrase or damaged file.\n"
		if _, key, _, err := cert.DecryptAndUnmarshalSigningPrivateKey(passphrase, slices.Clone(e.caKeyText)); err == nil {
			return key, nil
		}
	}
	return nil, errWrongPassphrase
}
