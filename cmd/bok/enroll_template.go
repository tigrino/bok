//go:build linux

package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	bokconfig "github.com/tigrino/bok/internal/config"
	"github.com/tigrino/bok/internal/libbok"
)

// checkTemplate checks the configuration for the phone and returns the warnings.
func (e *enrolment) checkTemplate() ([]string, error) {
	secret := errors.New("template: contains a secret")
	text := []byte(e.template)
	if !bytes.Equal(bokconfig.HideKeys(text), text) {
		return nil, secret
	}
	if !utf8.Valid(text) || bytes.IndexByte(text, 0) >= 0 {
		return nil, errors.New("template: not a text in UTF-8")
	}

	// The library on the phone will check the same text with the same limits. It comes
	// first, because without them a small text can need gigabytes of memory.
	identity, err := e.temporaryIdentity()
	if err != nil {
		return nil, err
	}
	pkiText, err := identity.pki()
	if err != nil {
		return nil, err
	}
	library := libbok.Library{BokVersion: version}
	var result struct {
		Error    string
		Warnings []string
	}
	if err := json.Unmarshal([]byte(library.Check(e.template, e.keysText, pkiText)), &result); err != nil {
		return nil, fmt.Errorf("template: %w", err)
	}
	if result.Error != "" {
		return nil, fmt.Errorf("template: %s", result.Error)
	}

	c := config.NewC(slog.New(slog.DiscardHandler))
	if err := c.LoadString(e.template); err != nil {
		return nil, fmt.Errorf("template: %w", err)
	}
	// Finds keys that are written with escape sequences.
	if !reflect.DeepEqual(bokconfig.HideSecrets(c.Settings), c.Settings) {
		return nil, secret
	}
	pki, _ := c.Settings["pki"].(map[string]any)
	for _, option := range []string{"ca", "cert", "key"} {
		if _, ok := pki[option]; ok {
			return nil, fmt.Errorf("template: pki.%s must not be set, the reply contains it", option)
		}
	}
	if e.existing != nil {
		fingerprint, err := e.existing.Fingerprint()
		if err != nil {
			return nil, fmt.Errorf("certificate: %w", err)
		}
		for _, entry := range c.GetStringSlice("pki.blocklist", nil) {
			if strings.EqualFold(strings.TrimSpace(entry), fingerprint) {
				return nil, errors.New("certificate: is on the block list of the template")
			}
		}
	}
	return result.Warnings, nil
}

// identity is a CA, and a node with a certificate from it.
type identity struct {
	ca, crt cert.Certificate
	caKey   ed25519.PrivateKey
	nodeKey *ecdh.PrivateKey
}

// temporaryIdentity returns certificates and a private key for the check of the template.
// The real private key is on the phone, and the key of the CA is not used before the code
// was compared. Everything except the keys is as in the real certificates, so a
// certificate that the CA may not issue is found here, too.
func (e *enrolment) temporaryIdentity() (*identity, error) {
	real := e.cas[0]
	public, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	ca, err := (&cert.TBSCertificate{
		Version:        real.Version(),
		Name:           real.Name(),
		Networks:       slices.Clone(real.Networks()),
		UnsafeNetworks: slices.Clone(real.UnsafeNetworks()),
		Groups:         real.Groups(),
		IsCA:           true,
		NotBefore:      real.NotBefore(),
		NotAfter:       real.NotAfter(),
		PublicKey:      public,
		Curve:          cert.Curve_CURVE25519,
	}).Sign(nil, cert.Curve_CURVE25519, caKey)
	if err != nil {
		return nil, fmt.Errorf("CA certificate: %w", err)
	}

	nodeKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	content := e.content
	content.PublicKey = nodeKey.PublicKey().Bytes()
	// Nebula sorts them in place.
	content.Networks, content.UnsafeNetworks = slices.Clone(content.Networks), slices.Clone(content.UnsafeNetworks)
	crt, err := content.Sign(ca, cert.Curve_CURVE25519, caKey)
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}

	return &identity{ca, crt, caKey, nodeKey}, nil
}

// pki returns the texts for the check of the library.
func (i *identity) pki() (string, error) {
	pki := map[string]string{"key": string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, i.nodeKey.Bytes()))}
	for name, c := range map[string]cert.Certificate{"ca": i.ca, "cert": i.crt} {
		text, err := c.MarshalPEM()
		if err != nil {
			return "", fmt.Errorf("certificate: %w", err)
		}
		pki[name] = string(text)
	}
	var b strings.Builder
	err := json.NewEncoder(&b).Encode(pki)
	return b.String(), err
}
