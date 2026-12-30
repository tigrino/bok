//go:build linux

package main

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/slackhq/nebula/cert"
	bokconfig "github.com/tigrino/bok/internal/config"
	"github.com/tigrino/bok/internal/names"
	"github.com/tigrino/bok/internal/node"
)

// lighthouseNames is where the service stores the certificates of all nodes, if this computer is a
// lighthouse. The tests replace it.
var lighthouseNames = "/var/lib/bok/" + node.NamesFile

// readableCertificates returns the certificates in the files that "bok invite" reads, too. Here
// they serve only for a warning, so files that cannot be used are ignored.
func readableCertificates() []cert.Certificate {
	var found []cert.Certificate
	for _, pattern := range []string{filepath.Join(phonesDirectory, "*.crt"), "*.crt"} {
		files, _ := filepath.Glob(pattern)
		for _, name := range files {
			text, err := readRegularFile(name, maxOtherFile)
			if err != nil || len(text) > maxOtherFile {
				continue
			}
			if certificates, err := readCertificates(text); err == nil {
				found = append(found, certificates...)
			}
		}
	}
	return found
}

// collisions returns a warning for each known certificate with which the new one would share a
// name, but no address. Phones would answer neither of them. checkTemplate has accepted the
// template.
func (e *enrolment) collisions(known []cert.Certificate) (warnings []string) {
	settings, err := bokconfig.ParseNames([]byte(e.template))
	if err != nil {
		return nil
	}
	if store, _, err := node.ReadNames(lighthouseNames); err == nil {
		known = append(known, store.Certificates()...)
	}
	answered, _ := names.Answered(e.content.Name, settings.Zone)
	for _, c := range names.Collisions(e.content.Name, e.content.Networks, known, settings.Zone, e.now) {
		fingerprint, err := c.Fingerprint()
		if err != nil {
			continue
		}
		var addrs []string
		for _, network := range c.Networks() {
			addrs = append(addrs, network.Addr().String())
		}
		warnings = append(warnings, fmt.Sprintf(
			"%s would be reached as %s, like %s at %s, fingerprint %s. Neither is answered until one of them is blocked.",
			quotedASCII(e.content.Name), answered[0], quotedASCII(c.Name()), strings.Join(addrs, ", "), fingerprint))
	}
	return warnings
}
