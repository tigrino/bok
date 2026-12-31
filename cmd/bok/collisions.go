//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"github.com/slackhq/nebula/cert"
	bokconfig "github.com/tigrino/bok/internal/config"
	"github.com/tigrino/bok/internal/names"
	"github.com/tigrino/bok/internal/node"
)

// lighthouseNames is where the service stores the certificates of all nodes, if this computer is a
// lighthouse. The tests replace it.
var lighthouseNames = "/var/lib/bok/" + node.NamesFile

// readableCertificates returns the certificates in the files that "bok invite" reads, too, first those
// in "phones". Here they serve only for a warning, so files that cannot be used cause another one and
// no error.
func readableCertificates() (phones, nodes []cert.Certificate, warnings []string) {
	read := func(directory string) (found []cert.Certificate) {
		files, _ := filepath.Glob(filepath.Join(directory, "*.crt"))
		for _, name := range files {
			certificates, err := certificatesFrom(name, directory == phonesDirectory)
			if err != nil {
				warnings = append(warnings, notCompared(shownFile(name), err))
			}
			found = append(found, certificates...)
		}
		return found
	}
	phones, nodes = read(phonesDirectory), read(".")
	return phones, nodes, warnings
}

// certificatesFrom returns nothing for a file in the current directory that does not belong to
// Nebula.
func certificatesFrom(name string, phone bool) ([]cert.Certificate, error) {
	text, err := readRegularFile(name, maxOtherFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		if phone || errors.Is(err, fs.ErrPermission) {
			return nil, reason(errors.Unwrap(err))
		}
		return nil, nil
	case !phone && !bytes.Contains(text, []byte("-----BEGIN NEBULA CERTIFICATE")):
		return nil, nil
	case len(text) > maxOtherFile:
		return nil, errors.New("too large")
	}
	return readCertificates(text)
}

func notCompared(file string, err error) string {
	return fmt.Sprintf("names could not be compared with %s: %v", file, err)
}

// nameWarnings compares the new certificate with those that are known. checkTemplate has accepted
// the template. Certificates on its block list do not count, because phones ignore them.
func (e *enrolment) nameWarnings(known []cert.Certificate) (warnings []string) {
	settings, err := bokconfig.ParseNames([]byte(e.template))
	if err != nil {
		return nil
	}
	store, _, err := node.ReadNames(lighthouseNames)
	if err == nil {
		known = append(slices.Clone(known), store.Certificates()...)
	} else if !errors.Is(err, fs.ErrNotExist) {
		warning := notCompared(lighthouseNames, err)
		if errors.Is(err, fs.ErrPermission) {
			// The service makes the directory on every node, so this is normal for ordinary users.
			warning += ". If this node is a lighthouse, run the command as root."
		}
		warnings = append(warnings, warning)
	}
	blocked := e.blocked()
	known = slices.DeleteFunc(slices.Clone(known), func(c cert.Certificate) bool { return slices.Contains(blocked, fingerprintOf(c)) })

	name, networks := e.content.Name, e.content.Networks
	for _, c := range names.Collisions(name, networks, known, settings.Zone, e.now) {
		warnings = append(warnings, fmt.Sprintf(
			"%s would be reached as %s, like %s at %s, fingerprint %s. Phones answer neither of them. "+
				"If this host got a new address, block the old certificate. If they are two hosts, use another name.",
			quotedASCII(name), answered(name, settings), quotedASCII(c.Name()), addresses(c, nil), fingerprintOf(c)))
	}
	for _, c := range names.Displaced(name, networks, known, settings.Zone, e.now) {
		warnings = append(warnings, fmt.Sprintf(
			"%s takes the address %s from %s, fingerprint %s. Phones do not find it as %s any more.",
			quotedASCII(name), addresses(c, networks), quotedASCII(c.Name()), fingerprintOf(c), answered(c.Name(), settings)))
	}
	return warnings
}

// blocked returns the fingerprints in pki.blocklist of the template, in the form that Nebula compares.
func (e *enrolment) blocked() []string {
	c, err := loadTemplate(e.template)
	if err != nil {
		return nil // checkTemplate has accepted it
	}
	var blocked []string
	for _, entry := range c.GetStringSlice("pki.blocklist", nil) {
		blocked = append(blocked, strings.ToLower(strings.TrimSpace(entry)))
	}
	return blocked
}

// maxShownGroups keeps the warning short.
const maxShownGroups = 5

// groupWarning returns a warning if the phone gets no groups, although others have some. Then it would
// connect, and some computers would not answer. phones are the certificates in "phones".
func (e *enrolment) groupWarning(phones []cert.Certificate) []string {
	if len(e.content.Groups) > 0 {
		return nil
	}
	pool := cert.NewCAPool()
	for _, ca := range e.cas {
		pool.AddCA(ca) // checkCAs has accepted them
	}
	for _, fingerprint := range e.blocked() {
		pool.BlocklistFingerprint(fingerprint)
	}
	var groups []string
	for _, c := range phones {
		if _, err := pool.VerifyCertificate(e.now, c); err == nil && !c.IsCA() {
			shown, _ := node.DisplayGroups(c.Groups())
			groups = append(groups, shown...)
		}
	}
	if len(groups) == 0 {
		return nil
	}
	slices.Sort(groups)
	groups = slices.Compact(groups)
	more := ""
	if rest := len(groups) - maxShownGroups; rest > 0 {
		groups, more = groups[:maxShownGroups], fmt.Sprintf(" and %d more", rest)
	}
	for i, group := range groups {
		groups[i] = quotedASCII(group)
	}
	remedy := "Use -groups to set them."
	if e.existing != nil {
		remedy = "Sign a new certificate with -groups to set them."
	}
	return []string{fmt.Sprintf("no groups, although certificates in phones have some: %s%s. Firewall rules for groups do not let this phone in. %s",
		strings.Join(groups, ", "), more, remedy)}
}

func answered(name string, settings *names.Settings) string {
	list, _ := names.Answered(name, settings.Zone)
	return strings.Join(list, ", ")
}

// fingerprintOf returns "" only for certificates that nobody could have read.
func fingerprintOf(c cert.Certificate) string {
	fingerprint, _ := c.Fingerprint()
	return fingerprint
}

// addresses returns the addresses of a certificate, only those in networks if it is not nil.
func addresses(c cert.Certificate, networks []netip.Prefix) string {
	var addrs []string
	for _, n := range c.Networks() {
		if networks == nil || slices.ContainsFunc(networks, func(other netip.Prefix) bool { return other.Addr() == n.Addr() }) {
			addrs = append(addrs, n.Addr().String())
		}
	}
	return strings.Join(addrs, ", ")
}
