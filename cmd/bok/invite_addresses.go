//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
)

// issued is a certificate that was found on this computer. All of them together are the
// record of the addresses that were given out.
type issued struct {
	file  string
	crt   cert.Certificate
	phone bool // from the directory "phones"
	ours  bool // issued by one of the CAs of this call
}

// maxOtherFile is enough for a bundle of ordinary CA certificates, which is ignored.
const maxOtherFile = 1 << 20

func quotedASCII(name string) string { return strconv.QuoteToASCII(name) }

// inFile quotes the name of a file if it could look like something else, for example because of
// a line break.
func inFile(name string, err error) error {
	return fmt.Errorf("%s: %w", shownFile(name), err)
}

func shownFile(name string) string {
	if quoted := quotedASCII(name); quoted != `"`+name+`"` {
		return quoted
	}
	return name
}

// readPhones reads the certificates in "phones".
func readPhones() ([]issued, error) {
	entries, err := os.ReadDir(phonesDirectory)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", phonesDirectory, reason(err))
	}
	var found []issued
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".crt" {
			continue
		}
		name := filepath.Join(phonesDirectory, entry.Name())
		text, err := readRegularFile(name, maxOtherFile)
		if err != nil {
			return nil, inFile(name, reason(errors.Unwrap(err)))
		}
		if len(text) > maxOtherFile {
			return nil, inFile(name, errors.New("too large"))
		}
		certificates, err := readCertificates(text)
		if err != nil {
			return nil, inFile(name, err)
		}
		found = append(found, nodesOf(certificates, name, true)...)
	}
	return found, nil
}

// readNodes reads the certificates in the current directory. Other files with the same
// ending can belong to something else.
func readNodes() ([]issued, error) {
	entries, err := os.ReadDir(".")
	if err != nil {
		return nil, fmt.Errorf("current directory: %w", reason(err))
	}
	var found []issued
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".crt" {
			continue
		}
		text, err := readRegularFile(entry.Name(), maxOtherFile)
		if errors.Is(err, fs.ErrPermission) {
			return nil, inFile(entry.Name(), reason(errors.Unwrap(err))) // it could contain an address that is in use
		}
		if err != nil || !bytes.Contains(text, []byte("-----BEGIN NEBULA CERTIFICATE")) {
			continue
		}
		// For the same reason, every certificate in it must be usable.
		if len(text) > maxOtherFile {
			return nil, inFile(entry.Name(), errors.New("too large"))
		}
		certificates, err := readCertificates(text)
		if err != nil {
			return nil, inFile(entry.Name(), err)
		}
		found = append(found, nodesOf(certificates, entry.Name(), false)...)
	}
	return found, nil
}

func nodesOf(certificates []cert.Certificate, file string, phone bool) (nodes []issued) {
	for _, c := range certificates {
		if !c.IsCA() {
			nodes = append(nodes, issued{file: file, crt: c, phone: phone})
		}
	}
	return nodes
}

// determineContent sets the content of the certificate, except for the public key.
func (i *invitation) determineContent() error {
	phones, err := readPhones()
	if err != nil {
		return err
	}
	nodes, err := readNodes()
	if err != nil {
		return err
	}
	i.known = append(phones, nodes...)
	pool := cert.NewCAPool()
	for _, ca := range i.cas {
		pool.AddCA(ca) // checkCAs has accepted them
	}
	for n, c := range i.known {
		_, err := pool.VerifyCertificate(c.crt.NotBefore(), c.crt)
		i.known[n].ours = err == nil
	}

	networks, groups, err := i.earlierContent()
	if err != nil {
		return err
	}
	if i.settings, err = loadTemplate(i.template); err != nil {
		return err
	}
	used := i.usedAddresses()
	switch {
	case i.given["networks"]:
		if networks, err = parseNetworks(i.networks); err != nil {
			return err
		}
	case networks == nil:
		if networks, err = i.nextAddresses(used); err != nil {
			return err
		}
	}
	for _, network := range networks {
		if used[network.Addr().Unmap()] {
			return fmt.Errorf("networks: %s is already in use", network.Addr())
		}
	}
	if err := checkVersion(i.cas[0], networks); err != nil {
		return err
	}
	if i.given["groups"] {
		if groups, err = parseGroups(i.groups); err != nil {
			return err
		}
	}
	return i.setContent(i.name, networks, groups, make([]byte, 32))
}

// earlierContent returns networks and groups of the certificate that is renewed. networks is
// nil for a new phone.
func (i *invitation) earlierContent() (networks []netip.Prefix, groups []string, err error) {
	explicit := i.given["networks"] && i.given["groups"]
	var node string
	var latest []issued
	for _, c := range i.known {
		if c.crt.Name() != i.name {
			continue
		}
		if !c.phone {
			node = c.file
			continue
		}
		i.earlier = append(i.earlier, c)
		if !c.ours {
			continue
		}
		if len(latest) > 0 {
			switch order := c.crt.NotBefore().Compare(latest[0].crt.NotBefore()); {
			case order < 0:
				continue
			case order > 0:
				latest = nil
			}
		}
		latest = append(latest, c)
	}
	i.unsafeLost = len(latest) > 0 && len(latest[0].crt.UnsafeNetworks()) > 0
	switch {
	case len(i.earlier) == 0 && node != "":
		// The phone would get the rights of the node, or lose its own address and groups.
		return nil, nil, fmt.Errorf("name: %s already has a certificate in %s, move it to %s to renew it", quotedASCII(i.name), shownFile(node), phonesDirectory)
	case len(i.earlier) == 0 || explicit:
		return nil, nil, nil
	case len(latest) == 0:
		return nil, nil, fmt.Errorf("name: %s has a certificate of another CA, use -networks and -groups", quotedASCII(i.name))
	}
	first := latest[0].crt
	for _, c := range latest[1:] {
		if !sameSet(c.crt.Networks(), first.Networks()) || !sameSet(c.crt.Groups(), first.Groups()) {
			return nil, nil, fmt.Errorf("name: %s has several certificates, use -networks and -groups", quotedASCII(i.name))
		}
	}
	for _, group := range first.Groups() {
		if !displayable(group) {
			return nil, nil, errNotShown
		}
	}
	return slices.Clone(first.Networks()), slices.Clone(first.Groups()), nil
}

func sameSet[T comparable](a, b []T) bool {
	contains := func(a, b []T) bool {
		return !slices.ContainsFunc(b, func(v T) bool { return !slices.Contains(a, v) })
	}
	return contains(a, b) && contains(b, a)
}

// usedAddresses returns all VPN addresses that belong to somebody else.
func (i *invitation) usedAddresses() map[netip.Addr]bool {
	used := make(map[netip.Addr]bool)
	for _, c := range i.known {
		if c.crt.Name() == i.name {
			continue
		}
		for _, network := range c.crt.Networks() {
			used[network.Addr().Unmap()] = true
		}
	}
	for address := range staticHosts(i.settings) {
		used[address] = true
	}
	for _, name := range slices.Concat(i.settings.GetStringSlice("lighthouse.hosts", nil), i.settings.GetStringSlice("relay.relays", nil)) {
		if address, err := netip.ParseAddr(name); err == nil {
			used[address.Unmap()] = true
		}
	}
	return used
}

func loadTemplate(text string) (*config.C, error) {
	c := config.NewC(slog.New(slog.DiscardHandler))
	if err := c.LoadString(text); err != nil {
		return nil, fmt.Errorf("template: %w", err)
	}
	return c, nil
}

// nextAddresses returns an address for a new phone in each network of the others.
func (i *invitation) nextAddresses(used map[netip.Addr]bool) ([]netip.Prefix, error) {
	unknown := errors.New("networks: cannot be determined, use -networks")
	var networks []netip.Prefix
	for _, fromPhones := range []bool{true, false} {
		for _, c := range i.known {
			if !c.ours || c.phone != fromPhones {
				continue
			}
			var own []netip.Prefix
			for _, network := range c.crt.Networks() {
				own = append(own, network.Masked())
			}
			if networks == nil {
				networks = own
			} else if !sameSet(networks, own) {
				return nil, unknown
			}
		}
		if networks != nil {
			break
		}
	}
	if len(networks) == 0 {
		return nil, unknown
	}
	addresses := make([]netip.Prefix, len(networks))
	for n, network := range networks {
		address, ok := nextAddress(network, used)
		if !ok {
			return nil, errors.New("networks: no free address, use -networks")
		}
		addresses[n] = netip.PrefixFrom(address, network.Bits())
	}
	return addresses, nil
}

// nextAddress returns the address after the highest one in use. At the end of the network it
// is the lowest free one.
func nextAddress(network netip.Prefix, used map[netip.Addr]bool) (netip.Addr, bool) {
	lowest := network.Masked().Addr()
	highest := lowest
	for address := range used {
		if network.Contains(address) && highest.Less(address) {
			highest = address
		}
	}
	small := network.Addr().BitLen()-network.Bits() <= 1
	usable := func(address netip.Addr) bool {
		if !address.IsValid() || !network.Contains(address) || used[address] {
			return false
		}
		// The address of the network, and the one for broadcasts.
		return small || address != lowest && (address.Is6() || network.Contains(address.Next()))
	}
	if next := highest.Next(); usable(next) {
		return next, true
	}
	// Ends after at most one step more than there are addresses in use.
	for address := lowest; address.IsValid() && network.Contains(address); address = address.Next() {
		if usable(address) {
			return address, true
		}
	}
	return netip.Addr{}, false
}

// lighthouses describes how the phone reaches them. private is true if none has an address
// that can be reached from the Internet.
func (i *invitation) lighthouses() (lines []string, private bool) {
	private = true
	hosts := staticHosts(i.settings)
	for _, host := range i.settings.GetStringSlice("lighthouse.hosts", nil) {
		address, err := netip.ParseAddr(host)
		if err != nil {
			continue
		}
		places := hosts[address.Unmap()]
		if len(places) == 0 {
			continue
		}
		lines = append(lines, host+" at "+strings.Join(places, ", "))
		private = private && !slices.ContainsFunc(places, public)
	}
	return lines, private && len(lines) > 0
}

// staticHosts returns static_host_map with addresses as names.
func staticHosts(c *config.C) map[netip.Addr][]string {
	hosts := make(map[netip.Addr][]string)
	for name, value := range c.GetMap("static_host_map", nil) {
		address, err := netip.ParseAddr(name)
		if err != nil {
			continue
		}
		var places []string
		switch value := value.(type) {
		case []any:
			for _, place := range value {
				places = append(places, fmt.Sprint(place))
			}
		default:
			places = append(places, fmt.Sprint(value))
		}
		hosts[address.Unmap()] = append(hosts[address.Unmap()], places...)
	}
	return hosts
}

// public reports whether a place in static_host_map could be on the Internet.
func public(place string) bool {
	host, _, err := net.SplitHostPort(place)
	if err != nil {
		host = place
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return true // a name
	}
	address = address.Unmap()
	return !address.IsPrivate() && !address.IsLinkLocalUnicast() && !address.IsLoopback()
}
