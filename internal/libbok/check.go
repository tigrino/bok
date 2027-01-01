//go:build linux

package libbok

import (
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/logging"

	bokconfig "github.com/tigrino/bok/internal/config"
	"github.com/tigrino/bok/internal/names"
	"github.com/tigrino/bok/internal/node"
	"github.com/tigrino/bok/internal/transport"
)

// arguments are the texts that describe a node.
type arguments struct{ config, keys, pki string }

// checked is the result of all checks. Nebula gets settings as they are here. They are never
// written as text and read again, because that can change their meaning: a quoted key "<<"
// is an ordinary name at first, loses its quotes, and would then bring back sections that
// were removed.
type checked struct {
	settings    map[string]any
	bok         *transport.Settings
	warnings    []string // those that node does not know
	certificate cert.Certificate
	device      deviceSettings
	lighthouses map[netip.Addr]bool
	names       *nameSettings
	updates     *bokconfig.Updates

	dnsSection any // removed from settings, only Check lets Nebula read it
	dns        *dns
}

// check runs the checks that Check, Start and Reload have in common. It opens nothing that
// the arguments name. The first error ends it.
func check(a arguments) (*checked, error) {
	pki, err := parsePKI(a.pki)
	if err != nil {
		return nil, err
	}
	n, c, err := checkSettings(a.config, pki)
	if err != nil {
		return nil, coded(codeConfig, err)
	}
	if n.bok.Keys, err = bokconfig.ParseKeys([]byte(a.keys)); err != nil {
		return nil, coded(codeKeys, fmt.Errorf("keys: %w", err))
	}
	trusted, err := checkCertificates(c, time.Now())
	if err != nil {
		return nil, err
	}
	n.certificate = trusted.certificates[0]
	if err := checkRoutes(c, n.certificate.Networks()); err != nil {
		return nil, err
	}
	n.device = deviceSettings{Routes: installedRoutes(c), MTU: mtu(c), DNS: n.dns}
	n.names.choose(c, trusted, n.device)
	if n.names.fingerprint, err = n.certificate.Fingerprint(); err != nil {
		return nil, coded(codeCert, fmt.Errorf("pki.cert: %w", err))
	}
	n.lighthouses = lighthouses(c)
	n.settings = c.Settings
	return n, nil
}

// checkSettings checks everything in the text except the certificates and the routes. The result
// contains what does not depend on these.
func checkSettings(text string, pki map[string]string) (*checked, *config.C, error) {
	if err := checkText(text); err != nil {
		return nil, nil, err
	}
	c := config.NewC(slog.New(slog.DiscardHandler))
	bok, hosts, updates, err := load(c, text)
	if err != nil {
		return nil, nil, err
	}
	for name, text := range pki {
		node.SetOption(c, "pki."+name, text)
	}
	c.Settings = bokconfig.HideSecrets(c.Settings)
	n := &checked{bok: bok, dnsSection: c.Get("dns"), dns: readDNS(c), names: &nameSettings{Settings: hosts}, updates: updates}
	n.warnings = removeSections(c)
	if updates.Directory != "" {
		n.warnings = append(n.warnings, "bok_updates.directory is ignored in the library")
	}
	if err := checkValues(c); err != nil {
		return nil, nil, err
	}
	if err := logging.ApplyConfig(logging.NewLogger(io.Discard), c); err != nil {
		return nil, nil, err
	}
	if err := node.CheckValues(c); err != nil {
		return nil, nil, err
	}
	return n, c, checkCost(c)
}

// load reads the text into c and returns the settings of its sections bok, bok_names and bok_updates.
func load(c *config.C, text string) (*transport.Settings, *names.Settings, *bokconfig.Updates, error) {
	loadErr := c.LoadString(text)
	port := node.ListenPort(c)
	if loadErr != nil {
		// Without a configuration there is no port, but that is not the mistake.
		port = 1
	}
	bok, err := bokconfig.ParseSection([]byte(text), port)
	if err != nil {
		return nil, nil, nil, err
	}
	bok.WatchNetwork = false // the app calls Rebind
	hosts, err := bokconfig.ParseNames([]byte(text))
	if err != nil {
		return nil, nil, nil, err
	}
	updates, err := bokconfig.ParseUpdates([]byte(text))
	if err != nil {
		return nil, nil, nil, err
	}
	if loadErr != nil {
		return nil, nil, nil, fmt.Errorf("config: %w", loadErr)
	}
	return bok, hosts, updates, nil
}

// test lets Nebula check the configuration. Its log is discarded, because it contains the
// complete configuration. Nebula would look up the host names in static_host_map, and the
// author of the configuration could find out who examines it, so it gets addresses instead.
func (n *checked) test(withDNS bool) error {
	l := slog.New(slog.DiscardHandler)
	c := config.NewC(l)
	c.Settings, _ = withoutHostNames(n.settings)
	if withDNS && n.dnsSection != nil {
		c.Settings = maps.Clone(c.Settings)
		c.Settings["dns"] = n.dnsSection
	}
	_, err := nebula.Main(c, true, "", l, nil)
	return coded(codeConfig, err)
}

// lighthouses returns the addresses in lighthouse.hosts.
func lighthouses(c *config.C) map[netip.Addr]bool {
	addrs := make(map[netip.Addr]bool)
	for _, host := range c.GetStringSlice("lighthouse.hosts", nil) {
		if addr, err := netip.ParseAddr(host); err == nil {
			addrs[addr] = true
		}
	}
	return addrs
}

// Check checks a configuration without starting it and returns JSON: the data for the tun
// device, or the first error with a code.
func (l *Library) Check(config, keys, pki string) (result string) {
	defer catch(func(text string) { result = failure(codeInternal, text) })
	n, err := check(arguments{config, keys, pki})
	if err == nil {
		err = n.test(true)
	}
	if err != nil {
		return failure(codeOf(err), err.Error())
	}

	type certificate struct {
		Name        string   `json:"name"`
		NotBefore   string   `json:"not_before"`
		NotAfter    string   `json:"not_after"`
		Fingerprint string   `json:"fingerprint"`
		Groups      []string `json:"groups"`
		GroupsCut   bool     `json:"groups_cut"`
	}
	networks := []string{}
	for _, network := range n.certificate.Networks() {
		networks = append(networks, network.String())
	}
	groups, cut := node.DisplayGroups(n.certificate.Groups())
	return toJSON(struct {
		Certificate certificate `json:"certificate"`
		Networks    []string    `json:"networks"`
		deviceSettings
		Names    *namesResult `json:"names"`
		Updates  bool         `json:"updates"`
		Warnings []string     `json:"warnings"`
	}{
		certificate{clean(n.certificate.Name()), utc(n.certificate.NotBefore()), utc(n.certificate.NotAfter()), n.names.fingerprint, groups, cut},
		networks,
		n.device,
		n.names.result(),
		n.updates.Fetch,
		cleanAll(slices.Concat(n.warnings, n.nodeWarnings(), node.NamesWarnings(n.names.Settings), n.names.warnings(n.device))),
	})
}

// nodeWarnings returns the warnings that the program has as well.
func (n *checked) nodeWarnings() []string {
	c := config.NewC(nil)
	c.Settings = n.settings
	return node.Warnings(c, n.bok)
}
