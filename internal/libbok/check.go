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

	dnsSection any // removed from settings, only Check lets Nebula read it
}

// check runs the checks that Check, Start and Reload have in common. It opens nothing that
// the arguments name. The first error ends it.
func check(a arguments) (*checked, error) {
	pki, err := parsePKI(a.pki)
	if err != nil {
		return nil, err
	}
	if err := checkText(a.config); err != nil {
		return nil, coded(codeConfig, err)
	}
	c := config.NewC(slog.New(slog.DiscardHandler))
	bok, err := load(c, a.config)
	if err != nil {
		return nil, coded(codeConfig, err)
	}
	for name, text := range pki {
		node.SetOption(c, "pki."+name, text)
	}
	c.Settings = bokconfig.HideSecrets(c.Settings)
	n := &checked{bok: bok, dnsSection: c.Get("dns")}
	dns := readDNS(c)
	n.warnings = removeSections(c)
	if err := checkValues(c); err != nil {
		return nil, coded(codeConfig, err)
	}
	if err := logging.ApplyConfig(logging.NewLogger(io.Discard), c); err != nil {
		return nil, coded(codeConfig, err)
	}
	if err := node.CheckValues(c); err != nil {
		return nil, coded(codeConfig, err)
	}
	if err := checkCost(c); err != nil {
		return nil, coded(codeConfig, err)
	}
	if bok.Keys, err = bokconfig.ParseKeys([]byte(a.keys)); err != nil {
		return nil, coded(codeKeys, fmt.Errorf("keys: %w", err))
	}
	if n.certificate, err = checkCertificates(c, time.Now()); err != nil {
		return nil, err
	}
	if err := checkRoutes(c, n.certificate.Networks()); err != nil {
		return nil, err
	}
	n.device = deviceSettings{Routes: installedRoutes(c), MTU: mtu(c), DNS: dns}
	n.lighthouses = lighthouses(c)
	n.settings = c.Settings
	return n, nil
}

// load reads the text into c and returns the settings of its bok section.
func load(c *config.C, text string) (*transport.Settings, error) {
	loadErr := c.LoadString(text)
	port := node.ListenPort(c)
	if loadErr != nil {
		// Without a configuration there is no port, but that is not the mistake.
		port = 1
	}
	bok, err := bokconfig.ParseSection([]byte(text), port)
	if err != nil {
		return nil, err
	}
	if loadErr != nil {
		return nil, fmt.Errorf("config: %w", loadErr)
	}
	return bok, nil
}

// test lets Nebula check the configuration. Its log is discarded, because it contains the
// complete configuration. Nebula would look up the host names in static_host_map, and the
// author of the configuration could find out who examines it, so it gets addresses instead.
func (n *checked) test(withDNS bool) error {
	l := slog.New(slog.DiscardHandler)
	c := config.NewC(l)
	c.Settings, _, _ = withoutHostNames(n.settings)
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
		Name      string `json:"name"`
		NotBefore string `json:"not_before"`
		NotAfter  string `json:"not_after"`
	}
	networks := []string{}
	for _, network := range n.certificate.Networks() {
		networks = append(networks, network.String())
	}
	return toJSON(struct {
		Certificate certificate `json:"certificate"`
		Networks    []string    `json:"networks"`
		deviceSettings
		Warnings []string `json:"warnings"`
	}{
		certificate{clean(n.certificate.Name()), utc(n.certificate.NotBefore()), utc(n.certificate.NotAfter())},
		networks,
		n.device,
		cleanAll(slices.Concat(n.warnings, n.nodeWarnings())),
	})
}

// nodeWarnings returns the warnings that the program has as well.
func (n *checked) nodeWarnings() []string {
	c := config.NewC(nil)
	c.Settings = n.settings
	return node.Warnings(c, n.bok)
}
