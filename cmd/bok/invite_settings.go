//go:build linux

package main

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/slackhq/nebula/config"
	bokconfig "github.com/tigrino/bok/internal/config"
	"github.com/tigrino/bok/internal/names"
	"github.com/tigrino/bok/internal/node"
	"go.yaml.in/yaml/v3"
)

// phoneSettings are the options that a phone needs, in the order in which they are printed.
type phoneSettings struct {
	Lighthouse struct {
		Hosts []string `yaml:"hosts,flow"`
	} `yaml:"lighthouse"`
	StaticHostMap map[string]flowList `yaml:"static_host_map"`
	StaticMap     map[string]any      `yaml:"static_map,omitempty"`
	Relay         map[string]flowList `yaml:"relay,omitempty"`
	Listen        map[string]any      `yaml:"listen,omitempty"`
	Tun           map[string]any      `yaml:"tun,omitempty"`
	Cipher        any                 `yaml:"cipher,omitempty"`
	PKI           map[string]any      `yaml:"pki,omitempty"`
	Punchy        map[string]bool     `yaml:"punchy,flow"`
	Firewall      struct {
		Outbound []map[string]string `yaml:"outbound,flow"`
		Inbound  []map[string]string `yaml:"inbound,flow"`
	} `yaml:"firewall"`
	BokNames map[string]any `yaml:"bok_names,omitempty"`
	Bok      map[string]any `yaml:"bok"`
}

// flowList is written in one line.
type flowList []string

func (l flowList) MarshalYAML() (any, error) {
	n := &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle}
	for _, text := range l {
		n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: text, Style: yaml.DoubleQuotedStyle})
	}
	return n, nil
}

// printSettings prints the settings for phones, taken from the configuration of a node.
func printSettings(path string) error {
	if path == "" {
		var err error
		if path, err = defaultConfigPath(); err != nil {
			return err
		}
	}
	if err := bokconfig.CheckPath(path); err != nil {
		return err
	}
	c := config.NewC(slog.New(slog.DiscardHandler))
	if err := c.Load(path); err != nil {
		return err
	}
	own, err := bokconfig.LoadSection(path, node.ListenPort(c))
	if err != nil {
		return err
	}
	hosts, err := bokconfig.LoadNames(path)
	if err != nil {
		return err
	}
	c.Settings = bokconfig.HideSecrets(c.Settings)
	s, err := settingsFrom(c, path, own.PublicAddrs, hosts)
	if err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	var b strings.Builder
	encoder := yaml.NewEncoder(&b)
	encoder.SetIndent(2)
	if err := encoder.Encode(s); err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	_, err = fmt.Fprint(stdout, b.String())
	return err
}

func settingsFrom(c *config.C, path string, public []netip.AddrPort, hosts *names.Settings) (*phoneSettings, error) {
	s := &phoneSettings{StaticHostMap: make(map[string]flowList), Bok: make(map[string]any)}
	section, _ := c.Settings["bok"].(map[string]any) // LoadSection has checked it
	for name, value := range section {
		// Phones with version 1.3.0 refuse watch_network, and it has no effect there.
		if name != "key_file" && name != "public_addrs" && name != "watch_network" {
			s.Bok[name] = value
		}
	}

	section, _ = c.Settings["bok_names"].(map[string]any)
	_, hasZone := section["zone"]
	s.BokNames = namesForPhones(hosts, hasZone)

	known := staticHosts(c)
	lighthouses, relays := c.GetStringSlice("lighthouse.hosts", nil), c.GetStringSlice("relay.relays", nil)
	isLighthouse, isRelay := c.GetBool("lighthouse.am_lighthouse", false), c.GetBool("relay.am_relay", false)
	if isLighthouse || isRelay {
		own, err := ownAddresses(c)
		if err != nil {
			return nil, err
		}
		var places []string
		for _, place := range public {
			if place.Port() == 0 {
				place = netip.AddrPortFrom(place.Addr(), uint16(node.ListenPort(c)))
			}
			places = append(places, place.String())
		}
		if isLighthouse && len(places) == 0 {
			return nil, errors.New("the node is a lighthouse without bok.public_addrs")
		}
		for _, address := range own {
			if isLighthouse && !slices.Contains(lighthouses, address.String()) {
				lighthouses = append(slices.Clone(lighthouses), address.String())
			}
			if isRelay && !slices.Contains(relays, address.String()) {
				relays = append(slices.Clone(relays), address.String())
			}
			if len(places) > 0 {
				known[address] = places
			}
		}
	}

	found, names, six := false, false, false
	for n, host := range append(slices.Clone(lighthouses), relays...) {
		address, err := netip.ParseAddr(host)
		if err != nil || len(known[address.Unmap()]) == 0 {
			continue
		}
		found = found || n < len(lighthouses)
		places := known[address.Unmap()]
		s.StaticHostMap[host] = places
		for _, place := range places {
			name, _, err := net.SplitHostPort(place)
			if err != nil {
				continue
			}
			outer, err := netip.ParseAddr(name)
			names = names || err != nil
			six = six || err == nil && !outer.Unmap().Is4()
		}
	}
	if !found {
		return nil, fmt.Errorf("no lighthouse with an address in %s", path)
	}
	s.Lighthouse.Hosts = lighthouses
	if len(relays) > 0 {
		s.Relay = map[string]flowList{"relays": relays}
	}
	network := c.Get("static_map.network")
	if six || names && network != nil && network != "ip4" {
		// Nebula listens on IPv4 only by default and could not reach the address.
		s.Listen = map[string]any{"host": "::"}
	}
	if names && network != nil {
		s.StaticMap = map[string]any{"network": network}
	}
	if mtu := c.Get("tun.mtu"); mtu != nil {
		s.Tun = map[string]any{"mtu": mtu}
	}
	s.Cipher = c.Get("cipher")
	if blocked := c.GetStringSlice("pki.blocklist", nil); len(blocked) > 0 {
		s.PKI = map[string]any{"blocklist": blocked}
	}
	s.Punchy = map[string]bool{"punch": true, "respond": true}
	s.Firewall.Outbound = []map[string]string{{"port": "any", "proto": "any", "host": "any"}}
	s.Firewall.Inbound = []map[string]string{{"port": "any", "proto": "icmp", "host": "any"}}
	return s, nil
}

// namesForPhones returns the section bok_names without enabled, which would switch off the lookups
// on a phone. It does not use the values that Nebula has read, because a name such as 1e3 is a number
// there.
func namesForPhones(s *names.Settings, hasZone bool) map[string]any {
	section := make(map[string]any)
	if hasZone {
		section["zone"] = s.Zone
	}
	hosts := make(map[string]any)
	for _, host := range s.Hosts {
		name := host.Name
		// Without the zone, which also saves room in the QR codes. "5.bok" cannot be shortened, and
		// "bok.bok" would become the zone.
		if label, ok := strings.CutSuffix(name, "."+s.Zone); ok && !strings.Contains(label, ".") && label != s.Zone {
			if _, ok := names.CleanName(label); ok {
				name = label
			}
		}
		addrs := make([]string, len(host.Addrs))
		for i, addr := range host.Addrs {
			addrs[i] = addr.String()
		}
		if hosts[name] = addrs; len(addrs) == 1 {
			hosts[name] = addrs[0]
		}
	}
	if len(hosts) > 0 {
		section["hosts"] = hosts
	}
	return section
}

// ownAddresses reads the VPN addresses of the node from its certificate.
func ownAddresses(c *config.C) ([]netip.Addr, error) {
	text := []byte(c.GetString("pki.cert", ""))
	if !strings.Contains(string(text), "-----BEGIN") {
		name := string(text)
		if name == "" {
			return nil, errors.New("pki.cert is missing")
		}
		var err error
		if text, err = os.ReadFile(name); err != nil {
			return nil, fmt.Errorf("%s: %w", name, reason(err))
		}
	}
	certificates, err := readCertificates(text)
	if err != nil {
		return nil, fmt.Errorf("pki.cert: %w", err)
	}
	unique := make(map[netip.Addr]bool)
	for _, crt := range certificates {
		for _, network := range crt.Networks() {
			unique[network.Addr().Unmap()] = true
		}
	}
	return slices.SortedFunc(maps.Keys(unique), netip.Addr.Compare), nil
}
