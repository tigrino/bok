//go:build linux

package libbok

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"

	"github.com/tigrino/bok/internal/names"
	"github.com/tigrino/bok/internal/node"
)

// nameSettings is the section bok_names together with what follows from the rest of the
// configuration.
type nameSettings struct {
	*names.Settings
	networks    []netip.Prefix // of the phone
	lighthouses []netip.Addr   // that are asked for their lists
	servers     []netip.Addr   // for lookups. Without one, they are off
	search      []string       // the zone comes first
	fingerprint string         // of the certificate of the phone
}

// choose fills in what depends on the certificates and the other sections.
func (s *nameSettings) choose(c *config.C, t *trusted, device deviceSettings) {
	s.networks = t.certificates[0].Networks()
	var own []netip.Prefix
	for _, crt := range t.certificates {
		own = append(own, crt.Networks()...)
	}
	s.lighthouses = node.AskedLighthouses(c, own)

	s.search = []string{s.Zone}
	if device.DNS == nil {
		first := slices.IndexFunc(s.lighthouses, func(a netip.Addr) bool { return contain(s.networks, a) })
		if first >= 0 {
			s.servers = s.lighthouses[first : first+1]
		}
		return
	}
	reachable := slices.Concat(s.networks, prefixes(device.Routes))
	for _, server := range device.DNS.Servers {
		// Check lets Nebula refuse everything that is no address.
		addr, err := netip.ParseAddr(server)
		if addr = addr.Unmap(); err == nil && contain(reachable, addr) &&
			!slices.ContainsFunc(own, func(n netip.Prefix) bool { return n.Addr() == addr }) {
			s.servers = append(s.servers, addr)
		}
	}
	for _, domain := range device.DNS.SearchDomains {
		if normal := normalDomain(domain); normal != "" && !names.Overlap(normal, s.Zone) &&
			!slices.ContainsFunc(s.search, func(d string) bool { return normalDomain(d) == normal }) {
			s.search = append(s.search, domain)
		}
	}
}

func normalDomain(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

func contain(networks []netip.Prefix, addr netip.Addr) bool {
	return slices.ContainsFunc(networks, func(n netip.Prefix) bool { return n.Contains(addr) })
}

func prefixes(routes []route) []netip.Prefix {
	var all []netip.Prefix
	for _, r := range routes {
		if p, err := netip.ParsePrefix(r.Route); err == nil {
			all = append(all, p)
		}
	}
	return all
}

// table also works without a pool and lists, and then contains only the fixed names.
func (s *nameSettings) table(pool *cert.CAPool, lists names.Lists) *names.Table {
	return names.NewTable(s.Settings, s.networks, s.search[1:], pool, lists)
}

// namesResult is the field names in the result of Check.
type namesResult struct {
	Zones         []string     `json:"zones"`
	Servers       []netip.Addr `json:"servers"`
	SearchDomains []string     `json:"search_domains"`
	Hosts         []fixedHost  `json:"hosts"`
}

type fixedHost struct {
	Names []string     `json:"names"`
	Addrs []netip.Addr `json:"addrs"`
}

// result returns nil if the names are switched off.
func (s *nameSettings) result() *namesResult {
	if !s.Enabled {
		return nil
	}
	r := &namesResult{
		Zones:         []string{s.Zone},
		Servers:       append([]netip.Addr{}, s.servers...),
		SearchDomains: s.search,
		Hosts:         []fixedHost{},
	}
	for _, e := range s.table(nil, nil).Hosts(time.Now()) {
		r.Hosts = append(r.Hosts, fixedHost{e.Names, e.Addrs})
	}
	return r
}

// warnings describes what could surprise the users of names, besides node.NamesWarnings. They are
// not part of the log of Start, because such a node has nothing to do with names.
func (s *nameSettings) warnings(device deviceSettings) (warnings []string) {
	if !s.Enabled {
		return nil
	}
	routes := prefixes(device.Routes)
	reachable := slices.Concat(s.networks, routes)
	for _, host := range s.Hosts {
		if slices.ContainsFunc(host.Addrs, func(a netip.Addr) bool { return !contain(reachable, a) }) {
			warnings = append(warnings, "bok_names.hosts: "+host.Name+" has an address outside of the VPN and its routes")
		}
	}
	switch {
	case len(s.servers) > 0:
	case device.DNS == nil:
		warnings = append(warnings, "bok_names: no lighthouse has an address in the VPN, lookups are off")
	default:
		warnings = append(warnings, "bok_names: dns.nameservers cannot be reached through the VPN, lookups are off")
	}
	if device.DNS == nil && slices.ContainsFunc(routes, func(p netip.Prefix) bool { return p.Bits() == 0 }) {
		warnings = append(warnings, "bok_names: all traffic goes through the VPN, but lookups of other names do not")
	}
	return warnings
}

// knownNames is the result of Names.
type knownNames struct {
	Node        string           `json:"node"`
	Zones       []string         `json:"zones"`
	Hosts       []node.NameEntry `json:"hosts"`
	Lighthouses []lighthouse     `json:"lighthouses"`
	Stored      *string          `json:"stored"`
}

type lighthouse struct {
	Addr         netip.Addr `json:"addr"`
	State        string     `json:"state"`
	Certificates int        `json:"certificates"`
}

// Names returns the known hosts as JSON. stored is the text from the last result for this
// network, or empty. The private key and the network keys are not needed. If all arguments are
// empty, the result is the state of the node that is running or was the last to run.
func (l *Library) Names(config, pki, stored string) (result string) {
	defer catch(func(text string) { result = failure(codeInternal, text) })
	if config == "" && pki == "" && stored == "" {
		known := l.namesOfNode()
		if known == nil {
			return failure(codeNoNames, "no node with names")
		}
		return toJSON(known)
	}
	known, err := readNames(config, pki, stored, time.Now())
	if err != nil {
		return failure(codeOf(err), err.Error())
	}
	return toJSON(known)
}

func readNames(config, pki, stored string, now time.Time) (*knownNames, error) {
	options, err := parsePKI(pki)
	if err != nil {
		return nil, err
	}
	n, c, err := checkSettings(config, options)
	if err != nil {
		return nil, coded(codeConfig, err)
	}
	t, err := readTrusted(c)
	if err != nil {
		return nil, err
	}
	for _, crt := range t.certificates {
		if err := verifyOnce(t.pool, crt, now); err != nil {
			return nil, err
		}
	}
	s := n.names
	if s.fingerprint, err = t.certificates[0].Fingerprint(); err != nil {
		return nil, coded(codeCert, fmt.Errorf("pki.cert: %w", err))
	}
	if !s.Enabled {
		return s.withoutHosts(), nil
	}

	s.choose(c, t, deviceSettings{Routes: installedRoutes(c), DNS: n.dns})
	all, storedErr := names.ParseLists(stored)
	lists := make(names.Lists)
	var asked []node.Lighthouse
	for _, addr := range s.lighthouses {
		l := node.Lighthouse{Addr: addr, State: node.FetchNone}
		if list := all[addr]; list != nil {
			lists[addr], l.Certificates = list, list.Len()
		}
		asked = append(asked, l)
	}
	known := s.withHosts(s.table(t.pool, lists).Hosts(now), nil, asked, lists)
	if storedErr != nil {
		known.Stored = nil
	}
	return known, nil
}

// withoutHosts is the result while the names are switched off.
func (s *nameSettings) withoutHosts() *knownNames {
	return &knownNames{Node: s.fingerprint, Zones: []string{s.Zone}, Hosts: []node.NameEntry{}, Lighthouses: []lighthouse{}}
}

// withHosts needs the state of a node, or one that looks the same. connected is nil without a node.
func (s *nameSettings) withHosts(entries []names.Entry, connected func([]netip.Addr) bool, asked []node.Lighthouse, lists names.Lists) *knownNames {
	known := s.withoutHosts()
	for i := range entries {
		entries[i].Certificate = clean(entries[i].Certificate)
	}
	known.Hosts = node.NameEntries(entries, connected)
	order := make([]netip.Addr, len(asked))
	for i, l := range asked {
		order[i] = l.Addr
		known.Lighthouses = append(known.Lighthouses, lighthouse{l.Addr, string(l.State), l.Certificates})
	}
	text := lists.Marshal(order)
	known.Stored = &text
	return known
}
