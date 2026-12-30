package config

import (
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/tigrino/bok/internal/names"
	"go.yaml.in/yaml/v3"
)

var namesOptions = []string{"enabled", "zone", "hosts"}

// LoadNames reads the section bok_names. path is the value of -config. The section may be
// missing. As for Load, an error never contains the value of an option.
func LoadNames(path string) (*names.Settings, error) {
	s, err := findOptional(path, "bok_names")
	if err != nil {
		return nil, err
	}
	return s.names()
}

// ParseNames reads the section bok_names from the text of one YAML file. Errors are those of
// LoadNames, with "config" in place of the file.
func ParseNames(text []byte) (*names.Settings, error) {
	const name = "bok_names"
	root, err := parseFile("config", text)
	if err != nil {
		return nil, err
	}
	if _, ok := root.options[name]; !ok {
		return names.Default(), nil
	}
	s, err := root.subsection(name)
	if err != nil {
		return nil, err
	}
	return s.names()
}

// names returns the defaults if s is nil.
func (s *section) names() (*names.Settings, error) {
	n := names.Default()
	if s == nil {
		return n, nil
	}
	for _, name := range slices.Sorted(maps.Keys(s.options)) {
		if !slices.Contains(namesOptions, name) {
			return nil, s.unknown(name)
		}
	}
	if v, ok := s.options["enabled"]; ok {
		v = target(v)
		if v.Kind != yaml.ScalarNode || v.ShortTag() != "!!bool" || v.Decode(&n.Enabled) != nil {
			return nil, s.errorAt(v.Line, "enabled", "must be true or false")
		}
	}
	if v, ok := s.options["zone"]; ok {
		v = target(v)
		zone, ok := dnsName(v.Value)
		if !ok || !isText(v) || len(zone) > names.MaxZone {
			return nil, s.errorAt(v.Line, "zone", "not a DNS name")
		}
		if _, ok := names.CheckZone(zone); !ok {
			return nil, s.errorAt(v.Line, "zone", "reserved")
		}
		n.Zone = zone
	}
	hosts, err := s.subsection("hosts")
	if err != nil {
		return nil, err
	}
	if len(hosts.options) > names.MaxHosts {
		return nil, hosts.errorAt(hosts.node.Line, "", "more than %d names", names.MaxHosts)
	}
	for _, written := range slices.Sorted(maps.Keys(hosts.options)) {
		host, problem := fixedName(written, hosts.options[written], n)
		if problem != "" {
			return nil, hosts.errorAt(hosts.lineOf(written), "", "%s", problem)
		}
		n.Hosts = append(n.Hosts, host)
	}
	slices.SortFunc(n.Hosts, func(a, b names.Host) int { return strings.Compare(a.Name, b.Name) })
	return n, nil
}

// dnsName also refuses what looks like a network key. In lower case, as names are shown, the
// filter for the output would not recognise it any more.
func dnsName(text string) (string, bool) {
	if hideInText(text) != text {
		return "", false
	}
	return names.CleanName(text)
}

// fixedName reads one entry of hosts. n contains the entries before it.
func fixedName(written string, value yaml.Node, n *names.Settings) (host names.Host, problem string) {
	name, ok := dnsName(written)
	if !ok {
		return host, "not a DNS name"
	}
	if name != n.Zone && !strings.Contains(name, ".") {
		name += "." + n.Zone
	}
	if name != n.Zone && !strings.HasSuffix(name, "."+n.Zone) {
		return host, "the name is not in the zone"
	}
	if slices.ContainsFunc(n.Hosts, func(h names.Host) bool { return h.Name == name }) {
		return host, "the name appears twice"
	}

	entries := []*yaml.Node{&value}
	if v := target(value); v.Kind == yaml.SequenceNode && v.ShortTag() == "!!seq" {
		entries = v.Content
	}
	if len(entries) < 1 || len(entries) > names.MaxAddrs ||
		slices.ContainsFunc(entries, func(e *yaml.Node) bool { return !isText(target(*e)) }) {
		return host, "must have 1 to 8 addresses"
	}
	for _, e := range entries {
		addr, ok := hostAddr(target(*e).Value)
		if !ok || slices.Contains(host.Addrs, addr) {
			return host, "not a usable address"
		}
		host.Addrs = append(host.Addrs, addr)
	}
	host.Name = name
	return host, ""
}

func hostAddr(text string) (addr netip.Addr, ok bool) {
	addr, err := netip.ParseAddr(text)
	if err != nil || addr.Zone() != "" {
		return addr, false
	}
	addr = addr.Unmap()
	broadcast := netip.AddrFrom4([4]byte{255, 255, 255, 255})
	return addr, !addr.IsUnspecified() && !addr.IsLoopback() && !addr.IsMulticast() && addr != broadcast
}
