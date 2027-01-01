package config

import (
	"fmt"
	"net/netip"
	"path/filepath"

	"github.com/tigrino/bok/internal/codec"
	"github.com/tigrino/bok/internal/transport"
	"go.yaml.in/yaml/v3"
)

// Load reads the bok section and the key file. path is the value of -config.
// listenPort is Nebula's listen.port, 0 if it is dynamic or not set.
//
// An error never contains the value of an option, because it could be a key that was
// put in the wrong place.
func Load(path string, listenPort int) (*transport.Settings, error) {
	bok, err := findSection(path)
	if err != nil {
		return nil, err
	}
	if err := bok.checkNames(); err != nil {
		return nil, err
	}
	keyFile, err := bok.keyFile()
	if err != nil {
		return nil, err
	}
	s, err := bok.settings(listenPort)
	if err != nil {
		return nil, err
	}
	if s.Keys, err = loadKeys(keyFile); err != nil {
		return nil, fmt.Errorf("key file %s: %w", HideKeys([]byte(keyFile)), err)
	}
	return s, nil
}

// LoadSection reads the bok section like Load, but without its keys. The option key_file is
// neither required nor checked, because the configuration can be that of another computer.
func LoadSection(path string, listenPort int) (*transport.Settings, error) {
	bok, err := findSection(path)
	if err != nil {
		return nil, err
	}
	if err := bok.checkNames(); err != nil {
		return nil, err
	}
	return bok.settings(listenPort)
}

// ParseSection reads the bok section from the text of one YAML file. The settings have no
// keys. The option key_file is neither required nor checked. Errors are those of Load,
// with "config" in place of the file.
func ParseSection(text []byte, listenPort int) (*transport.Settings, error) {
	const name = "config"
	root, err := parseFile(name, text)
	if err != nil {
		return nil, err
	}
	if _, ok := root.options["bok"]; !ok {
		return nil, noSection(name)
	}
	bok, err := root.subsection("bok")
	if err != nil {
		return nil, err
	}
	if err := bok.checkNames(); err != nil {
		return nil, err
	}
	return bok.settings(listenPort)
}

// settings reads all options except key_file.
func (s *section) settings(listenPort int) (*transport.Settings, error) {
	var t transport.Settings
	var err error
	if t.PublicAddrs, err = s.publicAddrs(listenPort); err != nil {
		return nil, err
	}
	if t.MaxDatagram, err = s.integer("max_datagram", 1232, 576, 1452); err != nil {
		return nil, err
	}
	if t.PaddingMax, err = s.integer("padding_max", 512, 0, 1024); err != nil {
		return nil, err
	}
	junk, err := s.subsection("junk")
	if err != nil {
		return nil, err
	}
	j := &t.Junk
	if j.CountMin, j.CountMax, err = junk.limits("count", 2, 5, 0, 16); err != nil {
		return nil, err
	}
	if j.SizeMin, j.SizeMax, err = junk.limits("size", 64, 512, codec.Overhead, t.MaxDatagram); err != nil {
		return nil, err
	}
	if t.WatchNetwork, err = s.boolean("watch_network", true); err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *section) keyFile() (string, error) {
	n, ok := s.options["key_file"]
	if !ok {
		return "", s.errorAt(s.line, "key_file", "missing")
	}
	n = target(n)
	if !isText(n) {
		return "", s.errorAt(n.Line, "key_file", "must be a string")
	}
	// A key without its prefix can begin with a slash. Taken as a path, it would appear in
	// the error about the missing file.
	_, err := codec.DecodeKey("bok1:" + n.Value)
	if err == nil || !filepath.IsAbs(n.Value) {
		return "", s.errorAt(n.Line, "key_file", "must be an absolute path")
	}
	return n.Value, nil
}

func (s *section) publicAddrs(listenPort int) ([]netip.AddrPort, error) {
	const name = "public_addrs"
	n, ok := s.options[name]
	if !ok {
		return nil, nil
	}
	n = target(n)
	if n.Kind != yaml.SequenceNode || n.ShortTag() != "!!seq" {
		return nil, s.errorAt(n.Line, name, "must be a list")
	}
	var addrs []netip.AddrPort
	for i, entry := range n.Content {
		e := target(*entry)
		addr, ok := parsePublicAddr(e)
		if !ok {
			return nil, s.errorAt(e.Line, name, "entry %d is not an address or address:port", i+1)
		}
		if addr.Port() == 0 && listenPort == 0 {
			return nil, s.errorAt(e.Line, name, "entry %d has no port and listen.port is 0", i+1)
		}
		addrs = append(addrs, addr)
	}
	return addrs, nil
}

// parsePublicAddr returns port 0 for an entry without a port.
func parsePublicAddr(n yaml.Node) (netip.AddrPort, bool) {
	if !isText(n) {
		return netip.AddrPort{}, false
	}
	var ap netip.AddrPort
	if a, err := netip.ParseAddr(n.Value); err == nil {
		ap = netip.AddrPortFrom(a, 0)
	} else if ap, err = netip.ParseAddrPort(n.Value); err != nil || ap.Port() == 0 {
		return netip.AddrPort{}, false
	}
	// The canonical form counts, because peers that use a mapped or translated address
	// reach the IPv4 address inside it.
	a := codec.CanonicalAddr(ap.Addr())
	if ap.Addr().Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
		return netip.AddrPort{}, false
	}
	return ap, true
}

func (s *section) integer(name string, preset, lowest, highest int) (int, error) {
	n, ok := s.options[name]
	if !ok {
		return preset, nil
	}
	n = target(n)
	// The tag decides, because the decoder would accept 1232.0 as well.
	if n.Kind != yaml.ScalarNode || n.ShortTag() != "!!int" {
		return 0, s.errorAt(n.Line, name, "must be an integer")
	}
	var v int
	// Decode fails if the number does not fit into an int.
	if n.Decode(&v) != nil || v < lowest || v > highest {
		return 0, s.errorAt(n.Line, name, "must be between %d and %d", lowest, highest)
	}
	return v, nil
}

func (s *section) boolean(name string, preset bool) (bool, error) {
	n, ok := s.options[name]
	if !ok {
		return preset, nil
	}
	n = target(n)
	var v bool
	if n.Kind != yaml.ScalarNode || n.ShortTag() != "!!bool" || n.Decode(&v) != nil {
		return false, s.errorAt(n.Line, name, "must be true or false")
	}
	return v, nil
}

// limits reads the options name_min and name_max.
func (s *section) limits(name string, presetMin, presetMax, lowest, highest int) (low, high int, err error) {
	if low, err = s.integer(name+"_min", presetMin, lowest, highest); err != nil {
		return 0, 0, err
	}
	if high, err = s.integer(name+"_max", presetMax, lowest, highest); err != nil {
		return 0, 0, err
	}
	if low > high {
		return 0, 0, s.errorAt(s.line, "", "%s_min is above %s_max", name, name)
	}
	return low, high, nil
}
