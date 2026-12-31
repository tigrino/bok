package config

import (
	"maps"
	"path/filepath"
	"slices"

	"go.yaml.in/yaml/v3"
)

const updatesSection = "bok_updates"

var updatesOptions = []string{"fetch", "directory"}

// Updates is the section bok_updates.
type Updates struct {
	Fetch      bool   // the node takes updates from its lighthouses
	IsFetchSet bool   // the option is there, whatever its value is
	Directory  string // of a lighthouse, with the packages that it hands out. Empty without one
}

// LoadUpdates reads the section bok_updates. path is the value of -config. The section may be
// missing. As for Load, an error never contains the value of an option.
func LoadUpdates(path string) (*Updates, error) {
	s, err := findOptional(path, updatesSection)
	if err != nil {
		return nil, err
	}
	return s.updates()
}

// ParseUpdates reads the section bok_updates from the text of one YAML file. Errors are those of
// LoadUpdates, with "config" in place of the file.
func ParseUpdates(text []byte) (*Updates, error) {
	root, err := parseFile("config", text)
	if err != nil {
		return nil, err
	}
	if _, ok := root.options[updatesSection]; !ok {
		return &Updates{}, nil
	}
	s, err := root.subsection(updatesSection)
	if err != nil {
		return nil, err
	}
	return s.updates()
}

// updates returns the defaults if s is nil.
func (s *section) updates() (*Updates, error) {
	u := &Updates{}
	if s == nil {
		return u, nil
	}
	for _, name := range slices.Sorted(maps.Keys(s.options)) {
		if !slices.Contains(updatesOptions, name) {
			return nil, s.unknown(name)
		}
	}
	if v, ok := s.options["fetch"]; ok {
		v = target(v)
		if v.Kind != yaml.ScalarNode || v.ShortTag() != "!!bool" || v.Decode(&u.Fetch) != nil {
			return nil, s.errorAt(v.Line, "fetch", "must be true or false")
		}
		u.IsFetchSet = true
	}
	if v, ok := s.options["directory"]; ok {
		v = target(v)
		if !isText(v) || !filepath.IsAbs(v.Value) {
			return nil, s.errorAt(v.Line, "directory", "must be an absolute path")
		}
		u.Directory = filepath.Clean(v.Value)
	}
	return u, nil
}
