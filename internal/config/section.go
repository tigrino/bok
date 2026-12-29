package config

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// findSection returns the bok section and the file that contains it. Nebula merges its
// files, which can hide a broken section behind a valid one and ignores a later 0 or
// empty list. Bok reads the files itself for this reason, and accepts only one section.
func findSection(path string) (file string, node yaml.Node, err error) {
	files, err := configFiles(path, true)
	if err != nil {
		return "", yaml.Node{}, err
	}
	if len(files) == 0 {
		return "", yaml.Node{}, fmt.Errorf("no config files found at %s", path)
	}
	slices.Sort(files)

	var found []string
	for _, f := range files {
		text, err := os.ReadFile(f)
		if err != nil {
			return "", yaml.Node{}, fmt.Errorf("%s: %w", f, reason(err))
		}
		var root map[string]yaml.Node
		if err := yaml.Unmarshal(text, &root); err != nil {
			return "", yaml.Node{}, fmt.Errorf("%s: %w", f, err)
		}
		if n, ok := root["bok"]; ok {
			found = append(found, f)
			node = n
		}
	}
	switch len(found) {
	case 0:
		return "", yaml.Node{}, fmt.Errorf("no bok section in %s", path)
	case 1:
		return found[0], node, nil
	}
	return "", yaml.Node{}, fmt.Errorf("bok section in more than one file: %s", strings.Join(found, ", "))
}

// configFiles selects files by the rules of Nebula's config.C. Both must read the same
// files. named is true for the path given by the user, which may have any name.
func configFiles(path string, named bool) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		if ext := filepath.Ext(path); !named && ext != ".yaml" && ext != ".yml" {
			return nil, nil
		}
		return []string{abs}, nil
	}

	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", abs, reason(err))
	}
	var files []string
	for _, e := range entries {
		more, err := configFiles(filepath.Join(path, e.Name()), false)
		if err != nil {
			return nil, err
		}
		files = append(files, more...)
	}
	return files, nil
}

// reason removes the path from an error of package os, since the messages of this
// package begin with it.
func reason(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	return err
}

// section is a mapping whose options are not checked yet.
type section struct {
	file    string
	name    string
	line    int
	options map[string]yaml.Node
}

func newSection(file, name string, n yaml.Node) (*section, error) {
	n = target(n)
	s := &section{file: file, name: name, line: n.Line}
	if n.Kind != yaml.MappingNode || n.ShortTag() != "!!map" {
		return nil, s.errorAt(n.Line, "", "must be a mapping")
	}
	// Decoding applies merge keys and rejects duplicates.
	if err := n.Decode(&s.options); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return s, nil
}

// subsection returns a section without options if there is none called name.
func (s *section) subsection(name string) (*section, error) {
	full := s.name + "." + name
	n, ok := s.options[name]
	if !ok {
		return &section{file: s.file, name: full}, nil
	}
	return newSection(s.file, full, n)
}

// errorAt describes a problem with an option, or with the section itself if option is
// empty.
func (s *section) errorAt(line int, option, format string, args ...any) error {
	name := s.name
	if option != "" {
		name += "." + option
	}
	return fmt.Errorf("%s:%d: %s: %s", s.file, line, name, fmt.Sprintf(format, args...))
}

var (
	bokOptions  = []string{"key_file", "public_addrs", "max_datagram", "padding_max", "junk"}
	junkOptions = []string{"count_min", "count_max", "size_min", "size_max"}
)

// printableName excludes everything that could be a key.
var printableName = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)

// checkNames reports the alphabetically first unknown option. junk is nil if that
// section cannot be used.
func checkNames(bok, junk *section) error {
	type option struct {
		section *section
		name    string
	}
	var unknown []option
	collect := func(s *section, known []string) {
		for name := range s.options {
			if !slices.Contains(known, name) {
				unknown = append(unknown, option{s, name})
			}
		}
	}
	collect(bok, bokOptions)
	if junk != nil {
		collect(junk, junkOptions)
	}
	if len(unknown) == 0 {
		return nil
	}
	first := slices.MinFunc(unknown, func(a, b option) int {
		return cmp.Compare(a.section.name+"."+a.name, b.section.name+"."+b.name)
	})

	line := first.section.options[first.name].Line
	if !printableName.MatchString(first.name) {
		return bok.errorAt(line, "", "unknown option")
	}
	return first.section.errorAt(line, first.name, "unknown option")
}

// target replaces an alias by the node it refers to.
func target(n yaml.Node) yaml.Node {
	if n.Kind == yaml.AliasNode {
		return *n.Alias
	}
	return n
}

func isText(n yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && n.ShortTag() == "!!str"
}
