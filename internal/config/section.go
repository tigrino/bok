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

// findSection returns the bok section and the file that contains it.
func findSection(path string) (*section, error) {
	bok, err := findOptional(path, "bok")
	if err == nil && bok == nil {
		return nil, noSection(path)
	}
	return bok, err
}

// findOptional returns the section with this name, or nil if there is none. Nebula merges its
// files, which can hide a broken section behind a valid one and ignores a later 0 or
// empty list. Bok reads the files itself for this reason, and accepts only one section.
func findOptional(path, name string) (*section, error) {
	if err := CheckPath(path); err != nil {
		return nil, err
	}
	files, err := configFiles(path, true)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no config files found at %s", path)
	}
	slices.Sort(files)

	var found []string
	var root *section
	var seen []fs.FileInfo
	for _, f := range files {
		// Symbolic links can give a file several names.
		if info, err := os.Stat(f); err == nil {
			if slices.ContainsFunc(seen, func(s fs.FileInfo) bool { return os.SameFile(s, info) }) {
				continue
			}
			seen = append(seen, info)
		}
		r, err := readFile(f)
		if err != nil {
			return nil, err
		}
		if _, ok := r.options[name]; ok {
			found = append(found, f)
			root = r
		}
	}
	switch len(found) {
	case 0:
		return nil, nil
	case 1:
		return root.subsection(name)
	}
	return nil, fmt.Errorf("%s section in more than one file: %s", name, strings.Join(found, ", "))
}

func noSection(place string) error {
	return fmt.Errorf("no bok section in %s", place)
}

// CheckPath refuses a pipe or a device as the value of -config. It has to be called before
// Nebula reads the path, because the second reader of a pipe finds nothing or waits
// forever. A missing path is not reported here.
func CheckPath(path string) error {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Mode().IsRegular() {
		return nil
	}
	return fmt.Errorf("%s: not a regular file or directory", path)
}

func readFile(path string) (*section, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, reason(err))
	}
	return parseFile(path, text)
}

// parseFile returns the whole text as a section without a name. file is its name in
// errors.
func parseFile(file string, text []byte) (*section, error) {
	root := &section{file: file}
	var document yaml.Node
	if err := yaml.Unmarshal(text, &document); err != nil {
		return nil, root.yamlError(err)
	}
	if document.IsZero() {
		return root, nil // empty file
	}
	root.node = *document.Content[0]
	if err := root.node.Decode(&root.options); err != nil {
		return nil, root.yamlError(err)
	}
	return root, nil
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
	line    int // of the name
	node    yaml.Node
	options map[string]yaml.Node
}

// subsection returns a section without options if there is none called name.
func (s *section) subsection(name string) (*section, error) {
	sub := &section{file: s.file, name: strings.TrimPrefix(s.name+"."+name, "."), line: s.lineOf(name)}
	n, ok := s.options[name]
	if !ok {
		return sub, nil
	}
	sub.node = target(n)
	if sub.node.Kind != yaml.MappingNode || sub.node.ShortTag() != "!!map" {
		return nil, sub.errorAt(sub.node.Line, "", "must be a mapping")
	}
	// Decoding applies merge keys and rejects duplicates.
	if err := sub.node.Decode(&sub.options); err != nil {
		return nil, sub.yamlError(err)
	}
	return sub, nil
}

// lineOf returns the line of the name of an option. If a merge key added the option, it
// returns the line of the value instead.
func (s *section) lineOf(option string) int {
	for i := 0; i < len(s.node.Content); i += 2 {
		if s.node.Content[i].Value == option {
			return s.node.Content[i].Line
		}
	}
	return s.options[option].Line
}

func (s *section) yamlError(err error) error {
	return fmt.Errorf("%s: %s", s.file, HideKeys([]byte(err.Error())))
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
	bokOptions  = []string{"key_file", "public_addrs", "max_datagram", "padding_max", "junk", "watch_network"}
	junkOptions = []string{"count_min", "count_max", "size_min", "size_max"}
)

// printableName excludes everything that could be a key.
var printableName = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)

// checkNames reports the alphabetically first unknown option of the bok section. A junk
// section that cannot be used is reported later, when its turn comes.
func (s *section) checkNames() error {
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
	collect(s, bokOptions)
	if junk, err := s.subsection("junk"); err == nil {
		collect(junk, junkOptions)
	}
	if len(unknown) == 0 {
		return nil
	}
	first := slices.MinFunc(unknown, func(a, b option) int {
		return cmp.Compare(a.section.name+"."+a.name, b.section.name+"."+b.name)
	})
	if !printableName.MatchString(first.name) {
		return s.errorAt(first.section.lineOf(first.name), "", "unknown option")
	}
	return first.section.unknown(first.name)
}

func (s *section) unknown(name string) error {
	line := s.lineOf(name)
	if !printableName.MatchString(name) {
		name = ""
	}
	return s.errorAt(line, name, "unknown option")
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
