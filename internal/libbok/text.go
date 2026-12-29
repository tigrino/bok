//go:build linux

package libbok

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Limits for the text of a configuration. A small text can cost its readers gigabytes or
// minutes: aliases stand for copies, the YAML decoder compares each name of a mapping with
// all others, and Nebula writes the whole configuration as text to check it.
const (
	maxConfig   = 1 << 20
	maxExpanded = 4 << 20 // as Nebula writes it, with a copy for each alias
	maxNames    = 4096    // in one mapping
	maxPairs    = 1 << 26 // of names to compare in all mappings, a fraction of a second
	maxDepth    = 32      // Nebula's own options have 6 levels
)

var errExpanded = errors.New("config: larger than 4 MiB when its aliases are expanded")

// checkText must come before everything else that reads the text. It looks only at the
// parsed form, which takes time and memory in proportion to the text.
func checkText(text string) error {
	if len(text) > maxConfig {
		return errors.New("config: larger than 1 MiB")
	}
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(text), &document); err != nil {
		return nil // The decoder will find the same error. It has the agreed text.
	}
	c := textChecker{inside: make(map[*yaml.Node]bool)}
	return c.visit(&document, 0)
}

// textChecker adds up what the decoder and Nebula have to do. Like the decoder, it visits the
// target of an alias again for each alias.
type textChecker struct {
	size   int
	pairs  int
	inside map[*yaml.Node]bool // targets of aliases around the current node
}

func (c *textChecker) visit(n *yaml.Node, depth int) error {
	if n.Kind == yaml.AliasNode {
		if c.inside[n.Alias] {
			return nil // refused by the decoder
		}
		c.inside[n.Alias] = true
		defer delete(c.inside, n.Alias)
		return c.visit(n.Alias, depth)
	}

	if depth > maxDepth {
		return fmt.Errorf("config:%d: more than %d levels", n.Line, maxDepth)
	}
	// Each line is indented by up to 4 characters for each level.
	c.size += len(n.Value) + (1+strings.Count(n.Value, "\n"))*(1+4*depth)
	if c.size > maxExpanded {
		return errExpanded
	}
	if n.Kind == yaml.MappingNode {
		if err := c.checkNames(n); err != nil {
			return err
		}
	}
	for _, inner := range n.Content {
		if err := c.visit(inner, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// printableName excludes everything that could be a key.
var printableName = regexp.MustCompile(`^[a-z0-9_.]{1,32}$`)

// checkNames refuses the repeated names that the decoder refuses. It would write a line for
// each pair of them.
func (c *textChecker) checkNames(mapping *yaml.Node) error {
	names := len(mapping.Content) / 2
	if names > maxNames {
		return fmt.Errorf("config:%d: more than %d names in one section", mapping.Line, maxNames)
	}
	if c.pairs += names * names / 2; c.pairs > maxPairs {
		return errors.New("config: too many names in all sections together")
	}
	type name struct {
		kind  yaml.Kind
		value string
	}
	lines := make(map[name]int, names)
	for i := 0; i < len(mapping.Content); i += 2 {
		n := mapping.Content[i]
		first, repeated := lines[name{n.Kind, n.Value}]
		if !repeated {
			lines[name{n.Kind, n.Value}] = n.Line
			continue
		}
		if printableName.MatchString(n.Value) {
			return fmt.Errorf("config:%d: %s: repeats the name in line %d", n.Line, n.Value, first)
		}
		return fmt.Errorf("config:%d: repeats the name in line %d", n.Line, first)
	}
	return nil
}
