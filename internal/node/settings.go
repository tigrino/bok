package node

import (
	"maps"
	"strings"

	"github.com/slackhq/nebula/config"
)

// SetOption changes one option, for example "listen.port". The maps on the way are copied,
// because other goroutines may be reading them, and created if they are missing or not
// mappings.
func SetOption(c *config.C, option string, value any) {
	c.Settings = withOption(c.Settings, strings.Split(option, "."), value)
}

func withOption(m map[string]any, path []string, value any) map[string]any {
	copied := maps.Clone(m)
	if copied == nil {
		copied = make(map[string]any)
	}
	if len(path) > 1 {
		inner, _ := copied[path[0]].(map[string]any)
		value = withOption(inner, path[1:], value)
	}
	copied[path[0]] = value
	return copied
}

// restoreOption gives an option the value that it has in previous, or removes it.
func restoreOption(c *config.C, previous map[string]any, option string) {
	path := strings.Split(option, ".")
	if value, ok := lookup(previous, path); ok {
		SetOption(c, option, value)
	} else {
		c.Settings = withoutOption(c.Settings, path)
	}
}

func lookup(m map[string]any, path []string) (value any, ok bool) {
	for _, name := range path[:len(path)-1] {
		m, _ = m[name].(map[string]any)
	}
	value, ok = m[path[len(path)-1]]
	return value, ok
}

func withoutOption(m map[string]any, path []string) map[string]any {
	copied := maps.Clone(m)
	if len(path) == 1 {
		delete(copied, path[0])
	} else if inner, ok := m[path[0]].(map[string]any); ok {
		copied[path[0]] = withoutOption(inner, path[1:])
	}
	return copied
}

// ListenPort returns listen.port as Nebula uses it. Nebula cuts off the upper bits.
func ListenPort(c *config.C) int {
	return int(uint16(c.GetInt("listen.port", 0)))
}
