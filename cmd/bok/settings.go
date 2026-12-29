package main

import (
	"log/slog"
	"maps"
	"net/http"
	"strings"

	"github.com/slackhq/nebula/config"
)

// setOption changes an option of Nebula. The maps on the way are copied, because other
// goroutines may be reading them, and created if they are missing or not mappings.
func setOption(c *config.C, option string, value any) {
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

// statsPath returns stats.path if Nebula uses it, otherwise "".
func statsPath(c *config.C) string {
	if c.GetString("stats.type", "") != "prometheus" {
		return ""
	}
	return c.GetString("stats.path", "")
}

// validStatsPath tests the path as Nebula will use it. Nebula does not check it, not even
// with -test, and the running node would panic. Nebula itself refuses an empty path.
func validStatsPath(c *config.C) (valid bool) {
	path := statsPath(c)
	if path == "" {
		return true
	}
	defer func() { valid = recover() == nil }()
	http.NewServeMux().Handle(path, http.NotFoundHandler())
	return true
}

// keepStatsPath replaces an invalid path in a reload by the previous one, so that the
// node survives. It returns the path that is now in the settings. An empty one makes
// Nebula refuse the new statistics and keep the old ones.
func keepStatsPath(l *slog.Logger, previous string, c *config.C, r *config.Reload) string {
	if !validStatsPath(c) {
		l.Error("stats.path is not a valid path, the previous value stays active")
		r.Failed()
		setOption(c, "stats.path", previous)
	}
	return statsPath(c)
}
