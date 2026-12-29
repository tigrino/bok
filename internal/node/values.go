package node

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/slackhq/nebula/config"
)

// rule refuses values with which Nebula v1.12.0 panics or uses up the memory. The limits
// must be checked again for each new version of Nebula.
type rule struct {
	// options get their previous values if the rule is violated in a reload.
	options []string
	// condition is an option that decides whether the rule applies. It can activate a
	// value that had no effect before and is therefore also in the previous configuration.
	condition string
	check     func(c *config.C) error
}

// A value that Nebula replaces by its default is allowed, so each check reads the options
// with the functions that Nebula uses.
var rules = []rule{
	{
		// Division by zero with the first tunnel.
		options: []string{"counters.try_promote", "counters.requery_every_packets"},
		check: func(c *config.C) error {
			for _, option := range []string{"counters.try_promote", "counters.requery_every_packets"} {
				if c.GetUint32(option, 1) == 0 {
					return refuse(option, "must not be 0")
				}
			}
			return nil
		},
	},
	{
		// Nebula multiplies it by a second. The result must be a positive duration.
		options: []string{"lighthouse.interval"},
		check:   between("lighthouse.interval", 10, 0, 9223372036),
	},
	{
		// The number of slots in a table follows from this option and the next one, and
		// also a duration that must not overflow.
		options: []string{"handshakes.try_interval"},
		check: func(c *config.C) error {
			if d := c.GetDuration("handshakes.try_interval", time.Second); d <= 0 || d > time.Hour {
				return refuse("handshakes.try_interval", "must be greater than 0 and at most 1h")
			}
			return nil
		},
	},
	{
		options: []string{"handshakes.retries"},
		check:   between("handshakes.retries", 10, 0, 1000),
	},
	{
		options: []string{"handshakes.trigger_buffer"},
		check:   between("handshakes.trigger_buffer", 64, 0, 1<<20),
	},
	{
		options: []string{"handshakes.query_buffer"},
		check: func(c *config.C) error {
			if c.GetUint32("handshakes.query_buffer", 0) > 1<<20 {
				return refuse("handshakes.query_buffer", "must not be above %d", 1<<20)
			}
			return nil
		},
	},
	{
		// The number of slots in a table is twice the longer one in seconds.
		options: []string{"timers.connection_alive_interval", "timers.pending_deletion_interval"},
		check: first(
			between("timers.connection_alive_interval", 5, 1, 7*24*3600),
			between("timers.pending_deletion_interval", 10, 1, 7*24*3600)),
	},
	{
		options:   []string{"static_map.cadence"},
		condition: "static_host_map",
		check: func(c *config.C) error {
			// Nebula reports a text that is not a duration.
			d, err := time.ParseDuration(c.GetString("static_map.cadence", "30s"))
			if err == nil && d <= 0 && hasStaticNames(c) {
				return refuse("static_map.cadence", "must be greater than 0")
			}
			return nil
		},
	},
	{
		// The number of slots in a table is the longest divided by the shortest.
		options: []string{
			"firewall.conntrack.tcp_timeout", "firewall.conntrack.udp_timeout", "firewall.conntrack.default_timeout",
		},
		check: func(c *config.C) error {
			tcp := c.GetDuration("firewall.conntrack.tcp_timeout", 12*time.Minute)
			udp := c.GetDuration("firewall.conntrack.udp_timeout", 3*time.Minute)
			other := c.GetDuration("firewall.conntrack.default_timeout", 10*time.Minute)
			shortest, longest := min(tcp, udp, other), max(tcp, udp, other)
			// Nebula reports values of 0 or less.
			if shortest > 0 && longest/shortest >= 1000000 && longest > 1000000*shortest {
				return refuse("firewall.conntrack", "the longest timeout must not be more than 1000000 times the shortest")
			}
			return nil
		},
	},
	{
		options: []string{"firewall.conntrack.routine_cache_timeout"},
		check: func(c *config.C) error {
			if c.GetDuration("firewall.conntrack.routine_cache_timeout", 0) < 0 {
				return refuse("firewall.conntrack.routine_cache_timeout", "must not be negative")
			}
			return nil
		},
	},
	{
		// Each packet of a batch has its own buffer.
		options: []string{"listen.batch"},
		check:   notAbove(1024, "listen.batch"),
	},
	{
		options: []string{"routines", "tun.routines", "listen.routines"},
		check: first(
			notAbove(256, "routines", "tun.routines", "listen.routines"),
			func(c *config.C) error {
				// Nebula uses the larger one without a lower limit if routines is not set.
				if c.GetInt("routines", 0) == 0 && c.GetInt("tun.routines", 1) < 1 && c.GetInt("listen.routines", 1) < 1 {
					return refuse("tun.routines", "must be at least 1")
				}
				return nil
			}),
	},
	{
		// The kernel checks the value for a real device.
		options:   []string{"tun.tx_queue"},
		condition: "tun.disabled",
		check: func(c *config.C) error {
			if !c.GetBool("tun.disabled", false) {
				return nil
			}
			return between("tun.tx_queue", 5000, 0, 1<<20)(c)
		},
	},
	{
		options:   []string{"stats.path"},
		condition: "stats.type",
		check: func(c *config.C) error {
			if isPrometheus(c) && !isPattern(c.GetString("stats.path", "")) {
				return errStatsPath
			}
			return nil
		},
	},
	{
		// Possible with the YAML type !!binary.
		options:   []string{"stats.namespace", "stats.subsystem"},
		condition: "stats.type",
		check: func(c *config.C) error {
			for _, option := range []string{"stats.namespace", "stats.subsystem"} {
				if isPrometheus(c) && !utf8.ValidString(c.GetString(option, "")) {
					return refuse(option, "not valid UTF-8")
				}
			}
			return nil
		},
	},
}

var errStatsPath = errors.New("stats.path: not a valid path")

func refuse(option, format string, args ...any) error {
	return fmt.Errorf("%s: %s", option, fmt.Sprintf(format, args...))
}

// between compares 64-bit numbers, because some limits do not fit into an int everywhere.
func between(option string, preset int, lowest, highest int64) func(c *config.C) error {
	return func(c *config.C) error {
		if v := int64(c.GetInt(option, preset)); v < lowest || v > highest {
			return refuse(option, "must be between %d and %d", lowest, highest)
		}
		return nil
	}
}

func notAbove(highest int, options ...string) func(c *config.C) error {
	return func(c *config.C) error {
		for _, option := range options {
			if c.GetInt(option, 0) > highest {
				return refuse(option, "must not be above %d", highest)
			}
		}
		return nil
	}
}

func first(checks ...func(c *config.C) error) func(c *config.C) error {
	return func(c *config.C) error {
		for _, check := range checks {
			if err := check(c); err != nil {
				return err
			}
		}
		return nil
	}
}

func isPrometheus(c *config.C) bool {
	return c.GetString("stats.type", "") == "prometheus"
}

// isPattern uses the path as Nebula will do. Nebula itself refuses an empty one.
func isPattern(path string) (valid bool) {
	if path == "" {
		return true
	}
	defer func() { valid = recover() == nil }()
	http.NewServeMux().Handle(path, http.NotFoundHandler())
	return true
}

// CheckValues refuses values with which the node would panic or use up the memory. Nebula
// does not check them, or crashes in its own test mode.
func CheckValues(c *config.C) error {
	for _, r := range rules {
		if err := r.check(c); err != nil {
			return err
		}
	}
	return nil
}

// keepValues replaces refused values in a reload by those of the previous configuration,
// so that the node survives. It returns false if there were any.
func (n *Node) keepValues(c *config.C) bool {
	ok := true
	for _, r := range rules {
		err := r.check(c)
		if err == nil {
			continue
		}
		ok = false
		n.logRefused(err)
		for _, option := range r.options {
			restoreOption(c, n.accepted, option)
		}
		// The previous value was not in use and is not valid either.
		if r.check(c) != nil {
			restoreOption(c, n.accepted, r.condition)
		}
	}
	return ok
}

func (n *Node) logRefused(err error) {
	if errors.Is(err, errStatsPath) {
		n.log.Error("stats.path is not a valid path, the previous value stays active")
		return
	}
	n.log.Error("An option would stop the node, its previous value stays active", slog.Any("error", err))
}
