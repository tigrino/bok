//go:build linux

package libbok

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/slackhq/nebula/config"
)

// Limits for values with which Nebula works, but which would use up the processor and the
// battery, or let the author of a configuration use the device to flood others.
const (
	maxExpressions   = 64
	maxExpression    = 256
	maxHostAddresses = 64  // each attempt of a handshake is sent to all of them
	maxHostNames     = 256 // each one is looked up at the interval static_map.cadence
)

// interval describes an option that contains a duration.
type interval struct {
	option          string
	preset          time.Duration
	lowest, highest time.Duration // highest 0 means no limit
	zero            bool          // 0 is allowed as well, it switches something off
}

var intervals = []interval{
	// These run a clock at the interval, even if the node has nothing to do.
	{option: "handshakes.try_interval", preset: 100 * time.Millisecond, lowest: 10 * time.Millisecond},
	{option: "firewall.conntrack.routine_cache_timeout", lowest: 100 * time.Millisecond, zero: true},
	// Nebula steps through a table at the rate of the shortest one with each packet.
	{option: "firewall.conntrack.tcp_timeout", preset: 12 * time.Minute, lowest: time.Second},
	{option: "firewall.conntrack.udp_timeout", preset: 3 * time.Minute, lowest: time.Second},
	{option: "firewall.conntrack.default_timeout", preset: 10 * time.Minute, lowest: time.Second},
	// Otherwise the lighthouses are asked with every packet.
	{option: "timers.requery_wait_duration", preset: time.Minute, lowest: time.Second},
	// Each packet that waits needs memory, and other nodes can cause any number of them.
	{option: "punchy.delay", preset: time.Second, highest: time.Minute},
	{option: "punchy.respond_delay", preset: 5 * time.Second, highest: time.Minute},
}

func (i interval) check(c *config.C) error {
	d := c.GetDuration(i.option, i.preset)
	switch {
	case d == 0 && i.zero:
		return nil
	case i.highest != 0 && (d < i.lowest || d > i.highest):
		return fmt.Errorf("%s: must be between %s and %s", i.option, short(i.lowest), short(i.highest))
	case d < i.lowest && i.zero:
		return fmt.Errorf("%s: must be 0 or at least %s", i.option, short(i.lowest))
	case d < i.lowest:
		return fmt.Errorf("%s: must be at least %s", i.option, short(i.lowest))
	}
	return nil
}

// short writes 1m and not 1m0s.
func short(d time.Duration) string {
	if d == 0 {
		return "0"
	}
	if d >= time.Minute && d%time.Minute == 0 {
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return d.String()
}

// checkCost refuses values that cost too much. It comes after node.CheckValues, which refuses
// some of them for a stronger reason.
func checkCost(c *config.C) error {
	for _, i := range intervals {
		if err := i.check(c); err != nil {
			return err
		}
	}
	// With each of these packets, a tunnel looks for a better path or asks the lighthouses.
	for _, option := range []string{"counters.try_promote", "counters.requery_every_packets"} {
		if c.GetUint32(option, 1000) < 10 {
			return fmt.Errorf("%s: must be at least 10", option)
		}
	}
	if err := checkFirewall(c); err != nil {
		return err
	}
	if err := checkExpressions(c); err != nil {
		return err
	}

	_, names, longest := withoutHostNames(c.Settings)
	switch {
	case longest > maxHostAddresses:
		return fmt.Errorf("static_host_map: more than %d addresses for one host", maxHostAddresses)
	case names > maxHostNames:
		return fmt.Errorf("static_host_map: more than %d host names", maxHostNames)
	case names > 0:
		// Nebula reports a text that is not a duration.
		cadence, err := time.ParseDuration(c.GetString("static_map.cadence", "30s"))
		if err == nil && cadence < time.Second {
			return errors.New("static_map.cadence: must be at least 1s")
		}
	}
	return nil
}

// checkExpressions limits the regular expressions for the names of interfaces. A compiled one
// can be 20000 times as long as its text. Nebula has them only in this list.
func checkExpressions(c *config.C) error {
	const option = "lighthouse.local_allow_list.interfaces"
	list := c.GetMap(option, nil)
	if len(list) > maxExpressions {
		return fmt.Errorf("%s: more than %d expressions", option, maxExpressions)
	}
	for expression := range list {
		if len(expression) > maxExpression {
			return fmt.Errorf("%s: an expression has more than %d characters", option, maxExpression)
		}
		// Repetitions multiply, and a class of Unicode has hundreds of ranges.
		if strings.Contains(expression, "{") || strings.Contains(expression, `\p`) || strings.Contains(expression, `\P`) {
			return fmt.Errorf(`%s: an expression contains "{", "\p" or "\P"`, option)
		}
	}
	return nil
}

// withoutHostNames returns a copy of the settings in which static_host_map has an address in
// place of each host name, with the same port. It also returns the number of names, and the
// length of the longest list. It reads the option as Nebula does.
func withoutHostNames(settings map[string]any) (copied map[string]any, names, longest int) {
	const placeholder = "192.0.2.1"
	hosts, ok := settings["static_host_map"].(map[string]any)
	if !ok {
		return settings, 0, 0
	}
	replaced := make(map[string]any, len(hosts))
	for vpnAddr, value := range hosts {
		list, ok := value.([]any)
		if !ok {
			list = []any{value}
		}
		longest = max(longest, len(list))
		addrs := make([]any, len(list))
		for i, entry := range list {
			addrs[i] = entry
			// Nebula reports an entry without a port.
			host, port, err := net.SplitHostPort(fmt.Sprint(entry))
			if err != nil {
				continue
			}
			if _, err := netip.ParseAddr(host); err != nil {
				addrs[i] = net.JoinHostPort(placeholder, port)
				names++
			}
		}
		replaced[vpnAddr] = addrs
	}
	copied = maps.Clone(settings)
	copied["static_host_map"] = replaced
	return copied, names, longest
}
