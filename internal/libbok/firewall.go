//go:build linux

package libbok

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/slackhq/nebula/config"
)

// maxPorts limits the ports in the firewall rules. Nebula has a table entry for each port of
// a range, and with it several hundred bytes, so 1 KB of configuration could take more
// than half a gigabyte.
const maxPorts = 1 << 16

// maxRules limits the number of rules. Nebula appends each one to a text and copies all of it
// each time.
const maxRules = 1024

// checkFirewall limits the rules for both directions together.
func checkFirewall(c *config.C) error {
	ports, count := 0, 0
	for _, table := range []string{"firewall.inbound", "firewall.outbound"} {
		rules, _ := c.Get(table).([]any)
		if count += len(rules); count > maxRules {
			return fmt.Errorf("firewall: more than %d rules", maxRules)
		}
		for _, r := range rules {
			rule, _ := r.(map[string]any)
			if ports += portsOf(rule); ports > maxPorts {
				return fmt.Errorf(`firewall: the port ranges of all rules contain more than %d ports, use "any"`, maxPorts)
			}
		}
	}
	return nil
}

// portsOf returns how many entries Nebula makes for a rule. It reads the rule as Nebula does
// and leaves errors to it.
func portsOf(rule map[string]any) int {
	option := func(name string) string {
		if value, ok := rule[name]; ok {
			return fmt.Sprint(value)
		}
		return ""
	}
	if option("proto") == "icmp" {
		return 1 // Nebula ignores the ports
	}
	ports := option("code") // another name for port
	if ports == "" {
		ports = option("port")
	}
	entries := 1 // also for "any" and "fragment"
	if first, last, ok := strings.Cut(ports, "-"); ok {
		low, lowErr := strconv.ParseUint(strings.Trim(first, " "), 10, 16)
		high, highErr := strconv.ParseUint(strings.Trim(last, " "), 10, 16)
		// A range that begins with 0 means "any".
		if lowErr == nil && highErr == nil && low > 0 && low < high {
			entries = int(high-low) + 1
		}
	}
	// Nebula keeps the two kinds of CA apart.
	if option("ca_name") != "" && option("ca_sha") != "" {
		entries *= 2
	}
	return entries
}
