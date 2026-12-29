//go:build linux

package libbok

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/slackhq/nebula/config"

	bokconfig "github.com/tigrino/bok/internal/config"
)

// maxExpanded limits the size of a configuration after its YAML aliases were expanded.
// Nebula writes all of it as text to check it, and needs a multiple of that in memory. A
// text of 80 KB with many aliases would take more than a gigabyte.
const maxExpanded = 4 << 20

// checkExpanded must come before everything that prints a part of the configuration.
func checkExpanded(settings map[string]any) error {
	if expandedSize(settings, 0, maxExpanded) > maxExpanded {
		return errors.New("config: larger than 4 MiB when its aliases are expanded")
	}
	return nil
}

// expandedSize estimates the length of value as text. depth is the number of mappings and
// lists around it, because each of them indents every line. The search ends when the
// result is above limit.
func expandedSize(value any, depth, limit int) int {
	const indent = 4
	size := indent*depth + 1
	add := func(key, inner any) bool {
		size += len(fmt.Sprint(key)) + expandedSize(inner, depth+1, limit-size)
		return size <= limit
	}
	switch v := value.(type) {
	case map[string]any:
		for key, inner := range v {
			if !add(key, inner) {
				break
			}
		}
	case map[any]any:
		for key, inner := range v {
			if !add(key, inner) {
				break
			}
		}
	case []any:
		for _, inner := range v {
			if !add("", inner) {
				break
			}
		}
	case string:
		size += len(v)
	}
	return size
}

// hideSecrets replaces keys that somebody has put into the wrong option. The filter for the
// output alone is not enough: Nebula splits some values, for example at a slash, or changes
// them to lower case before it quotes them, and the parts no longer look like a key. The
// options in pki that contain PEM texts stay as they are. Nebula does not quote them.
func hideSecrets(c *config.C) {
	pki := c.GetMap("pki", nil)
	kept := make(map[string]any)
	for _, name := range []string{"ca", "cert", "key"} {
		if value, ok := pki[name]; ok {
			kept[name] = value
		}
	}
	c.Settings = withoutSecrets(c.Settings).(map[string]any)
	if pki := c.GetMap("pki", nil); pki != nil {
		maps.Copy(pki, kept)
	}
}

func withoutSecrets(value any) any {
	switch v := value.(type) {
	case map[string]any:
		m := make(map[string]any, len(v))
		for key, inner := range v {
			m[hideKeys(key)] = withoutSecrets(inner)
		}
		return m
	case map[any]any:
		m := make(map[any]any, len(v))
		for key, inner := range v {
			m[withoutSecrets(key)] = withoutSecrets(inner)
		}
		return m
	case []any:
		list := make([]any, len(v))
		for i, inner := range v {
			list[i] = withoutSecrets(inner)
		}
		return list
	case string:
		return hideKeys(v)
	}
	return value
}

func hideKeys(text string) string {
	// Every key contains one of these. The filter is slow, and a block list can have
	// thousands of entries.
	if !strings.ContainsAny(text, "=: ") {
		return text
	}
	return string(bokconfig.HideKeys([]byte(text)))
}

// removeSections takes out what would open a listener, change the system or is decided by
// the library, and returns the warnings about it. The maps belong to c alone, so they can
// be changed in place.
func removeSections(c *config.C) []string {
	var warnings []string
	remove := func(option string, relevant bool, format string) {
		if relevant {
			warnings = append(warnings, fmt.Sprintf(format, option))
		}
		removeOption(c, option)
	}
	const ignored = "%s is ignored in the library"
	for _, section := range []string{"sshd", "stats", "local_api"} {
		remove(section, c.IsSet(section), ignored)
	}
	remove("lighthouse.serve_dns", c.GetBool("lighthouse.serve_dns", false), ignored)
	remove("lighthouse.dns", false, "")
	remove("tun.disabled", c.GetBool("tun.disabled", false), ignored)
	// Without these options, Nebula uses one routine. A given tun device has one queue.
	for _, option := range []string{"routines", "tun.routines", "listen.routines"} {
		remove(option, c.GetInt(option, 1) > 1, "%s is ignored, the library uses one routine")
	}
	remove("dns", false, "")
	if _, ok := c.GetMap("bok", nil)["key_file"]; ok {
		warnings = append(warnings, "bok.key_file is ignored, the keys are passed separately")
	}
	return warnings
}

// removeOption accepts "name" and "section.name".
func removeOption(c *config.C, option string) {
	m := c.Settings
	if section, name, ok := strings.Cut(option, "."); ok {
		m, option = c.GetMap(section, nil), name
	}
	delete(m, option)
}

// checkValues refuses values that only the library cannot accept. It reads the options as
// Nebula does.
func checkValues(c *config.C) error {
	// Nebula would resolve names here without a time limit, and Stop would have to wait.
	if host := c.GetString("listen.host", "0.0.0.0"); host != "[::]" && !isAddr(host) {
		return errors.New("listen.host: must be an address, not a name")
	}
	for i, entry := range c.GetStringSlice("lighthouse.advertise_addrs", nil) {
		host, port, err := net.SplitHostPort(entry)
		if err == nil {
			_, err = strconv.ParseUint(port, 10, 16)
		}
		if err != nil || !isAddr(host) {
			return fmt.Errorf("lighthouse.advertise_addrs: entry %d is not address:port", i+1)
		}
	}
	// Android would not accept or could not use such a device.
	if mtu(c) < 576 {
		return errors.New("tun.mtu: must be at least 576")
	}
	return nil
}

func isAddr(text string) bool {
	_, err := netip.ParseAddr(text)
	return err == nil
}
