//go:build linux

package libbok

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/slackhq/nebula/config"
)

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
