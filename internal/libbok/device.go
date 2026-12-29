//go:build linux

package libbok

import (
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"golang.org/x/sys/unix"
)

// deviceSettings is what the app needs to create the tun device. If a reload changes it,
// the app has to create a new one.
type deviceSettings struct {
	Routes []route `json:"unsafe_routes"`
	MTU    int     `json:"mtu"`
	DNS    *dns    `json:"dns"`
}

type route struct {
	Route string `json:"route"`
}

type dns struct {
	Servers       []string `json:"servers"`
	SearchDomains []string `json:"search_domains"`
	MatchDomains  []string `json:"match_domains"`
}

func (d deviceSettings) equal(other deviceSettings) bool {
	sorted := func(routes []route) []route {
		routes = slices.Clone(routes)
		slices.SortFunc(routes, func(a, b route) int { return strings.Compare(a.Route, b.Route) })
		return routes
	}
	return d.MTU == other.MTU && slices.Equal(sorted(d.Routes), sorted(other.Routes)) && reflect.DeepEqual(d.DNS, other.DNS)
}

func mtu(c *config.C) int {
	return min(c.GetInt("tun.mtu", overlay.DefaultMTU), overlay.MaxMTU)
}

// checkRoutes lets Nebula read tun.routes and tun.unsafe_routes, which it does only when it
// creates the device. A number of routes that Nebula cannot handle also shows up here and
// not after it has taken over the real descriptor.
func checkRoutes(c *config.C, networks []netip.Prefix) error {
	// Any descriptor will do, because nothing is read from it. This one needs no file, which
	// a process without access to files could not open.
	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		return coded(codeInternal, fmt.Errorf("eventfd: %w", err))
	}
	device, err := overlay.NewFdDeviceFromConfig(&fd)(c, slog.New(slog.DiscardHandler), networks, 1)
	if err != nil {
		return coded(codeConfig, err)
	}
	return coded(codeInternal, device.Close())
}

// installedRoutes returns the entries of tun.unsafe_routes that belong into the routing
// table. checkRoutes has accepted the list. The addresses are those of the network, because
// Android refuses a route with other bits set.
func installedRoutes(c *config.C) []route {
	routes := []route{}
	list, _ := c.Get("tun.unsafe_routes").([]any)
	for _, entry := range list {
		options, _ := entry.(map[string]any)
		if install, ok := options["install"]; ok {
			if yes, _ := strconv.ParseBool(fmt.Sprint(install)); !yes {
				continue
			}
		}
		if prefix, err := netip.ParsePrefix(fmt.Sprint(options["route"])); err == nil {
			routes = append(routes, route{prefix.Masked().String()})
		}
	}
	return routes
}

// readDNS returns nil if the section dns is not enabled. Whether the section is valid is
// checked by Nebula.
func readDNS(c *config.C) *dns {
	if !c.GetBool("dns.enabled", false) {
		return nil
	}
	search := c.GetStringSlice("dns.search_domains", nil)
	match := search
	// An empty list has a meaning of its own: all names go to these servers.
	if c.IsSet("dns.match_domains") {
		match = c.GetStringSlice("dns.match_domains", nil)
	}
	return &dns{
		Servers:       cleanAll(c.GetStringSlice("dns.nameservers", nil)),
		SearchDomains: cleanAll(search),
		MatchDomains:  cleanAll(match),
	}
}

// cleanAll never returns nil, for JSON.
func cleanAll(texts []string) []string {
	cleaned := make([]string, len(texts))
	for i, text := range texts {
		cleaned[i] = clean(text)
	}
	return cleaned
}
