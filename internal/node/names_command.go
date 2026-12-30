package node

import (
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/slackhq/nebula/commands"

	"github.com/tigrino/bok/internal/names"
)

// NameEntry is an entry of names.Table in JSON. The lists are never null.
type NameEntry struct {
	Names       []string     `json:"names"`
	Certificate *string      `json:"certificate"`
	Fingerprint *string      `json:"fingerprint"`
	Addrs       []netip.Addr `json:"addrs"`
	Expires     *string      `json:"expires"`
	Problem     *string      `json:"problem"`
	Connected   *bool        `json:"connected"`
}

// NameEntries prepares entries for JSON. connected is nil if there is no node.
func NameEntries(entries []names.Entry, connected func(addrs []netip.Addr) bool) []NameEntry {
	result := make([]NameEntry, 0, len(entries))
	for _, e := range entries {
		// An empty list, because a nil one would become null.
		n := NameEntry{Names: append([]string{}, e.Names...), Addrs: append([]netip.Addr{}, e.Addrs...)}
		if e.Fingerprint != "" {
			expires := until(e)
			n.Certificate, n.Fingerprint, n.Expires = &e.Certificate, &e.Fingerprint, &expires
			if connected != nil {
				yes := connected(e.Addrs)
				n.Connected = &yes
			}
		}
		if e.Problem != "" {
			n.Problem = &e.Problem
		}
		result = append(result, n)
	}
	return result
}

func until(e names.Entry) string { return e.Expires.UTC().Format(time.RFC3339) }

// namesStatus is the result of bok-names. Only the hosts are part of the JSON output.
type namesStatus struct {
	Hosts []NameEntry `json:"hosts"`

	reason  string // why there is no list, or ""
	number  int    // of certificates
	size    int
	file    string // empty if the list is not stored
	entries []names.Entry
}

func (n *Node) namesCommand() *commands.Command {
	return &commands.Command{
		Name:             "bok-names",
		ShortDescription: "Prints the names of all hosts, on a lighthouse",
		Help:             "Hosts without a name are shown with the reason and the fingerprint of the certificate.",
		Run: func(any, []string) (commands.Result, error) {
			return commands.Value(n.namesStatus()), nil
		},
		Text: commands.Typed(printNames),
	}
}

func (n *Node) namesStatus() namesStatus {
	status := namesStatus{Hosts: []NameEntry{}}
	if n.service == nil {
		status.reason = "this node is no lighthouse"
		return status
	}
	present := n.service.present.Load()
	if present == nil || !n.names.Load().Enabled {
		status.reason = "switched off"
		return status
	}
	tunnels := make(map[netip.Addr]bool)
	for _, host := range n.control.ListHostmapHosts(false) {
		for _, addr := range host.VpnAddrs {
			tunnels[addr] = true
		}
	}
	status.number, status.size = present.list.Len(), len(present.list.Bytes())
	if n.service.file.stored.Load() {
		status.file = n.service.file.path
	}
	status.entries = present.table.Hosts(n.service.now())
	status.Hosts = NameEntries(status.entries, func(addrs []netip.Addr) bool {
		return slices.ContainsFunc(addrs, func(a netip.Addr) bool { return tunnels[a] })
	})
	return status
}

func printNames(s namesStatus, w io.Writer) error {
	if s.reason != "" {
		_, err := fmt.Fprintf(w, "names: %s\n", s.reason)
		return err
	}
	stored := "not stored"
	if s.file != "" {
		stored = "stored in " + s.file
	}
	out := fmt.Appendf(nil, "list: %d certificates, %d bytes, %s\n", s.number, s.size, stored)
	ambiguous := false
	for _, e := range s.entries {
		addrs := make([]string, len(e.Addrs))
		for i, addr := range e.Addrs {
			addrs[i] = addr.String()
		}
		fields := []string{orDash(e.Names), orDash(addrs)}
		if e.Fingerprint == "" {
			fields = append(fields, "fixed")
		} else {
			fields = append(fields, "until "+until(e))
		}
		if e.Problem != "" {
			// The name comes from a certificate and can contain anything.
			fields = append(fields, "problem: "+e.Problem, strconv.QuoteToASCII(e.Certificate), e.Fingerprint)
		}
		ambiguous = ambiguous || e.Problem == names.ProblemAmbiguous
		out = fmt.Appendln(out, strings.Join(fields, "  "))
	}
	if ambiguous {
		out = fmt.Appendln(out, `To solve "ambiguous", put the fingerprint of the old certificate into pki.blocklist on every lighthouse.`)
	}
	_, err := w.Write(out)
	return err
}

func orDash(texts []string) string {
	if len(texts) == 0 {
		return "-"
	}
	return strings.Join(texts, ", ")
}
