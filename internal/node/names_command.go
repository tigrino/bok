package node

import (
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/commands"

	bokconfig "github.com/tigrino/bok/internal/config"
	"github.com/tigrino/bok/internal/names"
)

// NameEntry is an entry of names.Table in JSON. Names and addresses are never null. Everything that
// comes from a certificate is null for a fixed name.
type NameEntry struct {
	Names       []string     `json:"names"`
	Certificate *string      `json:"certificate"`
	Fingerprint *string      `json:"fingerprint"`
	Groups      []string     `json:"groups"`
	GroupsCut   *bool        `json:"groups_cut"`
	Addrs       []netip.Addr `json:"addrs"`
	Expires     *string      `json:"expires"`
	Problem     *string      `json:"problem"`
	Connected   *bool        `json:"connected"`
}

// NameEntries prepares entries for JSON. connected is nil if there is no node.
func NameEntries(entries []names.Entry, connected func(names.Entry) bool) []NameEntry {
	result := make([]NameEntry, 0, len(entries))
	for _, e := range entries {
		// An empty list, because a nil one would become null.
		n := NameEntry{Names: append([]string{}, e.Names...), Addrs: append([]netip.Addr{}, e.Addrs...)}
		if e.Fingerprint != "" {
			expires := until(e)
			n.Certificate, n.Fingerprint, n.Expires = &e.Certificate, &e.Fingerprint, &expires
			shown, cut := DisplayGroups(e.Groups)
			n.Groups, n.GroupsCut = shown, &cut
			if connected != nil {
				yes := connected(e)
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

func until(e names.Entry) string { return utc(e.Expires) }

func utc(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// Connected returns a function that reports whether there is a tunnel to a host now. The node itself
// counts as connected.
func (n *Node) Connected() func(names.Entry) bool {
	own := ""
	if len(n.networks) > 0 {
		if c := n.control.GetCertByVpnIp(n.networks[0].Addr()); c != nil {
			own, _ = c.Fingerprint()
		}
	}
	return connectedTo(n.control.ListHostmapHosts(false), own)
}

func connectedTo(hosts []nebula.ControlHostInfo, own string) func(names.Entry) bool {
	tunnels := make(map[netip.Addr]bool)
	for _, host := range hosts {
		for _, addr := range host.VpnAddrs {
			tunnels[addr] = true
		}
	}
	return func(e names.Entry) bool {
		return own != "" && e.Fingerprint == own || slices.ContainsFunc(e.Every, func(a netip.Addr) bool { return tunnels[a] })
	}
}

// namesStatus is the result of bok-names. Only the hosts are part of the JSON output.
type namesStatus struct {
	Hosts []NameEntry `json:"hosts"`

	reason  string // why there is no list, or ""
	failed  bool   // the list is not renewed any more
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
	if !n.names.Load().Enabled {
		status.reason = "switched off"
		return status
	}
	status.failed = n.service.failed.Load()
	if present == nil {
		status.reason = failedText
		return status
	}
	status.number, status.size = present.list.Len(), len(present.list.Bytes())
	if n.service.file.stored.Load() {
		status.file = n.service.file.path
	}
	status.entries = present.table.Hosts(n.service.now())
	shown := slices.Clone(status.entries)
	for i := range shown {
		shown[i].Certificate = clean(shown[i].Certificate)
	}
	status.Hosts = NameEntries(shown, n.Connected())
	return status
}

const failedText = "not renewed any more because of an error, see the log"

// clean filters each name on its own. Otherwise one that looks like the beginning of a private key
// would hide everything behind it.
func clean(name string) string { return string(bokconfig.Clean([]byte(name))) }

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
	if s.failed {
		out = fmt.Appendf(out, "names: %s\n", failedText)
	}
	groups := ambiguous(s.entries)
	for _, e := range s.entries {
		if len(e.Names) > 0 {
			out = appendEntry(out, e)
		}
	}
	for _, group := range groups {
		for _, e := range group {
			out = appendEntry(out, e)
		}
	}
	for _, e := range s.entries {
		if len(e.Names) == 0 && !e.Ambiguous {
			out = appendEntry(out, e)
		}
	}
	if len(groups) > 0 {
		out = fmt.Appendf(out, "Ambiguous names:\n- %s\n- %s\n", adviceAddress, adviceHosts)
	}
	_, err := w.Write(out)
	return err
}

// appendEntry writes one line. The fields are separated by two spaces.
func appendEntry(out []byte, e names.Entry) []byte {
	addrs := make([]string, len(e.Addrs))
	for i, addr := range e.Addrs {
		addrs[i] = addr.String()
	}
	fields := []string{orDash(e.Names), orDash(addrs)}
	if e.Fingerprint == "" {
		fields = append(fields, "fixed")
	} else {
		if e.Ambiguous {
			fields = append(fields, "since "+utc(e.Begins))
		}
		fields = append(fields, "until "+until(e))
	}
	if e.Problem != "" {
		fields = append(fields, "problem: "+e.Problem)
		if e.Ambiguous {
			fields = append(fields, "name: "+e.Answered)
		}
		// The name comes from a certificate and can contain anything.
		fields = append(fields, clean(strconv.QuoteToASCII(e.Certificate)), e.Fingerprint)
	}
	return fmt.Appendln(out, strings.Join(fields, "  "))
}

func orDash(texts []string) string {
	if len(texts) == 0 {
		return "-"
	}
	return strings.Join(texts, ", ")
}
