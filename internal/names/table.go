package names

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/slackhq/nebula/cert"
)

// Table answers questions about names. It is never changed. Which certificate counts depends on
// the time of the question, so nothing has to happen when one expires.
type Table struct {
	zone     string
	hosts    []Host
	networks []netip.Prefix // of the phone
	search   []string
	empty    bool // there is no list

	members []*member
	// These are sorted, the newest one first.
	byName map[string][]*member
	byAddr map[netip.Addr][]*member
}

// member is a certificate that the pool accepts.
type member struct {
	known
	addrs   []netip.Addr // those in the networks of the phone
	name    string       // under which it can be answered
	problem string       // why there is no name
}

// Kind says who is responsible for a name.
type Kind int

const (
	Foreign Kind = iota // not our business
	Known
	Unknown // ours, but does not exist
)

// Result is the answer of a Table.
type Result struct {
	Kind   Kind
	Addrs  []netip.Addr // Known, not for a reverse name
	Name   string       // Known, for a reverse name
	Zone   string       // for the SOA record, "" means the root
	IsZone bool         // the name is the zone itself
	Retry  bool         // Unknown, but a newer list could contain the name
	Empty  bool         // no list at all, so Unknown is not certain
}

// Entry describes a host.
type Entry struct {
	Names       []string // complete, without a dot at the end, at most one
	Certificate string   // its name in the certificate, "" for a fixed name
	Fingerprint string   // "" for a fixed name
	Addrs       []netip.Addr
	Expires     time.Time
	Problem     string // why there is no name, or ""
}

// NewTable makes a table from the lists. networks are those of the phone, search its search
// domains without the zone. A certificate that the pool does not accept is left out.
func NewTable(s *Settings, networks []netip.Prefix, search []string, pool *cert.CAPool, lists Lists) *Table {
	t := &Table{
		zone:   s.Zone,
		hosts:  s.Hosts,
		empty:  true,
		byName: make(map[string][]*member),
		byAddr: make(map[netip.Addr][]*member),
	}
	for _, network := range networks {
		t.networks = append(t.networks, network.Masked())
	}
	for _, domain := range search {
		t.search = append(t.search, normal(domain))
	}

	seen := make(map[string]bool)
	for _, list := range lists {
		if list == nil {
			continue
		}
		t.empty = false
		for c := range list.each() {
			fingerprint, err := c.Fingerprint()
			if err != nil || seen[fingerprint] {
				continue
			}
			seen[fingerprint] = true
			if accepts(pool, c) {
				t.members = append(t.members, t.newMember(known{c, fingerprint}))
			}
		}
	}
	slices.SortFunc(t.members, func(a, b *member) int {
		if isNewer(a.known, b.known) {
			return -1
		}
		return 1 // no two are the same
	})
	for _, m := range t.members {
		if m.problem == "" {
			t.byName[m.name] = append(t.byName[m.name], m)
		}
		for _, addr := range m.addrs {
			t.byAddr[addr] = append(t.byAddr[addr], m)
		}
	}
	return t
}

func (t *Table) newMember(k known) *member {
	m := &member{known: k}
	m.name, m.problem = answeredName(k.crt.Name(), t.zone)
	for _, network := range k.crt.Networks() {
		addr := network.Addr()
		if t.isInside(netip.PrefixFrom(addr, addr.BitLen())) && !slices.Contains(m.addrs, addr) {
			m.addrs = append(m.addrs, addr)
		}
	}
	return m
}

// isInside reports whether the whole range lies in one of the networks of the phone.
func (t *Table) isInside(p netip.Prefix) bool {
	return slices.ContainsFunc(t.networks, func(n netip.Prefix) bool {
		return n.Bits() <= p.Bits() && n.Contains(p.Addr())
	})
}

// normal is the form in which names are compared.
func normal(name string) string { return lower(strings.TrimSuffix(name, ".")) }

func (m *member) isValid(now time.Time) bool { return !m.crt.Expired(now) }

// isPast is true for the time after its end in which a certificate still counts.
func (m *member) isPast(now time.Time) bool {
	return m.crt.NotAfter().Before(now) && !isForgotten(m.crt, now)
}

// owner returns the certificate to which an address belongs, the newest valid one, or nil.
func (t *Table) owner(addr netip.Addr, now time.Time) *member {
	for _, m := range t.byAddr[addr] {
		if m.isValid(now) {
			return m
		}
	}
	return nil
}

// left returns the addresses of m that do not belong to another certificate.
func (t *Table) left(m *member, now time.Time) []netip.Addr {
	var addrs []netip.Addr
	for _, addr := range m.addrs {
		if owner := t.owner(addr, now); owner == nil || owner == m {
			addrs = append(addrs, addr)
		}
	}
	return addrs
}

// find returns the certificate to which a name leads, and its addresses. If ambiguous is true,
// several hosts have the name, and it must not be answered. Fixed names are not looked at.
func (t *Table) find(name string, now time.Time) (found *member, addrs []netip.Addr, ambiguous bool) {
	var others []*member
	for _, m := range t.byName[name] {
		valid := m.isValid(now)
		if !valid && !m.isPast(now) {
			continue
		}
		left := t.left(m, now)
		switch {
		case len(left) == 0: // replaced
		case valid && found == nil:
			found, addrs = m, left
		default:
			others = append(others, m)
		}
	}
	if found == nil {
		return nil, nil, false
	}
	if slices.ContainsFunc(others, func(m *member) bool { return !shareAddr(found.crt, m.crt.Networks()) }) {
		return nil, nil, true
	}
	return found, addrs, false
}

func shareAddr(c cert.Certificate, networks []netip.Prefix) bool {
	return slices.ContainsFunc(networks, func(n netip.Prefix) bool { return hasAddr(c, n.Addr()) })
}

// fixed returns the fixed name, or nil.
func (t *Table) fixed(name string) *Host {
	if i := slices.IndexFunc(t.hosts, func(h Host) bool { return h.Name == name }); i >= 0 {
		return &t.hosts[i]
	}
	return nil
}

// leadsTo reports whether the name of the certificate leads to it.
func (t *Table) leadsTo(m *member, now time.Time) (yes, ambiguous bool) {
	if m.problem != "" || t.fixed(m.name) != nil {
		return false, false
	}
	found, _, ambiguous := t.find(m.name, now)
	return found == m, ambiguous
}

// Lookup answers a question. The name may end with a dot.
func (t *Table) Lookup(name string, now time.Time) Result {
	name = normal(name)
	if name == "" {
		return Result{Kind: Foreign, Empty: t.empty}
	}
	r := Result{IsZone: name == t.zone, Empty: t.empty}
	if r.IsZone || isBelow(name, t.zone) {
		r.Zone = t.zone
	}
	if beginning, complete, ok := parseReverse(name); ok {
		if complete {
			r.Name = t.nameOf(beginning.Addr(), now)
		}
		if r.Name != "" {
			r.Kind = Known
			return r
		}
		if t.isInside(beginning) {
			r.Kind = Unknown
			return r
		}
	}

	if host := t.fixed(name); host != nil {
		r.Kind, r.Addrs = Known, slices.Clone(host.Addrs)
		return r
	}
	if _, addrs, _ := t.find(name, now); len(addrs) > 0 {
		r.Kind, r.Addrs = Known, addrs
		return r
	}
	if r.Zone != "" || t.isSearched(name) {
		r.Kind = Unknown
		r.Retry = t.canExist(name)
	}
	return r
}

// canExist reports whether some certificate could be answered under this name.
func (t *Table) canExist(name string) bool {
	label, ok := labelIn(name, t.zone)
	return ok && validLabel(label) && !slices.Contains(reservedLabels, label)
}

// isSearched reports whether a resolver has made the name from one in the zone and a search
// domain. Whoever answers for that domain should not learn the names in the zone.
func (t *Table) isSearched(name string) bool {
	return slices.ContainsFunc(t.search, func(domain string) bool {
		if !isBelow(name, domain) {
			return false
		}
		front := name[:len(name)-len(domain)-1]
		return front == t.zone || isBelow(front, t.zone)
	})
}

// nameOf returns the name for a reverse lookup, or "".
func (t *Table) nameOf(addr netip.Addr, now time.Time) string {
	for _, host := range t.hosts {
		if slices.Contains(host.Addrs, addr) {
			return host.Name
		}
	}
	if owner := t.owner(addr, now); owner != nil {
		if yes, _ := t.leadsTo(owner, now); yes {
			return owner.name
		}
	}
	return ""
}

// parseReverse returns the range of addresses that a name in in-addr.arpa or ip6.arpa stands for.
// complete is true if the name is that of one address.
func parseReverse(name string) (beginning netip.Prefix, complete, ok bool) {
	address, base, bits := make([]byte, 4), 10, 8
	labels, ok := cutZone(name, "in-addr.arpa")
	if !ok {
		address, base, bits = make([]byte, 16), 16, 4
		if labels, ok = cutZone(name, "ip6.arpa"); !ok {
			return netip.Prefix{}, false, false
		}
	}
	used := 0 // bits of the address
	for used < 8*len(address) && len(labels) > 0 {
		value, ok := parseNumber(labels[len(labels)-1], base)
		if !ok {
			break
		}
		if bits == 4 && used%8 == 0 {
			value <<= 4
		}
		address[used/8] |= value
		labels, used = labels[:len(labels)-1], used+bits
	}
	addr, _ := netip.AddrFromSlice(address)
	return netip.PrefixFrom(addr, used), used == 8*len(address) && len(labels) == 0, true
}

// cutZone returns the labels in front of a zone.
func cutZone(name, zone string) (labels []string, ok bool) {
	if name == zone {
		return nil, true
	}
	if !isBelow(name, zone) {
		return nil, false
	}
	return strings.Split(name[:len(name)-len(zone)-1], "."), true
}

// parseNumber reads a number from 0 to 255 without leading zeros, or one hexadecimal digit.
func parseNumber(label string, base int) (value byte, ok bool) {
	if base == 16 {
		i := strings.Index("0123456789abcdef", label)
		return byte(max(i, 0)), len(label) == 1 && i >= 0
	}
	if label == "" || len(label) > 3 || len(label) > 1 && label[0] == '0' {
		return 0, false
	}
	number := 0
	for _, c := range []byte(label) {
		if c < '0' || c > '9' {
			return 0, false
		}
		number = 10*number + int(c-'0')
	}
	return byte(number), number <= 255
}

// Hosts returns the fixed names and all hosts of the lists, each sorted by name.
func (t *Table) Hosts(now time.Time) []Entry {
	var fixed, hosts []Entry
	for _, host := range t.hosts {
		fixed = append(fixed, Entry{Names: []string{host.Name}, Addrs: slices.Clone(host.Addrs)})
	}
	for _, m := range t.members {
		if m.isValid(now) || m.isPast(now) {
			if e, ok := t.describe(m, now); ok {
				hosts = append(hosts, e)
			}
		}
	}
	slices.SortFunc(hosts, func(a, b Entry) int {
		return cmp.Or(
			cmp.Compare(len(b.Names), len(a.Names)), // those without a name last
			slices.Compare(a.Names, b.Names),
			cmp.Compare(a.Certificate, b.Certificate),
			cmp.Compare(a.Fingerprint, b.Fingerprint),
		)
	})
	return append(fixed, hosts...)
}

// isSameHost also recognises a renewal in which "nas" got its complete name "nas.bok".
func (m *member) isSameHost(other *member) bool {
	return lower(m.crt.Name()) == lower(other.crt.Name()) || m.problem == "" && other.problem == "" && m.name == other.name
}

// describe returns ok false for a certificate that was renewed.
func (t *Table) describe(m *member, now time.Time) (e Entry, ok bool) {
	for _, addr := range m.addrs {
		owner := t.owner(addr, now)
		if owner != nil && owner != m && owner.isSameHost(m) {
			return e, false
		}
	}
	e = Entry{
		Certificate: m.crt.Name(),
		Fingerprint: m.fingerprint,
		Addrs:       slices.Clone(m.addrs),
		Expires:     m.crt.NotAfter(),
	}
	named, ambiguous := t.leadsTo(m, now)
	switch {
	case m.isPast(now):
		e.Problem = ProblemExpired
	case len(m.addrs) == 0:
		e.Problem = ProblemAddress
	case len(t.left(m, now)) == 0:
		e.Problem = ProblemReplaced
	case m.problem != "":
		e.Problem = m.problem
	case ambiguous:
		e.Problem = ProblemAmbiguous
	case !named:
		e.Problem = ProblemReplaced
	default:
		e.Names = []string{m.name}
	}
	return e, true
}

// Collisions returns the known certificates that would make a new one ambiguous, each one once.
func Collisions(name string, networks []netip.Prefix, known []cert.Certificate, zone string, now time.Time) []cert.Certificate {
	answered, problem := answeredName(name, zone)
	if problem != "" {
		return nil
	}
	var found []cert.Certificate
	seen := make(map[string]bool)
	for _, c := range known {
		other, problem := answeredName(c.Name(), zone)
		if problem != "" || other != answered || c.IsCA() || isForgotten(c, now) || shareAddr(c, networks) {
			continue
		}
		if fingerprint, err := c.Fingerprint(); err == nil && !seen[fingerprint] {
			seen[fingerprint] = true
			found = append(found, c)
		}
	}
	return found
}
