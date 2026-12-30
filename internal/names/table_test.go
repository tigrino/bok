package names

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
)

var phone = []netip.Prefix{netip.MustParsePrefix("10.20.30.200/24"), netip.MustParsePrefix("2001:db8:1::200/64")}

const twoVersions = "10.20.30.5/24 2001:db8:1::5/64"

func zoned(zone string, hosts ...Host) *Settings {
	return &Settings{Enabled: true, Zone: zone, Hosts: hosts}
}

func fixedHost(name, addrs string) Host { return Host{name, addrsOf(addrs)} }

// inAllOrders calls f with tables from all orders of the certificates, spread over two lists.
func inAllOrders(t *testing.T, s *Settings, pool *cert.CAPool, certificates []cert.Certificate, f func(*Table)) {
	t.Helper()
	var permute func(done, rest []cert.Certificate)
	permute = func(done, rest []cert.Certificate) {
		if len(rest) == 0 {
			for split := range len(done) + 1 {
				lists := Lists{addrsOf("10.20.30.1")[0]: listOf(t, done[:split]...), addrsOf("10.20.30.2")[0]: listOf(t, done[split:]...)}
				f(NewTable(s, phone, []string{"example.org"}, pool, lists))
			}
			return
		}
		for i := range rest {
			permute(append(slices.Clone(done), rest[i]), slices.Delete(slices.Clone(rest), i, i+1))
		}
	}
	permute(nil, certificates)
}

func (r Result) short() string {
	kind := []string{"foreign", "known", "unknown"}[r.Kind]
	for _, a := range r.Addrs {
		kind += " " + a.String()
	}
	if r.Name != "" {
		kind += " " + r.Name
	}
	if r.Retry {
		kind += " retry"
	}
	return kind
}

func (e Entry) short() string {
	name := strings.Join(e.Names, ",")
	if name == "" {
		name = "-"
	}
	text := name + "/" + e.Certificate + "/" + e.Problem
	for _, a := range e.Addrs {
		text += " " + a.String()
	}
	return text
}

// TestTableCases contains the cases in DESIGN 15.5.
func TestTableCases(t *testing.T) {
	ca := newCA(t)
	same := func(tbs *cert.TBSCertificate) { tbs.PublicKey = make([]byte, 32); tbs.PublicKey[0] = 9 }
	for _, zone := range []string{"bok", "bok.example.com"} {
		for name, c := range map[string]struct {
			fixed        []Host
			certificates []cert.Certificate
			lookups      map[string]string // Z is the zone
			hosts        []string
		}{
			"renewal": {
				nil,
				[]cert.Certificate{ca.sign("nas", "10.20.30.5/24", -10, 1), ca.sign("nas", "10.20.30.5/24", -1, 10)},
				map[string]string{"nas.Z": "known 10.20.30.5", "NAS.Z.": "known 10.20.30.5", "nas": "foreign"},
				[]string{"nas.Z/nas/ 10.20.30.5"},
			},
			"expired renewal": {
				nil,
				[]cert.Certificate{ca.sign("nas", "10.20.30.5/24", -10, -1), ca.sign("nas", "10.20.30.5/24", -2, 10)},
				map[string]string{"nas.Z": "known 10.20.30.5"},
				[]string{"nas.Z/nas/ 10.20.30.5"},
			},
			"dismantled": {
				nil,
				[]cert.Certificate{ca.sign("backup", "10.20.30.5/24", -10, 10), ca.sign("guest", "10.20.30.5/24", -1, 10)},
				map[string]string{"backup.Z": "unknown retry", "guest.Z": "known 10.20.30.5", "5.30.20.10.in-addr.arpa": "known guest.Z"},
				[]string{"guest.Z/guest/ 10.20.30.5", "-/backup/replaced 10.20.30.5"},
			},
			"same name, phone newer": {
				nil,
				[]cert.Certificate{ca.sign("nas", "10.20.30.5/24", -10, 10), ca.sign("NAS", "10.20.30.7/24", -1, 10)},
				map[string]string{"nas.Z": "unknown retry", "nas": "foreign", "5.30.20.10.in-addr.arpa": "unknown"},
				[]string{"-/NAS/ambiguous 10.20.30.7", "-/nas/ambiguous 10.20.30.5"},
			},
			"complete and short name": {
				nil,
				[]cert.Certificate{ca.sign("nas."+zone, "10.20.30.5/24", -1, 10), ca.sign("nas", "10.20.30.7/24", -10, 10)},
				map[string]string{"nas.Z": "unknown retry"},
				[]string{"-/nas/ambiguous 10.20.30.7", "-/nas.Z/ambiguous 10.20.30.5"},
			},
			"renewed with the complete name": {
				nil,
				[]cert.Certificate{ca.sign("nas", "10.20.30.5/24", -10, 10), ca.sign("Nas."+zone, "10.20.30.5/24", -1, 10), ca.sign("nas.lab", "10.20.30.5/24", -20, 10)},
				map[string]string{"nas.Z": "known 10.20.30.5", "5.30.20.10.in-addr.arpa": "known nas.Z"},
				[]string{"nas.Z/Nas.Z/ 10.20.30.5", "-/nas.lab/replaced 10.20.30.5"},
			},
			"expired 29 days ago": {
				nil,
				[]cert.Certificate{ca.sign("nas", "10.20.30.5/24", -100, -29), ca.sign("nas", "10.20.30.7/24", -1, 10)},
				map[string]string{"nas.Z": "unknown retry"},
				[]string{"-/nas/ambiguous 10.20.30.7", "-/nas/expired 10.20.30.5"},
			},
			"expired 31 days ago": {
				nil,
				[]cert.Certificate{ca.sign("nas", "10.20.30.5/24", -100, -31), ca.sign("nas", "10.20.30.7/24", -1, 10)},
				map[string]string{"nas.Z": "known 10.20.30.7"},
				[]string{"nas.Z/nas/ 10.20.30.7"},
			},
			"not valid yet": {
				nil,
				[]cert.Certificate{ca.sign("nas", "10.20.30.5/24", -10, 10), ca.sign("nas", "10.20.30.7/24", 1, 10)},
				map[string]string{"nas.Z": "known 10.20.30.5"},
				[]string{"nas.Z/nas/ 10.20.30.5"},
			},
			"only expired": {
				nil,
				[]cert.Certificate{ca.sign("nas", "10.20.30.5/24", -10, -1)},
				map[string]string{"nas.Z": "unknown retry", "5.30.20.10.in-addr.arpa": "unknown"},
				[]string{"-/nas/expired 10.20.30.5"},
			},
			"both versions": {
				nil,
				[]cert.Certificate{ca.sign("nas", twoVersions, -1, 1, same), ca.sign("nas", "10.20.30.5/24", -1, 1, same, version1)},
				map[string]string{"nas.Z": "known 10.20.30.5 2001:db8:1::5"},
				[]string{"nas.Z/nas/ 10.20.30.5 2001:db8:1::5"},
			},
			"version 1 is newer": {
				nil,
				[]cert.Certificate{ca.sign("nas", twoVersions, -2, 1), ca.sign("nas", "10.20.30.5/24", -1, 1, version1)},
				map[string]string{"nas.Z": "known 10.20.30.5"},
				[]string{"nas.Z/nas/ 10.20.30.5"},
			},
			"one address lost": {
				nil,
				[]cert.Certificate{ca.sign("nas", twoVersions, -2, 1), ca.sign("other", "10.20.30.5/24", -1, 1)},
				map[string]string{"nas.Z": "known 2001:db8:1::5", "other.Z": "known 10.20.30.5"},
				[]string{"nas.Z/nas/ 10.20.30.5 2001:db8:1::5", "other.Z/other/ 10.20.30.5"},
			},
			"names that are not answered": {
				nil,
				[]cert.Certificate{
					ca.sign("desk.lab", "10.20.30.5/24", -1, 1), ca.sign("google.com."+zone, "10.20.30.6/24", -1, 1),
					ca.sign("wpad", "10.20.30.7/24", -1, 1), ca.sign("Living room", "10.20.30.8/24", -1, 1),
				},
				map[string]string{
					"desk.lab": "foreign", "google.com.Z": "unknown", "google.com": "foreign", "wpad.Z": "unknown", "wpad": "foreign",
					"Living room.Z": "unknown", "6.30.20.10.in-addr.arpa": "unknown",
				},
				[]string{
					"-/Living room/characters 10.20.30.8", "-/desk.lab/dots 10.20.30.5",
					"-/google.com.Z/dots 10.20.30.6", "-/wpad/reserved 10.20.30.7",
				},
			},
			"addresses outside": {
				nil,
				[]cert.Certificate{ca.sign("far", "10.20.31.5/24", -1, 1), ca.sign("near", "10.20.31.6/16 10.20.30.6/24", -1, 1)},
				map[string]string{"far.Z": "unknown retry", "near.Z": "known 10.20.30.6", "6.31.20.10.in-addr.arpa": "foreign"},
				[]string{"near.Z/near/ 10.20.30.6", "-/far/address"},
			},
			"outside does not take part": {
				nil,
				[]cert.Certificate{ca.sign("nas", "10.20.31.5/24", -1, 1), ca.sign("nas", "10.20.30.6/24", -2, 1)},
				map[string]string{"nas.Z": "known 10.20.30.6"},
				[]string{"nas.Z/nas/ 10.20.30.6", "-/nas/address"},
			},
			"expired and outside": {
				nil,
				[]cert.Certificate{ca.sign("far", "10.20.31.5/24", -10, -1)},
				map[string]string{"far.Z": "unknown retry"},
				[]string{"-/far/expired"},
			},
			"fixed name": {
				[]Host{fixedHost(zone, "10.20.30.1"), fixedHost("nas."+zone, "192.0.2.10 2001:db8::10"), fixedHost("x.y."+zone, "192.0.2.10")},
				[]cert.Certificate{ca.sign("nas", "10.20.30.5/24", -1, 1), ca.sign("nas", "10.20.30.7/24", -1, 1), ca.sign("b", "10.20.30.8/24", -1, 1)},
				map[string]string{
					"nas.Z": "known 192.0.2.10 2001:db8::10", "Z": "known 10.20.30.1", "x.y.Z": "known 192.0.2.10", "y.Z": "unknown retry",
					"10.2.0.192.in-addr.arpa": "known nas.Z", "11.2.0.192.in-addr.arpa": "foreign", "5.30.20.10.in-addr.arpa": "unknown",
					"0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa": "known nas.Z",
				},
				[]string{
					"Z// 10.20.30.1", "nas.Z// 192.0.2.10 2001:db8::10", "x.y.Z// 192.0.2.10",
					"b.Z/b/ 10.20.30.8", "-/nas/replaced 10.20.30.5", "-/nas/replaced 10.20.30.7",
				},
			},
			"nobody": {
				nil, nil,
				map[string]string{
					"": "foreign", ".": "foreign", "Z": "unknown", "Z.": "unknown", "a.Z": "unknown retry", "a.b.Z": "unknown", "a_b.Z": "unknown",
					"-a.Z": "unknown", ".Z": "unknown", "aZ": "foreign", "localhost.Z": "unknown", "1.Z": "unknown retry", "printer": "foreign",
					"nas.Z.example.org": "unknown", "Z.Example.org": "unknown", "aZ.example.org": "foreign", "nas.example.org": "foreign",
					"Z.example.net": "foreign", "example.org": "foreign",
				},
				nil,
			},
		} {
			inZone := func(text string) string { return strings.ReplaceAll(text, "Z", zone) }
			inAllOrders(t, zoned(zone, c.fixed...), ca.pool(), c.certificates, func(table *Table) {
				t.Helper()
				for question, want := range c.lookups {
					if name == "names that are not answered" && strings.HasPrefix(question, "Living") {
						question = strings.Replace(question, "Living room", "living room", 1)
					}
					got := table.Lookup(inZone(question), start)
					if got.short() != inZone(want) {
						t.Errorf("%s: %s: %s, want %s", name, inZone(question), got.short(), inZone(want))
					}
					asked := strings.ToLower(strings.TrimSuffix(inZone(question), "."))
					inside := asked == zone || strings.HasSuffix(asked, "."+zone)
					if (got.Zone == zone) != inside || got.Zone != "" && got.Zone != zone || got.IsZone != (asked == zone) || got.Empty {
						t.Errorf("%s: %s: %+v", name, inZone(question), got)
					}
				}
				var got []string
				for _, e := range table.Hosts(start) {
					got = append(got, e.short())
				}
				var want []string
				for _, w := range c.hosts {
					want = append(want, inZone(w))
				}
				// Two entries that differ only in the fingerprint have no fixed order here.
				if name == "expired 29 days ago" || name == "fixed name" {
					slices.Sort(got)
					slices.Sort(want)
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s:\n%s\nwant\n%s", name, strings.Join(got, "\n"), strings.Join(want, "\n"))
				}
			})
			if t.Failed() {
				return
			}
		}
	}
}

// TestTableTime: the same table gives other answers later.
func TestTableTime(t *testing.T) {
	ca := newCA(t)
	c := ca.sign("nas", "10.20.30.5/24", 0, 10)
	table := NewTable(Default(), phone, nil, ca.pool(), Lists{addrsOf("10.20.30.1")[0]: listOf(t, c)})
	for _, step := range []struct {
		at    time.Time
		known bool
		hosts int
	}{
		{c.NotBefore().Add(-2*time.Minute - time.Second), false, 0}, {c.NotBefore().Add(-2 * time.Minute), true, 1}, {c.NotBefore(), true, 1}, {c.NotAfter(), true, 1}, {c.NotAfter().Add(time.Second), false, 1},
		{c.NotAfter().Add(Grace), false, 1}, {c.NotAfter().Add(Grace + time.Second), false, 0},
	} {
		if r, hosts := table.Lookup("nas.bok", step.at), table.Hosts(step.at); (r.Kind == Known) != step.known || len(hosts) != step.hosts {
			t.Errorf("%v: %+v, %d hosts", step.at, r, len(hosts))
		}
	}
}

func TestTableTrust(t *testing.T) {
	ca, foreign := newCA(t), newCA(t)
	good, blocked := ca.sign("nas", "10.20.30.5/24", -1, 1), ca.sign("old", "10.20.30.6/24", -1, 1)
	pool := ca.pool()
	pool.BlocklistFingerprint(fingerprintOf(t, blocked))
	list := listOf(t, good, blocked, foreign.sign("bank", "10.20.30.7/24", 0, 1), foreign.sign("nas", "10.20.30.5/24", 0, 1))
	one := addrsOf("10.20.30.1")[0]
	table := NewTable(Default(), phone, nil, pool, Lists{one: list, addrsOf("10.20.30.2")[0]: nil})
	if hosts := table.Hosts(start); len(hosts) != 1 || hosts[0].Fingerprint != fingerprintOf(t, good) || !hosts[0].Expires.Equal(good.NotAfter()) {
		t.Errorf("%+v", hosts)
	}
	// A new table without the CA.
	table = NewTable(Default(), phone, nil, foreign.pool(), Lists{one: listOf(t, good)})
	if r := table.Lookup("nas.bok", start); r.Kind != Unknown || r.Empty {
		t.Errorf("%+v", r)
	}
	for _, lists := range []Lists{nil, {}, {one: nil}} {
		if r := NewTable(Default(), phone, nil, pool, lists).Lookup("nas.bok", start); !r.Empty || r.Kind != Unknown {
			t.Errorf("%+v", r)
		}
	}
	if NewTable(Default(), phone, nil, pool, Lists{one: listOf(t)}).Lookup("nas.bok", start).Empty {
		t.Error("an empty list does not count as a list")
	}
}

func TestReverse(t *testing.T) {
	ca := newCA(t)
	lists := Lists{addrsOf("10.20.30.1")[0]: listOf(t, ca.sign("nas.bok", twoVersions, -1, 1))}
	table := NewTable(Default(), phone, nil, ca.pool(), lists)
	const six = "5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
	for name, want := range map[string]string{
		"5.30.20.10.in-addr.arpa": "known nas.bok", "5.30.20.10.IN-ADDR.ARPA.": "known nas.bok", six: "known nas.bok", strings.ToUpper(six): "known nas.bok",
		"6.30.20.10.in-addr.arpa": "unknown", "30.20.10.in-addr.arpa": "unknown", "x.30.20.10.in-addr.arpa": "unknown",
		"b._dns-sd._udp.0.30.20.10.in-addr.arpa": "unknown", "1.5.30.20.10.in-addr.arpa": "unknown", "x.5.30.20.10.in-addr.arpa": "unknown",
		"05.30.20.10.in-addr.arpa": "unknown", "256.30.20.10.in-addr.arpa": "unknown", "1000.30.20.10.in-addr.arpa": "unknown", ".30.20.10.in-addr.arpa": "unknown",
		"20.10.in-addr.arpa": "foreign", "10.in-addr.arpa": "foreign", "in-addr.arpa": "foreign", "ip6.arpa": "foreign",
		"030.20.10.in-addr.arpa": "foreign", "5.31.20.10.in-addr.arpa": "foreign", "5.30.20.10.xin-addr.arpa": "foreign",
		six[2:]: "unknown", six[32:]: "unknown", six[34:]: "foreign", "1." + six: "unknown", "g." + six[2:]: "unknown", "55." + six[2:]: "unknown", "." + six[2:]: "unknown",
	} {
		if got := table.Lookup(name, start); got.short() != want || got.Zone != "" {
			t.Errorf("%s: %s, want %s", name, got.short(), want)
		}
	}
}

func TestAmbiguousEntries(t *testing.T) {
	ca := newCA(t)
	list := listOf(t,
		ca.sign("nas", "10.20.30.5/24", -100, -1), ca.sign("NAS.bok", "10.20.30.7/24 10.20.31.7/24", -1, 9), // ambiguous
		ca.sign("nas", "10.20.30.8/24", -100, -31), ca.sign("nas", "10.20.31.9/24", -1, 9), // do not take part
		ca.sign("cam", "10.20.30.9/24", -1, 9), ca.sign("desk.lab", "10.20.30.10/24", -1, 9),
	)
	table := NewTable(Default(), phone, nil, ca.pool(), Lists{addrsOf("10.20.30.1")[0]: list})
	var got []string
	for _, e := range table.Hosts(start) {
		got = append(got, fmt.Sprint(e.Certificate, " ", e.Problem, " ", e.Answered, " ", e.Ambiguous, " ", e.Every, " ", e.Begins.Equal(start.Add(-day))))
	}
	want := []string{
		"cam  cam.bok false [10.20.30.9] true", "NAS.bok ambiguous nas.bok true [10.20.30.7 10.20.31.7] true",
		"desk.lab dots  false [10.20.30.10] true", "nas expired nas.bok true [10.20.30.5] false", "nas address nas.bok false [10.20.31.9] true",
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// The next changes are the ends and the last days of all of them.
	at, steps := start, 0
	for next, ok := table.NextChange(at); ok; next, ok = table.NextChange(at) {
		if !next.After(at) {
			t.Fatal("no progress")
		}
		at, steps = next, steps+1
	}
	if steps != 3 || !at.Equal(start.Add(9*day+Grace+time.Second)) {
		t.Errorf("%d steps, the last one at %v", steps, at)
	}
}

// TestHostsTime: only the CA can make such a list, but a mistake must not cost seconds.
func TestHostsTime(t *testing.T) {
	ca := newCA(t)
	var all []cert.Certificate
	for i := range 680 {
		all = append(all, ca.sign("nas", fmt.Sprintf("10.20.30.5/16 10.20.%d.%d/16", 40+i/250, i%250+1), -100, -1))
	}
	networks := []netip.Prefix{netip.MustParsePrefix("10.20.30.200/16")}
	table := NewTable(Default(), networks, nil, ca.pool(), Lists{addrsOf("10.20.30.1")[0]: listOf(t, all...)})
	begin := time.Now()
	hosts := table.Hosts(start)
	if d := time.Since(begin); d > 400*time.Millisecond || len(hosts) != len(all) {
		t.Errorf("%d hosts after %v", len(hosts), d)
	} else {
		t.Logf("took %v", d)
	}
}

func TestDisplaced(t *testing.T) {
	ca := newCA(t)
	nas := ca.sign("nas", "10.20.30.5/24", -10, 1)
	for name, c := range map[string]struct {
		known          []cert.Certificate
		name, networks string
		want           string
	}{
		"another host":              {[]cert.Certificate{nas}, "guest", "10.20.30.5/24", "nas"},
		"a name that is none":       {[]cert.Certificate{nas}, "desk.lab", "10.20.30.5/24", "nas"},
		"renewal":                   {[]cert.Certificate{nas}, "NAS", "10.20.30.5/24", ""},
		"renewal, complete name":    {[]cert.Certificate{nas}, "nas.bok", "10.20.30.5/24", ""},
		"another address":           {[]cert.Certificate{nas}, "guest", "10.20.30.6/24", ""},
		"only once":                 {[]cert.Certificate{nas, nas, ca.sign("nas.bok", "10.20.30.5/24", -1, 1)}, "guest", "10.20.30.5/24", "nas.bok"},
		"guest is renewed":          {[]cert.Certificate{nas, ca.sign("guest", "10.20.30.5/24", -1, 1)}, "guest", "10.20.30.5/24", ""},
		"nas has moved":             {[]cert.Certificate{nas, ca.sign("nas", "10.20.30.6/24", -1, 1)}, "guest", "10.20.30.5/24", ""},
		"long expired":              {[]cert.Certificate{ca.sign("nas", "10.20.30.5/24", -100, -31)}, "guest", "10.20.30.5/24", ""},
		"nobody can be found there": {[]cert.Certificate{ca.sign("desk.lab", "10.20.30.5/24", -1, 1), ca.crt}, "guest", "10.20.30.5/24", ""},
	} {
		if got := namesIn(Displaced(c.name, []netip.Prefix{netip.MustParsePrefix(c.networks)}, c.known, "bok", start)); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestCollisions(t *testing.T) {
	ca := newCA(t)
	nas := ca.sign("nas", "10.20.30.5/24", -100, 1)
	known := []cert.Certificate{
		nas, nas, ca.crt, ca.sign("other", "10.20.30.6/24", -1, 1), ca.sign("nas.bok", "10.20.30.8/24 10.20.31.8/24", -100, -29),
		ca.sign("NAS", "10.20.30.9/24", -100, -31), ca.sign("nas", "10.20.30.10/24", 1, 2), ca.sign("nas.lab", "10.20.30.11/24", -1, 1),
	}
	for _, c := range []struct{ name, networks, zone, want string }{
		{"NAS", "10.20.30.7/24", "bok", "nas nas nas.bok"},
		{"nas.bok", "10.20.30.7/24", "bok", "nas nas nas.bok"},
		{"nas", "10.20.30.5/16 10.20.30.7/24", "bok", "nas nas.bok"},
		{"nas", "10.20.30.5/24 10.20.31.8/24 10.20.30.10/24", "bok", ""},
		{"nas", "10.20.30.7/24", "lab", "nas nas nas.lab"},
		{"tablet", "10.20.30.7/24", "bok", ""},
		{"desk.lab", "10.20.30.7/24", "bok", ""},
	} {
		var networks []netip.Prefix
		for _, n := range strings.Fields(c.networks) {
			networks = append(networks, netip.MustParsePrefix(n))
		}
		if got := namesIn(Collisions(c.name, networks, known, c.zone, start)); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

// TestAgainstModel compares the table with the steps of DESIGN 15.5, written as directly as
// possible, for random certificates.
func TestAgainstModel(t *testing.T) {
	ca := newCA(t)
	random := rand.New(rand.NewPCG(3, 4))
	certNames := []string{"a", "A", "a.bok", "b", "b.lab", "c d"}
	for range 300 {
		var certificates []cert.Certificate
		for range 1 + random.IntN(6) {
			var networks []string
			for _, n := range random.Perm(4)[:1+random.IntN(2)] {
				networks = append(networks, []string{"10.20.30.1/24", "10.20.30.2/24", "10.20.30.3/24", "10.20.40.1/24"}[n])
			}
			from := []float64{-50, -40, -2, -1, 1}[random.IntN(5)]
			to := from + []float64{0.5, 15, 60}[random.IntN(3)]
			certificates = append(certificates, ca.sign(certNames[random.IntN(len(certNames))], strings.Join(networks, " "), from, to))
		}
		table := NewTable(Default(), phone, nil, ca.pool(), Lists{addrsOf("10.20.30.1")[0]: listOf(t, certificates...)})
		for _, name := range []string{"a.bok", "b.bok", "b.lab", "c d.bok", "a", "b"} {
			want := model(certificates, name)
			got := table.Lookup(name, start)
			if !reflect.DeepEqual(got.Addrs, want) {
				var all []string
				for _, c := range certificates {
					all = append(all, fmt.Sprint(c.Name(), c.Networks(), c.NotBefore(), c.NotAfter()))
				}
				t.Fatalf("%s: %v, want %v\n%s", name, got.Addrs, want, strings.Join(all, "\n"))
			}
		}
		// Each name appears once, with the addresses that a lookup returns.
		seen := make(map[string]bool)
		for _, e := range table.Hosts(start) {
			if (len(e.Names) == 0) == (e.Problem == "") || len(e.Names) > 1 {
				t.Fatalf("%+v", e)
			}
			for _, name := range e.Names {
				for _, a := range table.Lookup(name, start).Addrs {
					if !slices.Contains(e.Addrs, a) {
						t.Fatalf("%s leads to %v, not to %+v", name, a, e)
					}
				}
				if seen[name] {
					t.Fatalf("%s appears twice", name)
				}
				seen[name] = true
			}
		}
	}
}

func model(all []cert.Certificate, name string) []netip.Addr {
	const valid, past = 1, 2
	state := func(c cert.Certificate) int {
		switch {
		case !start.Before(c.NotBefore()) && !start.After(c.NotAfter()):
			return valid
		case start.After(c.NotAfter()) && !start.After(c.NotAfter().Add(Grace)):
			return past
		}
		return 0
	}
	newer := func(a, b cert.Certificate) bool {
		if !a.NotBefore().Equal(b.NotBefore()) {
			return a.NotBefore().After(b.NotBefore())
		}
		x, _ := a.Fingerprint()
		y, _ := b.Fingerprint()
		return x > y
	}
	left := func(c cert.Certificate) (addrs []netip.Addr) {
		for _, n := range c.Networks() {
			lost := !strings.HasPrefix(n.Addr().String(), "10.20.30.")
			for _, o := range all {
				if o == c || state(o) != valid || !slices.Contains(o.Networks(), n) {
					continue
				}
				lost = lost || state(c) != valid || newer(o, c)
			}
			if !lost {
				addrs = append(addrs, n.Addr())
			}
		}
		return addrs
	}
	var same []cert.Certificate
	for _, c := range all {
		if names, _ := Answered(c.Name(), "bok"); slices.Equal(names, []string{name}) && state(c) != 0 && len(left(c)) > 0 {
			same = append(same, c)
		}
	}
	var best cert.Certificate
	for _, c := range same {
		if state(c) == valid && (best == nil || newer(c, best)) {
			best = c
		}
	}
	if best == nil {
		return nil
	}
	for _, c := range same {
		if !slices.ContainsFunc(c.Networks(), func(n netip.Prefix) bool { return slices.Contains(best.Networks(), n) }) {
			return nil
		}
	}
	return left(best)
}
