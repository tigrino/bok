//go:build linux

package libbok

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"

	"github.com/tigrino/bok/internal/codec"
	"github.com/tigrino/bok/internal/enroll"
	"github.com/tigrino/bok/internal/node"
)

type updateEvent struct {
	Event, Created, Config, Keys string
	Changed                      []string
	PKI                          struct{ CA, Cert, Key string }
}

// next returns the next event, or fails after some time.
func (n *testNode) next() updateEvent {
	n.t.Helper()
	got := make(chan string, 1)
	go func() { got <- n.UpdateWait() }()
	select {
	case text := <-got:
		if text == "" {
			n.t.Fatalf("no event\n%s", n.logText())
		}
		return parse[updateEvent](n.t, text)
	case <-time.After(20 * time.Second):
		n.t.Fatalf("no event in time\n%s", n.logText())
	}
	return updateEvent{}
}

// none fails if there is an event soon.
func (n *testNode) none() {
	n.t.Helper()
	r := n.current
	time.Sleep(300 * time.Millisecond)
	r.updates.mu.Lock()
	defer r.updates.mu.Unlock()
	if r.updates.available != "" || r.updates.reached && !r.updates.told {
		n.t.Errorf("an event: %s", r.updates.available)
	}
}

func (n *testNode) begin(used, seen string, ask bool, problem, with string) {
	n.t.Helper()
	if got := n.UpdateBegin(used, seen, ask, problem, with); got != "" {
		n.t.Fatal(got)
	}
}

// mesh is a lighthouse with a directory, and a phone.
type mesh struct {
	t          *testing.T
	ca         *authority
	phone      *testNode
	lighthouse *node.Node
	reload     func() bool // of the lighthouse
	directory  string
	sections   map[string]string
}

func newMesh(t *testing.T) *mesh {
	t.Helper()
	m := &mesh{t: t, ca: newAuthority(t, -hour, year), phone: newTestNode(t, hooks{}), directory: t.TempDir()}
	port := freePort(t)
	m.phone.id = m.ca.sign(t, request{groups: []string{"phones"}})
	m.sections = map[string]string{
		"lighthouse":      "{hosts: [10.20.30.1]}",
		"static_host_map": fmt.Sprintf(`{10.20.30.1: ["127.0.0.1:%d"]}`, port),
		"bok_updates":     "{fetch: true}",
	}
	m.phone.config = text(m.sections)
	m.lighthouse, m.reload = startLighthouseWith(t, m.ca, m.phone.key, port, m.directory)
	return m
}

func (m *mesh) with(name, value string) string {
	all := map[string]string{name: value}
	for n, v := range m.sections {
		if _, ok := all[n]; !ok {
			all[n] = v
		}
	}
	return text(all)
}

// offer makes a package for the phone and lets the lighthouse read it.
func (m *mesh) offer(file string, created time.Time, config string, change func(p *enroll.Reply)) string {
	m.t.Helper()
	present := certificate(m.t, m.phone.id.cert)
	secret, err := codec.DecodeKey(m.phone.key)
	must(m.t, err)
	p := &enroll.Reply{Created: created, CAs: []cert.Certificate{m.ca.crt}, Cert: present, NetworkKeys: [][codec.KeyLen]byte{secret}, Config: config}
	if change != nil {
		change(p)
	}
	data, err := enroll.SealUpdate(p, present, m.ca.key)
	must(m.t, err)
	must(m.t, os.WriteFile(filepath.Join(m.directory, file), data, 0o600))
	if !m.reload() {
		m.t.Error("the reload has failed")
	}
	return utc(p.Created)
}

type reportedNode struct {
	Key, Name, Fingerprint, Expires, Offered, Used, Problem, Asked string
	ProblemWith                                                    string `json:"problem_with"`
	Addrs                                                          []string
}

// report returns what the lighthouse says about the phone.
func (m *mesh) report() reportedNode {
	m.t.Helper()
	result, err := m.lighthouse.Control().Commands().Get("bok-updates").Run(nil, nil)
	must(m.t, err)
	b, err := json.Marshal(result.Value)
	must(m.t, err)
	var status struct{ Nodes []reportedNode }
	must(m.t, json.Unmarshal(b, &status))
	i := slices.IndexFunc(status.Nodes, func(n reportedNode) bool { return n.Name == "phone" })
	if i < 0 {
		m.t.Fatalf("the phone is not in %s", b)
	}
	return status.Nodes[i]
}

// restart starts the phone with an update, as the app does.
func (m *mesh) restart(e updateEvent) {
	m.t.Helper()
	m.phone.Stop()
	m.phone.config, m.phone.key = e.Config, strings.TrimSpace(e.Keys)
	m.phone.id = identity{e.PKI.CA, e.PKI.Cert, e.PKI.Key}
	m.phone.mustStartNames("", -1)
}

// TestUpdates is the whole way of an update: made, handed out, fetched, taken over and reported.
func TestUpdates(t *testing.T) {
	m := newMesh(t)
	now := time.Now().Truncate(time.Second)
	next := m.ca.sign(t, request{groups: []string{"phones", "family"}, keys: keysOf(t, m.phone.id)})
	config := m.with("bok_names", "{hosts: {printer: 192.0.2.10}}")
	created := m.offer("a.update", now, config, func(p *enroll.Reply) { p.Cert = certificate(t, next.cert) })

	m.phone.mustStartNames("", -1)
	m.phone.begin("", "", true, "", "")
	if e := m.phone.next(); e.Event != "reached" {
		t.Fatalf("%+v", e)
	}
	e := m.phone.next()
	if e.Event != "update" || e.Created != created || e.Config != config || e.Changed == nil || len(e.Changed) != 0 ||
		e.PKI.Cert != next.cert || e.PKI.CA != m.phone.id.ca || e.PKI.Key != m.phone.id.key || strings.TrimSpace(e.Keys) != m.phone.key {
		t.Fatalf("%+v", e)
	}
	if r := m.report(); r.Offered != created || r.Used != "" || r.Problem != "" || r.Asked == "" {
		t.Errorf("before: %+v", r)
	}
	m.phone.none()

	m.restart(e)
	m.phone.begin(e.Created, e.Created, true, "", "")
	if e := m.phone.next(); e.Event != "reached" {
		t.Fatalf("%+v", e)
	}
	// The contact can come from the answer about names, before the lighthouse has the question.
	within(t, "report", func() {
		for m.report().Used != created {
			time.Sleep(10 * time.Millisecond)
		}
	})
	if r := m.report(); r.Used != created || r.Fingerprint != fingerprintOf(t, next.cert) || r.Expires != utc(certificate(t, next.cert).NotAfter()) ||
		!slices.Equal(r.Addrs, []string{"10.20.30.7"}) || r.Problem != "" {
		t.Errorf("after: %+v", r)
	}
	m.phone.none()
	if text := m.phone.logText(); strings.Contains(text, "bok1:") || strings.Contains(text, "PRIVATE") {
		t.Error("a secret in the log")
	}
}

func keysOf(t *testing.T, id identity) *nodeKeys {
	t.Helper()
	private, _, _, err := cert.UnmarshalPrivateKeyFromPEM([]byte(id.key))
	must(t, err)
	return &nodeKeys{certificate(t, id.cert).PublicKey(), private}
}

// TestUpdateRefused: the last step of the checks, and what the lighthouse hears of it.
func TestUpdateRefused(t *testing.T) {
	m := newMesh(t)
	now := time.Now().Truncate(time.Second)
	keys := keysOf(t, m.phone.id)
	for i, c := range []struct {
		config  string
		change  func(p *enroll.Reply)
		problem string
	}{
		{m.with("cipher", "x"), nil, "settings"},
		{m.with("logging", "{level: info}"), nil, "settings"},
		{"", nil, "settings"},
		{text(m.sections), func(p *enroll.Reply) {
			p.Cert = certificate(t, m.ca.sign(t, request{keys: keys, from: -hour / 2, to: -hour / 4}).cert)
		}, "certificate"},
		{text(m.sections), func(p *enroll.Reply) {
			p.Cert = certificate(t, m.ca.sign(t, request{keys: keys, from: hour, to: 2 * hour}).cert)
		}, "certificate"},
		{m.with("pki", "{blocklist: ['"+fingerprintOf(t, m.phone.id.cert)+"']}"), nil, "certificate"},
	} {
		created := m.offer("a.update", now.Add(time.Duration(i)*time.Second), c.config, c.change)
		m.phone.mustStartNames("", -1)
		m.phone.begin("", "", true, "", "")
		if e := m.phone.next(); e.Event != "reached" {
			t.Fatalf("%+v", e)
		}
		within(t, "refusal", func() {
			for !strings.Contains(m.phone.logText(), `msg="An update was refused" subsystem=bok created=`+strings.TrimSuffix(created, "Z")) {
				time.Sleep(10 * time.Millisecond)
			}
		})
		if text := m.phone.logText(); !strings.Contains(text, "problem="+c.problem) {
			t.Errorf("%d: %s", i, text)
		}
		m.phone.none()
		m.phone.Stop()
		must(t, m.phone.log.Truncate(0))
	}
}

// TestUpdateChanged: what the app shows to the user afterwards.
func TestUpdateChanged(t *testing.T) {
	m := newMesh(t)
	second := newAuthority(t, -hour, year)
	now := time.Now().Truncate(time.Second)
	m.phone.mustStartNames("", -1)
	for i, c := range []struct {
		config string
		change func(p *enroll.Reply)
		want   []string
	}{
		{m.with("static_host_map", strings.Replace(m.sections["static_host_map"], "}", ", 10.20.30.5: ['192.0.2.5:1']}", 1)), nil, []string{}},
		{m.with("static_host_map", strings.Replace(m.sections["static_host_map"], "[", "['192.0.2.1:1', ", 1)), nil, []string{"lighthouses"}},
		{text(m.sections), func(p *enroll.Reply) { p.CAs = append(p.CAs, second.crt) }, []string{"ca"}},
	} {
		m.offer("a.update", now.Add(time.Duration(i)*time.Second), c.config, c.change)
		if i == 0 {
			m.phone.begin("", "", true, "", "")
			m.phone.next()
		} else {
			m.phone.Stop()
			m.phone.mustStartNames("", -1)
			m.phone.begin("", "", true, "", "")
			m.phone.next()
		}
		if e := m.phone.next(); e.Event != "update" || !slices.Equal(e.Changed, c.want) {
			t.Errorf("%d: %+v", i, e)
		}
	}
}

func TestUpdateBegin(t *testing.T) {
	const notRunning = "no node with names is running"
	m := newMesh(t)
	n := m.phone
	if got := n.UpdateBegin("", "", true, "", ""); got != notRunning {
		t.Error(got)
	}
	if got := n.UpdateWait(); got != "" {
		t.Error(got)
	}
	n.mustStart()
	if got := n.UpdateBegin("", "", true, "", ""); got != notRunning {
		t.Error(got)
	}
	if got := n.UpdateWait(); got != "" {
		t.Error(got)
	}
	n.Stop()
	n.mustStartNames("", -1)
	const at = "2026-12-31T21:05:00Z"
	for _, c := range [][5]string{
		{"x", "", "", "", "used: not a time"},
		{"", "2026-12-31", "", "", "seen: not a time"},
		{"", "1969-12-31T21:05:00Z", "", "", "seen: not a time"},
		{"", "2199-12-31T21:05:00Z", "", "", "seen: not a time"},
		{"", "", "asking", "x", "problem_with: not a time"},
		{"", "", "asking", "", "problem: needs a time"},
		{"", "", "off", at, "problem: unknown"},
		{"", "", "settings", at, "problem: unknown"},
		{"", "", "x", at, "problem: unknown"},
		{at, at, "unreached", at, ""},
	} {
		if got := n.UpdateBegin(c[0], c[1], true, c[2], c[3]); got != c[4] {
			t.Errorf("%q: %q", c, got)
		}
	}
}

// TestUpdateOff: without permission nothing is fetched, but the app learns of the contact and the
// administrator of the decision.
func TestUpdateOff(t *testing.T) {
	m := newMesh(t)
	m.offer("a.update", time.Now(), text(m.sections), nil)
	off := m.with("bok_updates", "{fetch: false}")
	for i, c := range []struct {
		config string
		ask    bool
	}{{m.phone.config, false}, {off, true}, {m.with("bok_updates", ""), true}} {
		m.phone.config = c.config
		m.phone.mustStartNames("", -1)
		m.phone.begin("", "", c.ask, "asking", "2026-12-31T21:05:00Z")
		if e := m.phone.next(); e.Event != "reached" {
			t.Fatalf("%+v", e)
		}
		within(t, "report", func() {
			for m.reportedProblem() != "off" {
				time.Sleep(10 * time.Millisecond)
			}
		})
		m.phone.none()
		m.phone.Stop()
		if i == 0 && m.report().ProblemWith != "" {
			t.Errorf("%+v", m.report())
		}
	}
}

func (m *mesh) reportedProblem() string {
	result, _ := m.lighthouse.Control().Commands().Get("bok-updates").Run(nil, nil)
	b, _ := json.Marshal(result.Value)
	var status struct{ Nodes []reportedNode }
	json.Unmarshal(b, &status)
	for _, n := range status.Nodes {
		if n.Asked != "" {
			return n.Problem
		}
	}
	return ""
}

// TestUpdateWaitEnds: everybody who waits is released before Stop and Wait return.
func TestUpdateWaitEnds(t *testing.T) {
	m := newMesh(t)
	for range 5 {
		m.phone.mustStartNames("", -1)
		var all sync.WaitGroup
		for range 4 {
			all.Go(func() {
				for m.phone.UpdateWait() != "" {
				}
			})
		}
		m.phone.begin("", "", true, "", "")
		r := m.phone.current
		m.phone.Stop()
		r.updates.mu.Lock()
		if r.updates.waiting != 0 {
			t.Errorf("%d calls still wait", r.updates.waiting)
		}
		r.updates.mu.Unlock()
		within(t, "the end of all calls", all.Wait)
	}
}

// TestUpdateAllowedLater: a user who switches updates on gets them at once.
func TestUpdateAllowedLater(t *testing.T) {
	m := newMesh(t)
	created := m.offer("a.update", time.Now(), text(m.sections), nil)
	m.phone.mustStartNames("", -1)
	m.phone.begin("", "", false, "", "")
	m.phone.next()
	within(t, "report", func() {
		for m.reportedProblem() != "off" {
			time.Sleep(10 * time.Millisecond)
		}
	})
	m.phone.none()
	m.phone.begin("", "", true, "", "")
	if e := m.phone.next(); e.Event != "update" || e.Created != created {
		t.Fatalf("%+v", e)
	}
	// Reported with the next question, not at once.
	m.phone.begin("", "", true, "asking", created)
	m.phone.none()
	if r := m.report(); r.Problem != "" {
		t.Errorf("%+v", r)
	}
}

// TestCheckUpdates: the app offers a choice about updates only if the settings allow them.
func TestCheckUpdates(t *testing.T) {
	id := newIdentity(t)
	for config, want := range map[string]string{
		text(nil):                             `"updates":false,`,
		with("bok_updates", "{}"):             `"updates":false,`,
		with("bok_updates", "{fetch: false}"): `"updates":false,`,
		with("bok_updates", "{fetch: true}"):  `"updates":true,`,
	} {
		if got := newLibrary(hooks{}).Check(config, newNetworkKey(), id.pki()); !strings.Contains(got, want) {
			t.Errorf("%s: %s", config, got)
		}
	}
	got := newLibrary(hooks{}).Check(with("bok_updates", "{directory: /x}"), newNetworkKey(), id.pki())
	if !strings.Contains(got, "bok_updates.directory is ignored in the library") {
		t.Error(got)
	}
	got = newLibrary(hooks{}).Check(with("bok_updates", "{fetch: 1}"), newNetworkKey(), id.pki())
	if !strings.Contains(got, `{"code":"config","error":"config:`) || !strings.Contains(got, `bok_updates.fetch: must be true or false"}`) {
		t.Error(got)
	}
}

// TestWaysToLighthouses: no second way of writing an address hides a change.
func TestWaysToLighthouses(t *testing.T) {
	ways := func(hosts, entries string) string {
		c := config.NewC(slog.New(slog.DiscardHandler))
		must(t, c.LoadString("lighthouse: {hosts: "+hosts+"}\nstatic_host_map: {"+entries+"}\n"))
		return waysToLighthouses(c)
	}
	const hosts, old = "[10.20.30.1, 10.20.30.2]", "10.20.30.1: ['192.0.2.1:1'], 10.20.30.2: ['192.0.2.2:1', '192.0.2.3:1']"
	want := ways(hosts, old)
	for _, same := range [][2]string{
		{"[10.20.30.2, 10.20.30.1, 10.20.30.1]", old},
		{hosts, "10.20.30.2: ['192.0.2.3:1', '192.0.2.2:1'], 10.20.30.1: '192.0.2.1:1', 10.20.30.9: ['192.0.2.9:1']"},
	} {
		if got := ways(same[0], same[1]); got != want {
			t.Errorf("%q: %s", same, got)
		}
	}
	for range 50 { // the order of a map is random
		for _, other := range [][2]string{
			{"[10.20.30.1]", old},
			{hosts, strings.Replace(old, "192.0.2.1", "192.0.2.7", 1) + ", '::ffff:10.20.30.1': ['192.0.2.1:1']"},
			{hosts, old + ", '::ffff:10.20.30.1': ['192.0.2.7:1']"},
			{"['::ffff:10.20.30.1', 10.20.30.2]", old},
		} {
			if got := ways(other[0], other[1]); (got == want) != strings.Contains(other[1], "10.20.30.1': ['192.0.2.7") {
				t.Fatalf("%q: %s", other, got)
			}
		}
	}
	if a, b := ways("['2001:db8::1']", "'2001:db8::1': ['192.0.2.1:1'], '2001:DB8::1': ['192.0.2.7:1']"), ways("['2001:db8::1']", "'2001:db8::1': ['192.0.2.1:1']"); a == b {
		t.Error("a second text for the same address is overlooked")
	}
}

// TestUpdateBadFile: one bad package lets the reload fail, and all others are handed out.
func TestUpdateBadFile(t *testing.T) {
	m := newMesh(t)
	created := m.offer("a.update", time.Now(), text(m.sections), nil)
	must(t, os.WriteFile(filepath.Join(m.directory, "b.update"), []byte("x"), 0o600))
	if m.reload() {
		t.Error("the reload has not failed")
	}
	m.phone.mustStartNames("", -1)
	m.phone.begin("", "", true, "", "")
	m.phone.next()
	if e := m.phone.next(); e.Event != "update" || e.Created != created {
		t.Errorf("%+v", e)
	}
}

// TestUpdateReload: a reload counts at once, for the permission and for what an update is compared with.
func TestUpdateReload(t *testing.T) {
	m := newMesh(t)
	second := newAuthority(t, -hour, year)
	m.offer("a.update", time.Now(), text(m.sections), func(p *enroll.Reply) { p.CAs = append(p.CAs, second.crt) })
	allowed := m.phone.config
	m.phone.config = m.with("bok_updates", "{fetch: false}")
	m.phone.mustStartNames("", -1)
	m.phone.begin("", "", true, "", "")
	m.phone.next()
	m.phone.none()
	m.phone.id.ca += second.pem
	m.phone.config = allowed
	if got := m.phone.reload(); got != "" {
		t.Fatal(got)
	}
	if e := m.phone.next(); e.Event != "update" || len(e.Changed) != 0 {
		t.Errorf("%+v", e)
	}
	// Without the permission of the user, a reload changes nothing.
	m.phone.Stop()
	m.phone.mustStartNames("", -1)
	m.phone.begin("", "", false, "", "")
	m.phone.next()
	m.phone.reload()
	m.phone.none()
}
