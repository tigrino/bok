package node

import (
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/config"
)

type values = map[string]any

var (
	withName    = values{"10.20.30.2": []any{"localhost:4000"}}
	withAddress = values{"10.20.30.2": []any{"203.0.113.10:4000"}}
)

func prometheus(more values) values {
	v := values{
		"stats.type": "prometheus", "stats.listen": "127.0.0.1:0", "stats.interval": "1h", "stats.path": "/metrics",
	}
	maps.Copy(v, more)
	return v
}

func conntrack(tcp, udp, other string) values {
	return values{
		"firewall.conntrack.tcp_timeout": tcp, "firewall.conntrack.udp_timeout": udp, "firewall.conntrack.default_timeout": other,
	}
}

// limits has both sides of each limit. refused is empty for values that are allowed.
var limits = []struct {
	values  values
	refused string
}{
	{values{"counters.try_promote": 1}, ""},
	{values{"counters.try_promote": 0}, "counters.try_promote: must not be 0"},
	{values{"counters.try_promote": -1}, ""}, // Nebula uses its default
	{values{"counters.requery_every_packets": 1}, ""},
	{values{"counters.requery_every_packets": 0}, "counters.requery_every_packets: must not be 0"},

	{values{"lighthouse.interval": 0}, ""},
	{values{"lighthouse.interval": "9223372036"}, ""},
	{values{"lighthouse.interval": -1}, "lighthouse.interval: must be between 0 and 9223372036"},

	{values{"handshakes.try_interval": "1ns"}, ""},
	{values{"handshakes.try_interval": "1h"}, ""},
	{values{"handshakes.try_interval": "x"}, ""}, // Nebula uses its default
	{values{"handshakes.try_interval": "0s"}, "handshakes.try_interval: must be greater than 0 and at most 1h"},
	{values{"handshakes.try_interval": "3600001ms"}, "handshakes.try_interval: must be greater than 0 and at most 1h"},
	{values{"handshakes.retries": 0}, ""},
	{values{"handshakes.retries": 1000, "handshakes.try_interval": "1h"}, ""},
	{values{"handshakes.retries": -1}, "handshakes.retries: must be between 0 and 1000"},
	{values{"handshakes.retries": 1001}, "handshakes.retries: must be between 0 and 1000"},
	{values{"handshakes.trigger_buffer": 0}, ""},
	{values{"handshakes.trigger_buffer": 1048576}, ""},
	{values{"handshakes.trigger_buffer": -1}, "handshakes.trigger_buffer: must be between 0 and 1048576"},
	{values{"handshakes.trigger_buffer": 1048577}, "handshakes.trigger_buffer: must be between 0 and 1048576"},
	{values{"handshakes.query_buffer": 0}, ""},
	{values{"handshakes.query_buffer": 1048576}, ""},
	{values{"handshakes.query_buffer": -1}, ""},
	{values{"handshakes.query_buffer": 1048577}, "handshakes.query_buffer: must not be above 1048576"},

	{values{"timers.connection_alive_interval": 1, "timers.pending_deletion_interval": 1}, ""},
	{values{"timers.connection_alive_interval": 604800}, ""},
	{values{"timers.pending_deletion_interval": 604800}, ""},
	{values{"timers.connection_alive_interval": 0}, "timers.connection_alive_interval: must be between 1 and 604800"},
	{values{"timers.connection_alive_interval": 604801}, "timers.connection_alive_interval: must be between 1 and 604800"},
	{values{"timers.pending_deletion_interval": 0}, "timers.pending_deletion_interval: must be between 1 and 604800"},
	{values{"timers.pending_deletion_interval": 604801}, "timers.pending_deletion_interval: must be between 1 and 604800"},

	{values{"static_map.cadence": "1ns", "static_host_map": withName}, ""},
	{values{"static_map.cadence": "0s", "static_host_map": withAddress}, ""},
	{values{"static_map.cadence": "0s", "static_host_map": withName}, "static_map.cadence: must be greater than 0"},
	{values{"static_map.cadence": "-1s", "static_host_map": withName}, "static_map.cadence: must be greater than 0"},

	{conntrack("1000000ms", "1ms", "5ms"), ""},
	{conntrack("1ns", "1ms", "1ns"), ""},
	{conntrack("1000001ms", "1ms", "5ms"), "firewall.conntrack: the longest timeout must not be more than 1000000 times the shortest"},
	{conntrack("1000000001ns", "5ms", "1000ns"), "firewall.conntrack: the longest timeout must not be more than 1000000 times the shortest"},
	{conntrack("2562047h", "1h", "1ns"), "firewall.conntrack: the longest timeout must not be more than 1000000 times the shortest"},
	{values{"firewall.conntrack.default_timeout": "1us"}, "firewall.conntrack: the longest timeout must not be more than 1000000 times the shortest"},
	{values{"firewall.conntrack.routine_cache_timeout": "0s"}, ""},
	{values{"firewall.conntrack.routine_cache_timeout": "-1ns"}, "firewall.conntrack.routine_cache_timeout: must not be negative"},

	{values{"listen.batch": 1024}, ""},
	{values{"listen.batch": -1}, ""}, // Nebula uses 1
	{values{"listen.batch": 1025}, "listen.batch: must not be above 1024"},
	{values{"routines": 256}, ""},
	{values{"tun.routines": 256}, ""},
	{values{"listen.routines": 256}, ""},
	{values{"routines": -1}, ""},
	{values{"tun.routines": 0}, ""}, // the other one is 1
	{values{"routines": 1, "tun.routines": 0, "listen.routines": 0}, ""},
	{values{"routines": 257}, "routines: must not be above 256"},
	{values{"tun.routines": 257}, "tun.routines: must not be above 256"},
	{values{"listen.routines": 257}, "listen.routines: must not be above 256"},
	{values{"tun.routines": 0, "listen.routines": -1}, "tun.routines: must be at least 1"},

	{values{"tun.disabled": true, "tun.tx_queue": 0}, ""},
	{values{"tun.disabled": true, "tun.tx_queue": 1048576}, ""},
	{values{"tun.disabled": false, "tun.tx_queue": -1}, ""},
	{values{"tun.disabled": true, "tun.tx_queue": -1}, "tun.tx_queue: must be between 0 and 1048576"},
	{values{"tun.disabled": true, "tun.tx_queue": 1048577}, "tun.tx_queue: must be between 0 and 1048576"},

	{prometheus(nil), ""},
	{prometheus(values{"stats.path": "GET /metrics"}), ""},
	{prometheus(values{"stats.path": "node.example.com/metrics"}), ""},
	{values{"stats.path": "metrics"}, ""},
	{values{"stats.type": "none", "stats.path": "metrics"}, ""},
	{values{"stats.type": "graphite", "stats.host": "127.0.0.1:1", "stats.interval": "1h", "stats.path": "metrics"}, ""},
	{prometheus(values{"stats.path": "metrics"}), "stats.path: not a valid path"},
	{prometheus(values{"stats.path": "/{x"}), "stats.path: not a valid path"},
	{prometheus(values{"stats.path": "/{x}/{x}"}), "stats.path: not a valid path"},
	{prometheus(values{"stats.path": 5}), "stats.path: not a valid path"},
	{prometheus(values{"stats.namespace": "a b", "stats.subsystem": "\u00fc"}), ""},
	{values{"stats.type": "none", "stats.namespace": "\xff"}, ""},
	{prometheus(values{"stats.namespace": "\xff"}), "stats.namespace: not valid UTF-8"},
	{prometheus(values{"stats.subsystem": "\xff"}), "stats.subsystem: not valid UTF-8"},
}

// with returns settings with additional values and leaves the original unchanged.
func with(settings, more values) values {
	c := config.NewC(slog.New(slog.DiscardHandler))
	c.Settings = settings
	for option, value := range more {
		SetOption(c, option, value)
	}
	return c.Settings
}

func TestCheckValues(t *testing.T) {
	c := config.NewC(slog.New(slog.DiscardHandler))
	for _, l := range limits {
		c.Settings = with(nil, l.values)
		err := CheckValues(c)
		if l.refused == "" && err != nil || l.refused != "" && (err == nil || err.Error() != l.refused) {
			t.Errorf("%v: error %v, want %q", l.values, err, l.refused)
		}
	}

	// A number that fits into an int only on 64-bit systems. Elsewhere Nebula uses its
	// default instead.
	c.Settings = with(nil, values{"lighthouse.interval": "9223372037"})
	if refused := CheckValues(c) != nil; refused != (c.GetInt("lighthouse.interval", 10) != 10) {
		t.Errorf("lighthouse.interval 9223372037: refused %v", refused)
	}

	// The first row counts, as in the document.
	c.Settings = with(nil, values{"listen.batch": 1025, "lighthouse.interval": -1, "handshakes.retries": -1})
	if err := CheckValues(c); err == nil || !strings.HasPrefix(err.Error(), "lighthouse.interval: ") {
		t.Errorf("error %v", err)
	}
	c.Settings = nil
	if err := CheckValues(c); err != nil {
		t.Errorf("no configuration: %v", err)
	}
}

// TestAllowedValuesStart starts a node with each value that is allowed.
func TestAllowedValuesStart(t *testing.T) {
	for _, l := range limits {
		if l.refused != "" {
			continue
		}
		f := newFixture(t, "listen: {host: 127.0.0.1, port: 0}")
		f.options.Config.Settings = with(f.options.Config.Settings, l.values)
		n, err := New(f.options)
		if err != nil {
			t.Fatalf("%v: %v", l.values, err)
		}
		if l.values["tun.disabled"] == true {
			// Nebula's own device reads the option. It is not started, because it can hang if
			// it is stopped directly after that.
			n.options.Device = nil
			if err := n.Create(false); err != nil {
				t.Fatalf("%v: %v", l.values, err)
			}
			n.Control().Stop()
			continue
		}
		if err := n.Create(false); err != nil {
			t.Fatalf("%v: %v", l.values, err)
		}
		if err := n.Start(); err != nil {
			t.Fatalf("%v: %v", l.values, err)
		}
		f.stop(n)
	}
}

func rowOf(t *testing.T, refused string) rule {
	t.Helper()
	name, _, _ := strings.Cut(refused, ":")
	for _, r := range rules {
		if slices.ContainsFunc(r.options, func(o string) bool {
			return o == name || name == "firewall.conntrack" && o == name+".tcp_timeout"
		}) {
			return r
		}
	}
	t.Fatalf("no rule for %q", refused)
	return rule{}
}

// reloader is a running node with which a test applies one configuration after the other.
type reloader struct {
	*fixture
	node *Node
	base values
	next values
}

func newReloader(t *testing.T) *reloader {
	t.Helper()
	r := &reloader{fixture: newFixture(t, "listen: {host: 127.0.0.1, port: 0}")}
	r.base = r.options.Config.Settings
	r.next = r.base
	r.options.Prepare = func(c *config.C) { c.Settings = r.next }
	r.node = r.start()
	return r
}

// reload applies the basic configuration with additional values. It returns the errors in
// the log about refused values.
func (r *reloader) reload(more values) (refused []string, failed bool) {
	r.t.Helper()
	r.next = with(r.base, more)
	given := with(r.base, more)
	r.log.take()
	result := r.options.Config.ReloadConfigString("{}")
	if result.Err != nil {
		r.t.Fatal(result.Err)
	}
	for line := range strings.Lines(r.log.take()) {
		if strings.Contains(line, "previous value stays active") {
			refused = append(refused, line)
		}
	}
	if err := CheckValues(r.options.Config); err != nil {
		r.t.Errorf("%v: still in the configuration after the reload: %v", more, err)
	}
	if !reflect.DeepEqual(r.next, given) {
		r.t.Errorf("%v: the maps were changed in place", more)
	}
	if r.node.Control().State() != nebula.StateStarted {
		r.t.Fatalf("%v: the node does not run any more", more)
	}
	return refused, result.Failed
}

func TestRefusedValuesInReload(t *testing.T) {
	// The statistics have their own node. In Nebula they have a race with changes of the
	// firewall, which the race detector would report.
	forStats, forOthers := newReloader(t), newReloader(t)
	allPrevious := map[string]values{
		"nothing": nil,
		"values": prometheus(values{
			"counters.try_promote": 7, "counters.requery_every_packets": 8, "lighthouse.interval": 9,
			"handshakes.try_interval": "1s", "handshakes.retries": 11, "handshakes.trigger_buffer": 12, "handshakes.query_buffer": 13,
			"timers.connection_alive_interval": 14, "timers.pending_deletion_interval": 15,
			"static_map.cadence": "16s", "static_host_map": withName,
			"firewall.conntrack.tcp_timeout": "17s", "firewall.conntrack.udp_timeout": "18s", "firewall.conntrack.default_timeout": "19s",
			"firewall.conntrack.routine_cache_timeout": "20s",
			"listen.batch": 21, "routines": 22, "tun.routines": 23, "listen.routines": 24,
			"tun.disabled": true, "tun.tx_queue": 25, "stats.namespace": "n", "stats.subsystem": "s",
		}),
	}
	flat := func(settings values, options []string) (found values) {
		found = values{}
		for _, o := range options {
			if v, ok := lookup(settings, strings.Split(o, ".")); ok {
				found[o] = v
			}
		}
		return found
	}
	for name, all := range allPrevious {
		for _, l := range limits {
			if l.refused == "" {
				continue
			}
			isStats := func(option string) bool { return strings.HasPrefix(option, "stats.") }
			r := forOthers
			if isStats(l.refused) {
				r = forStats
			}
			before := maps.Clone(all)
			maps.DeleteFunc(before, func(option string, _ any) bool { return isStats(option) != isStats(l.refused) })
			if refused, _ := r.reload(before); len(refused) != 0 {
				t.Fatalf("%s: refused %q", name, refused)
			}
			options := rowOf(t, l.refused).options
			want := flat(r.options.Config.Settings, options)

			now := maps.Clone(l.values)
			now["other.option"] = l.refused
			refused, failed := r.reload(now)
			if !failed {
				t.Errorf("%v after %s: the reload did not fail", l.values, name)
			}
			text := `level=ERROR msg="An option would stop the node, its previous value stays active" subsystem=bok error="` + l.refused + `"`
			if l.refused == "stats.path: not a valid path" {
				text = `level=ERROR msg="stats.path is not a valid path, the previous value stays active" subsystem=bok` + "\n"
			}
			if len(refused) != 1 || !strings.Contains(refused[0], text) {
				t.Errorf("%v after %s: log %q, want %s", l.values, name, refused, text)
			}
			if got := flat(r.options.Config.Settings, options); !reflect.DeepEqual(got, want) {
				t.Errorf("%v after %s: options are now %v, want %v", l.values, name, got, want)
			}
			if got := r.options.Config.GetString("other.option", ""); got != l.refused {
				t.Errorf("%v after %s: another option was not applied", l.values, name)
			}

			// The refused value must not count as the previous one.
			if refused, failed := r.reload(now); len(refused) != 1 || !failed {
				t.Errorf("%v after %s: the second reload: failed %v, log %q", l.values, name, failed, refused)
			}
			if got := flat(r.options.Config.Settings, options); !reflect.DeepEqual(got, want) {
				t.Errorf("%v after %s, second reload: options are now %v, want %v", l.values, name, got, want)
			}
		}
	}
}

// TestActivatedValue covers values that had no effect in the previous configuration, so
// that the previous value is no help.
func TestActivatedValue(t *testing.T) {
	r := newReloader(t)
	for _, c := range []struct{ before, now values }{
		{values{"static_map.cadence": "0s", "static_host_map": withAddress}, values{"static_map.cadence": "0s", "static_host_map": withName}},
		{values{"static_map.cadence": "0s"}, values{"static_map.cadence": "-1s", "static_host_map": withName}},
		{values{"stats.type": "none", "stats.path": "metrics"}, prometheus(values{"stats.path": "metrics"})},
		{values{"stats.path": "metrics"}, prometheus(values{"stats.path": "other"})},
		{values{"stats.namespace": "\xff"}, prometheus(values{"stats.namespace": "\xfe"})},
		{values{"tun.tx_queue": -1}, values{"tun.tx_queue": -1, "tun.disabled": true}},
	} {
		if refused, _ := r.reload(c.before); len(refused) != 0 {
			t.Errorf("%v: refused %q", c.before, refused)
		}
		// reload checks that the result is valid.
		if refused, failed := r.reload(c.now); len(refused) != 1 || !failed {
			t.Errorf("%v: failed %v, log %q", c.now, failed, refused)
		}
	}
}

// TestSeveralRefusedValues checks that each row is reported.
func TestSeveralRefusedValues(t *testing.T) {
	r := newReloader(t)
	refused, failed := r.reload(values{"lighthouse.interval": -1, "listen.batch": 5000, "counters.try_promote": 0, "counters.requery_every_packets": 0})
	if len(refused) != 3 || !failed {
		t.Errorf("failed %v, log %q", failed, refused)
	}
}
