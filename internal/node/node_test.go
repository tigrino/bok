package node

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/udp"
	"github.com/tigrino/bok/internal/transport"
)

func TestNewErrors(t *testing.T) {
	broken := errors.New("broken section")
	for _, c := range []struct {
		extra string
		load  error
		want  string
	}{
		// The order of the checks.
		{"logging: {level: x}\nlighthouse: {interval: -1}", broken, `not a valid logging level: "x"`},
		{"lighthouse: {interval: -1}", broken, "broken section"},
		{"lighthouse: {interval: -1}", nil, "lighthouse.interval: must be between 0 and 9223372036"},
	} {
		f := newFixture(t, c.extra)
		load := f.options.Load
		f.options.Load = func(n *config.C) (*transport.Settings, error) {
			if c.load != nil {
				return nil, c.load
			}
			return load(n)
		}
		if _, err := New(f.options); err == nil || err.Error() != c.want {
			t.Errorf("error %v, want %s", err, c.want)
		}
		if slices.Contains(f.calls, "prepare") {
			t.Error("Prepare was called for a configuration that is not valid")
		}
		if text := f.log.take(); text != "" {
			t.Errorf("log: %s", text)
		}
	}
}

func TestNodeInTestMode(t *testing.T) {
	port := freePort(t)
	f := newFixture(t, fmt.Sprintf("listen: {host: 127.0.0.1, port: %d}", port))
	n, err := New(f.options)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Create(true); err != nil {
		t.Fatal(err)
	}
	if n.Control() != nil {
		t.Error("a control after a test")
	}
	if s := n.Status(); s.Version != f.options.Version || len(s.Keys) != 1 {
		t.Errorf("status %+v", s)
	}
	wantFreePort(t, port)
	if f.device.closeCount() != 0 {
		t.Error("a device was opened")
	}
}

// TestStatusCommand also checks the port of an address without one, which only the
// configuration knows before Nebula opens the socket.
func TestStatusCommand(t *testing.T) {
	port := freePort(t)
	f := newFixture(t, fmt.Sprintf("listen: {host: 127.0.0.1, port: %d}", port))
	load := f.options.Load
	f.options.Load = func(c *config.C) (*transport.Settings, error) {
		s, err := load(c)
		changed := *s
		changed.PublicAddrs = []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("203.0.113.10"), 0)}
		return &changed, err
	}
	n := f.start()
	address := fmt.Sprintf("203.0.113.10:%d", port)
	if log := f.log.take(); !strings.Contains(log, "publicAddrs=["+address+"]") {
		t.Errorf("no address %s in the log:\n%s", address, log)
	}
	command := n.Control().Commands().Get("bok-status")
	if command == nil {
		t.Fatal("bok-status is not registered")
	}
	result, err := command.Run(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := command.Text(result.Value, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "version: test (nebula ") || !strings.Contains(out.String(), "\npublic_addr: "+address+", not globally routable\n") {
		t.Errorf("status:\n%s", out.String())
	}
}

func TestCalls(t *testing.T) {
	f := newFixture(t, "listen: {host: 127.0.0.1, port: 0}")
	f.start()
	if want := []string{"load", "prepare"}; !slices.Equal(f.calls, want) {
		t.Errorf("calls at the start %q, want %q", f.calls, want)
	}

	f.calls = nil
	f.options.Config.ReloadConfigString("{}")
	if want := []string{"prepare", "load"}; !slices.Equal(f.calls, want) {
		t.Errorf("calls in a reload %q, want %q", f.calls, want)
	}
}

func TestPrepareComesFirst(t *testing.T) {
	f := newFixture(t, "listen: {host: 127.0.0.1, port: 0}")
	good := f.options.Config.Settings
	load := f.options.Load
	f.options.Prepare = func(c *config.C) { c.Settings = good }
	f.options.Load = func(c *config.C) (*transport.Settings, error) {
		if c.IsSet("lighthouse") {
			t.Error("Load saw the configuration before Prepare")
		}
		return load(c)
	}
	f.start()
	f.log.take()
	result := f.options.Config.ReloadConfigString("logging: {level: x}\nlighthouse: {interval: -1}")
	if result.Err != nil || result.Failed {
		t.Errorf("reload: %s\n%s", result, f.log.take())
	}
}

func TestReload(t *testing.T) {
	f := newFixture(t, "listen: {host: 127.0.0.1, port: 0}")
	var loadErr error
	load := f.options.Load
	f.options.Load = func(c *config.C) (*transport.Settings, error) {
		if loadErr != nil {
			return nil, loadErr
		}
		return load(c)
	}
	n := f.start()
	text := func(extra string) string { return f.config("listen: {host: 127.0.0.1, port: 0}\n" + extra) }

	for _, c := range []struct {
		extra  string
		load   error
		failed bool
		log    []string // in this order
	}{
		{"", nil, false, []string{"level=INFO msg=\"Disguise settings reloaded\" subsystem=bok keys="}},
		{"relay: {am_relay: true}", nil, false, []string{"Disguise settings reloaded", "level=WARN msg=\"bok.public_addrs is not set"}},
		{"", errors.New("broken section"), true,
			[]string{"level=ERROR msg=\"The bok section cannot be used, the previous settings stay active\" subsystem=bok error=\"broken section\""}},
		{"logging: {level: x}", nil, true, []string{"level=ERROR msg=\"Failed to reconfigure logger on reload\" error=", "Disguise settings reloaded"}},
		// A refused value does not keep the settings of Bok from being applied, and the other
		// way round.
		{"lighthouse: {interval: -1}", nil, true, []string{"An option would stop the node", "Disguise settings reloaded"}},
		{"lighthouse: {interval: -1}", errors.New("broken section"), true, []string{"An option would stop the node", "The bok section cannot be used"}},
	} {
		loadErr = c.load
		f.log.take()
		result := f.options.Config.ReloadConfigString(text(c.extra))
		log := f.log.take()
		if result.Err != nil || result.Failed != c.failed {
			t.Errorf("%q: %s, want failed %v", c.extra, result, c.failed)
		}
		rest := log
		for _, want := range c.log {
			i := strings.Index(rest, want)
			if i < 0 {
				t.Errorf("%q: %q is missing or in the wrong order in\n%s", c.extra, want, log)
				break
			}
			rest = rest[i:]
		}
		if n.Control().State() != nebula.StateStarted {
			t.Fatal("the node does not run any more")
		}
	}
}

// TestCreateError checks that nothing is closed twice, since Nebula does it here.
func TestCreateError(t *testing.T) {
	port := freePort(t)
	first := newFixture(t, fmt.Sprintf("listen: {host: 127.0.0.1, port: %d}", port))
	first.start()

	f := newFixture(t, fmt.Sprintf("listen: {host: 127.0.0.1, port: %d}", port))
	n, err := New(f.options)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Create(false); err == nil {
		t.Fatal("no error for a port in use")
	}
	if count := f.device.closeCount(); count != 1 {
		t.Errorf("the device was closed %d times", count)
	}
	if n.Control() != nil {
		t.Error("a control after an error")
	}
}

// recovered calls f and returns the value of its panic.
func recovered(f func() error) (value any) {
	defer func() { value = recover() }()
	f()
	return nil
}

func TestPanicInCreate(t *testing.T) {
	for name, damage := range map[string]func(n *Node){
		"while a socket is wrapped": func(n *Node) { n.transport = nil },
		// The check is over at this time, and Nebula fails after it opened both sockets.
		"after the sockets": func(n *Node) { SetOption(n.options.Config, "timers.connection_alive_interval", 0) },
	} {
		t.Run(name, func(t *testing.T) {
			port := freePort(t)
			f := newFixture(t, fmt.Sprintf("listen: {host: 127.0.0.1, port: %d}\nroutines: 2", port))
			n, err := New(f.options)
			if err != nil {
				t.Fatal(err)
			}
			damage(n)
			if recovered(func() error { return n.Create(false) }) == nil {
				t.Fatal("no panic")
			}
			if count := f.device.closeCount(); count != 1 {
				t.Errorf("the device was closed %d times", count)
			}
			wantFreePort(t, port)
			if udp.WrapListener != nil {
				t.Error("the hook was not removed")
			}
		})
	}
}

func TestPanicInStart(t *testing.T) {
	port := freePort(t)
	f := newFixture(t, fmt.Sprintf("listen: {host: 127.0.0.1, port: %d}\nroutines: 2", port))
	n, err := New(f.options)
	if err != nil {
		t.Fatal(err)
	}
	SetOption(f.options.Config, "lighthouse.interval", -1)
	if err := n.Create(false); err != nil {
		t.Fatal(err)
	}
	if recovered(n.Start) == nil {
		t.Fatal("no panic")
	}
	f.stop(n)
	wantFreePort(t, port)
}
