//go:build unix

package main

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/commands"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/localapi"
)

// log collects the output of a process.
type log struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *log) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *log) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

// process is a running node.
type process struct {
	*testNode
	cmd  *exec.Cmd
	log  *log
	seen int // length of the log that await has passed
	done chan struct{}
}

// start starts a node. On Linux it returns when the node is ready: Nebula has a race
// between a reload and the last steps of the start. A NOTIFY_SOCKET in env replaces the
// notification that this needs.
func (n *testNode) start(env ...string) *process {
	n.t.Helper()
	var ready *net.UnixConn
	replaced := slices.ContainsFunc(env, func(v string) bool { return strings.HasPrefix(v, "NOTIFY_SOCKET=") })
	if !replaced && runtime.GOOS == "linux" {
		path := filepath.Join(n.dir, "ready")
		var err error
		if ready, err = net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"}); err != nil {
			n.t.Fatal(err)
		}
		defer os.Remove(path)
		defer ready.Close()
		env = append(env, "NOTIFY_SOCKET="+path)
	}
	p := &process{testNode: n, log: &log{}, done: make(chan struct{})}
	p.cmd = command(n.t.Context(), "-config", n.config)
	p.cmd.Env = append(p.cmd.Env, env...)
	p.cmd.Stdout, p.cmd.Stderr = p.log, p.log
	if err := p.cmd.Start(); err != nil {
		n.t.Fatal(err)
	}
	go func() {
		p.cmd.Wait()
		close(p.done)
	}()
	n.t.Cleanup(func() {
		p.cmd.Process.Kill()
		<-p.done
		checkRaces(n.t, p.log.String())
		if n.t.Failed() {
			n.t.Logf("log of the node:\n%s", p.log)
		}
	})
	if ready != nil {
		message := make([]byte, 100)
		ready.SetReadDeadline(time.Now().Add(20 * time.Second))
		length, err := ready.Read(message)
		if err != nil || string(message[:length]) != "READY=1" {
			n.t.Fatalf("notification %q, %v", message[:length], err)
		}
	}
	return p
}

// await returns the first line that contains text and was not returned before.
func (p *process) await(t *testing.T, text string) string {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		all := p.log.String()
		if i := strings.Index(all[p.seen:], text); i >= 0 {
			start := strings.LastIndexByte(all[:p.seen+i], '\n') + 1
			if length := strings.IndexByte(all[start:], '\n'); length >= 0 {
				p.seen = start + length + 1
				return all[start:p.seen]
			}
		}
	}
	t.Fatalf("no line with %q in the log", text)
	return ""
}

func (p *process) signal(t *testing.T, s syscall.Signal) {
	t.Helper()
	if err := p.cmd.Process.Signal(s); err != nil {
		t.Fatal(err)
	}
}

func (p *process) stop(t *testing.T, s syscall.Signal) {
	t.Helper()
	p.signal(t, s)
	select {
	case <-p.done:
	case <-time.After(20 * time.Second):
		t.Fatal("the node does not stop")
	}
	if code := p.cmd.ProcessState.ExitCode(); code != 0 {
		t.Errorf("exit code %d after a signal", code)
	}
	p.await(t, "msg=Goodbye")
	if _, err := os.Lstat(p.socket); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the control socket was not removed: %v", err)
	}
}

// status returns the first lines of bok-status, which describe the keys and addresses.
func (p *process) status(t *testing.T) []string {
	t.Helper()
	stdout, stderr, code := bok(t, "ctl", "-config", p.config, "bok-status")
	if code != 0 || stderr != "" {
		t.Fatalf("bok-status: exit code %d, stderr %q", code, stderr)
	}
	return strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
}

func TestNode(t *testing.T) {
	n := newTestNode(t)
	texts, prints := n.writeKeys(1)
	good := n.section("") + n.base("port: 0", n.ownSocket())
	n.write("config.yml", good)

	p := n.start()
	p.await(t, `msg="Disguise is active" subsystem=bok keys=[`+prints[0]+`] publicAddrs=[]`)
	p.await(t, "path="+n.socket)

	t.Run("status as text", func(t *testing.T) {
		lines := p.status(t)
		counters := []string{
			"bok.drop.destination", "bok.drop.foreign", "bok.drop.replayed", "bok.drop.time", "bok.nonces",
			"bok.recv_error.held", "bok.rx.decoys", "bok.rx.opened", "bok.rx.unmasked",
			"bok.tx.decoys", "bok.tx.masked", "bok.tx.sealed",
		}
		want := []string{`version: unknown \(nebula \d+\.\d+\.\d+\)`, "key: " + prints[0] + " sending, received 0", "public_addr: none"}
		for _, name := range counters {
			want = append(want, regexp.QuoteMeta(name)+": 0")
		}
		if len(lines) != len(want) {
			t.Fatalf("%d lines, want %d: %q", len(lines), len(want), lines)
		}
		for i := range want {
			if !regexp.MustCompile("^" + want[i] + "$").MatchString(lines[i]) {
				t.Errorf("line %q, want %q", lines[i], want[i])
			}
		}
	})

	t.Run("status as JSON", func(t *testing.T) {
		stdout, stderr, code := bok(t, "-config", n.config, "ctl", "bok-status", "-json", "ignored")
		if code != 0 || stderr != "" {
			t.Fatalf("exit code %d, stderr %q", code, stderr)
		}
		var s map[string]json.RawMessage
		if err := json.Unmarshal([]byte(stdout), &s); err != nil {
			t.Fatal(err)
		}
		if names := slices.Sorted(maps.Keys(s)); !slices.Equal(names, []string{"counters", "keys", "public_addrs", "version"}) {
			t.Errorf("fields %q", names)
		}
		if got := string(s["keys"]); got != `[{"fingerprint":"`+prints[0]+`","sending":true,"received":0}]` {
			t.Errorf("keys: %s", got)
		}
		if got := string(s["public_addrs"]); got != "[]" {
			t.Errorf("public_addrs: %s", got)
		}
	})

	t.Run("other commands", func(t *testing.T) {
		stdout, _, code := bok(t, "ctl", "-socket", n.socket)
		if code != 0 || !strings.Contains(stdout, "bok-status - ") {
			t.Errorf("exit code %d, output %q", code, stdout)
		}
		stdout, _, code = bok(t, "ctl", "-socket", n.socket, "bok-status", "-h")
		if code != 0 || !strings.HasPrefix(stdout, "bok-status - ") {
			t.Errorf("exit code %d, output %q", code, stdout)
		}
		// A refusal is printed without a prefix, or as JSON on stdout.
		stdout, stderr, code := bok(t, "ctl", "-socket", n.socket, "nothing")
		if code != 1 || stdout != "" || stderr == "" || strings.HasPrefix(stderr, "bok: ") {
			t.Errorf("exit code %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		stdout, stderr, code = bok(t, "ctl", "-socket", n.socket, "print-tunnel", "-json")
		if code != 1 || !strings.Contains(stdout, `"ok":false`) || stderr != "" {
			t.Errorf("exit code %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		_, stderr, code = bok(t, "ctl", "-socket", n.socket, "bok-status", "-other")
		if code != 1 || !strings.HasPrefix(stderr, "bok: bok-status: ") {
			t.Errorf("exit code %d, stderr %q", code, stderr)
		}
	})

	reload := func(t *testing.T) (output string, code int) {
		t.Helper()
		stdout, stderr, code := bok(t, "ctl", "-socket", n.socket, "reload")
		return stdout + stderr, code
	}

	t.Run("reload with new keys", func(t *testing.T) {
		var more []string
		more, prints = n.writeKeys(2)
		texts = append(texts, more...)
		n.write("config.yml", n.section(", public_addrs: ['203.0.113.10:23817']")+
			n.base("port: 0, send_recv_error: never", n.ownSocket()))
		if output, code := reload(t); code != 0 {
			t.Errorf("exit code %d: %s", code, output)
		}
		p.await(t, `msg="Disguise settings reloaded" subsystem=bok keys="[`+strings.Join(prints, " ")+
			`]" publicAddrs=[203.0.113.10:23817]`)
		p.await(t, "listen.send_recv_error is not")
		want := []string{
			"key: " + prints[0] + " sending, received 0",
			"key: " + prints[1] + " receiving, received 0",
			"public_addr: 203.0.113.10:23817, not globally routable",
		}
		if got := p.status(t)[1:4]; !slices.Equal(got, want) {
			t.Errorf("status %q, want %q", got, want)
		}
	})
	before := p.status(t)[:4]

	const refused = `level=ERROR msg="The bok section cannot be used, the previous settings stay active" subsystem=bok error=`
	for name, c := range map[string]struct{ config, log string }{
		"empty file":      {"", refused + `"no bok section in `},
		"section removed": {n.base("port: 0", n.ownSocket()), refused + `"no bok section in `},
		"section broken":  {strings.Replace(good, "key_file", "key-file", 1), refused},
		"key in the text": {strings.Replace(good, n.keys, "[], "+texts[0]+": 1, "+texts[0]+": 2", 1),
			`msg="Error occurred while reloading config"`},
		"no key file": {strings.Replace(good, n.keys, n.keys+"x", 1), refused + `"key file `},
		"YAML error":  {"bok: [", `msg="Config reload failed, the new config did not load`},
	} {
		t.Run("reload with "+name, func(t *testing.T) {
			if c.config == "" && os.Getuid() == 0 {
				t.Skip("root would move to the default socket, which an empty file means")
			}
			n.write("config.yml", c.config)
			output, code := reload(t)
			if code != 1 || output == "" {
				t.Errorf("exit code %d, output %q", code, output)
			}
			if strings.Contains(output, texts[0]) {
				t.Error("the output of the reload contains a key")
			}
			p.await(t, c.log)

			// The other way to reload, and proof that the node still runs.
			p.signal(t, syscall.SIGHUP)
			p.await(t, "Caught HUP")
			p.await(t, c.log)

			// The configuration names the socket only if it is valid.
			n.write("config.yml", good)
			if got := p.status(t)[:4]; !slices.Equal(got, before) {
				t.Errorf("status %q, want %q", got, before)
			}
		})
	}

	t.Run("reload with a device", func(t *testing.T) {
		if err := os.Remove(n.config); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(os.DevNull, n.config); err != nil {
			t.Fatal(err)
		}
		if _, code := reload(t); code != 1 {
			t.Errorf("exit code %d", code)
		}
		p.await(t, refused+`"`+n.config+": not a regular file or directory")
		if err := os.Remove(n.config); err != nil {
			t.Fatal(err)
		}
		n.write("config.yml", good)
	})

	t.Run("reload after the errors", func(t *testing.T) {
		if output, code := reload(t); code != 0 {
			t.Errorf("exit code %d: %s", code, output)
		}
		if got := p.status(t)[3]; got != "public_addr: none" {
			t.Errorf("status %q", got)
		}
	})

	p.stop(t, syscall.SIGTERM)
	for _, text := range texts {
		if strings.Contains(p.log.String(), strings.TrimPrefix(text, "bok1:")) {
			t.Error("the log contains a key")
		}
	}
	_, stderr, code := bok(t, "ctl", "-config", n.config, "help")
	if code != 1 || !strings.HasPrefix(stderr, "bok: could not reach the control socket at "+n.socket) {
		t.Errorf("after the end: exit code %d, stderr %q", code, stderr)
	}
}

// TestSocket checks that Bok receives from the UDP socket, and that an address without a
// port follows the socket, also if listen.port was changed in the configuration since.
func TestSocket(t *testing.T) {
	// A port that was free a moment ago.
	probe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(probe.LocalAddr().String())
	probe.Close()

	n := newTestNode(t)
	n.writeKeys(1)
	n.write("config.yml", n.section(", public_addrs: [203.0.113.10]")+n.base("port: "+port, n.ownSocket()))
	p := n.start()
	const field = "publicAddrs=[203.0.113.10:"
	p.await(t, field+port+"]")
	p.await(t, "path="+n.socket)

	n.write("config.yml", n.section(", public_addrs: [203.0.113.10]")+n.base("port: 1", n.ownSocket()))
	p.signal(t, syscall.SIGHUP)
	p.await(t, field+port+"]")
	p.await(t, "requires a restart")
	if got := p.status(t)[2]; got != "public_addr: 203.0.113.10:"+port+", not globally routable" {
		t.Errorf("status %q", got)
	}

	// Foreign datagrams are counted, so Bok sits between Nebula and the socket.
	conn, err := net.Dial("udp4", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(20 * time.Second); !slices.Contains(p.status(t), "bok.drop.foreign: 1"); {
		if time.Now().After(deadline) {
			t.Fatal("the datagram was not counted")
		}
	}

	// Another node cannot use the same port.
	other := newTestNode(t)
	other.writeKeys(1)
	other.write("config.yml", other.section("")+other.base("port: "+port, other.ownSocket()))
	stdout, stderr, code := bok(t, "-config", other.config)
	if code != 1 || stderr != "" || !strings.Contains(stdout, `msg="Failed to open udp listener"`) {
		t.Errorf("exit code %d, stderr %q\n%s", code, stderr, stdout)
	}
	p.stop(t, syscall.SIGINT)
}

func TestControlSocketOfNode(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root would create the default socket on this computer")
	}
	n := newTestNode(t)
	n.writeKeys(1)
	configure := func(localAPI string) {
		t.Helper()
		n.write("config.yml", n.section("")+n.base("port: 0", localAPI))
	}
	// The node fails to create the default socket. The log names the path.
	for _, localAPI := range []string{"", "{}", "{control: }", "{control: {socket: }}", "{control: {socket: ''}}"} {
		t.Run(localAPI, func(t *testing.T) {
			configure(localAPI)
			p := n.start()
			p.await(t, defaultSocketPath)
			p.signal(t, syscall.SIGHUP)
			p.await(t, "Caught HUP")
			p.await(t, `msg="Config reload complete"`)
			p.stop(t, syscall.SIGTERM)
			if strings.Contains(p.log.String(), "nebula/ctl.sock") {
				t.Error("the node used Nebula's socket")
			}
		})
	}

	configure(n.ownSocket())
	p := n.start()
	p.await(t, "path="+n.socket)
	configure("{}")
	p.signal(t, syscall.SIGHUP)
	p.await(t, defaultSocketPath)
	p.stop(t, syscall.SIGTERM)
}

// TestStopAfterReady: a signal directly after the notification must not end the process
// before it has cleaned up.
func TestStopAfterReady(t *testing.T) {
	n := newTestNode(t)
	n.writeKeys(1)
	n.write("config.yml", n.section("")+n.base("port: 0", n.ownSocket()))
	for s, name := range map[syscall.Signal]string{syscall.SIGTERM: "terminated", syscall.SIGINT: "interrupt"} {
		for range 5 {
			p := n.start()
			p.stop(t, s)
			if !strings.Contains(p.log.String(), `level=INFO msg="Caught signal, shutting down" signal=`+name+"\n") {
				t.Errorf("no line about the signal %s", name)
			}
		}
	}
}

func TestAwaitStopped(t *testing.T) {
	states := []nebula.RunState{nebula.StateStarted, nebula.StateStopping, nebula.StateStopping, nebula.StateStopped}
	calls := 0
	awaitStopped(func() nebula.RunState {
		calls++
		return states[calls-1]
	})
	if calls != len(states) {
		t.Errorf("returned after %d calls", calls)
	}
}

func TestAwaitEnd(t *testing.T) {
	failure := errors.New("read failed")
	open, closed := make(chan struct{}), make(chan struct{})
	close(closed)
	forever := func() error { select {} }
	later := func() error {
		time.Sleep(50 * time.Millisecond)
		return failure
	}
	for name, c := range map[string]struct {
		wait    func() error
		stopped chan struct{}
		want    error
	}{
		"ends by itself":          {later, open, failure},
		"ends after the signal":   {later, closed, failure},
		"a reader is left behind": {forever, closed, nil},
	} {
		if err := awaitEnd(c.wait, c.stopped); err != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestFinish uses a context that is never cancelled, so only finish removes the socket.
func TestFinish(t *testing.T) {
	n := newTestNode(t)
	for code, end := range map[int]error{0: nil, 2: errors.New("read failed")} {
		l := slog.New(slog.DiscardHandler)
		c := config.NewC(l)
		if err := c.LoadString("local_api: " + n.ownSocket()); err != nil {
			t.Fatal(err)
		}
		local := localapi.Wire(t.Context(), l, c, commands.New(), http.NotFoundHandler())
		finished := false
		got := finish(l, func() error {
			if _, err := os.Lstat(n.socket); err != nil {
				t.Error("the control socket is missing:", err)
			}
			return end
		}, local, func() { finished = true })
		if !finished {
			t.Error("the names are not stored")
		}
		if got != code {
			t.Errorf("error %v: exit code %d, want %d", end, got, code)
		}
		if _, err := os.Lstat(n.socket); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the control socket was not removed: %v", err)
		}
	}
}

// TestStatsPathReload uses a path with which Nebula would panic.
func TestStatsPathReload(t *testing.T) {
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := probe.Addr().String()
	probe.Close()

	n := newTestNode(t)
	n.writeKeys(1)
	base := n.section("") + n.base("port: 0", n.ownSocket())
	stats := func(path string) string {
		return base + "stats: {type: prometheus, listen: '" + address + "', path: " + path + ", interval: 1h}\n"
	}
	n.write("config.yml", base)
	p := n.start()
	reload := func(want int) {
		t.Helper()
		if stdout, stderr, code := bok(t, "ctl", "-socket", n.socket, "reload"); code != want {
			t.Errorf("reload: exit code %d, want %d: %s%s", code, want, stdout, stderr)
		}
	}
	served := func(want int) {
		t.Helper()
		var got string
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			response, err := http.Get("http://" + address + "/metrics")
			if err != nil {
				got = err.Error()
				continue
			}
			response.Body.Close()
			if response.StatusCode == want {
				return
			}
			got = response.Status
		}
		t.Fatalf("statistics: %s, want %d", got, want)
	}
	const refused = `level=ERROR msg="stats.path is not a valid path, the previous value stays active" subsystem=bok`

	// Without a previous path, the statistics stay off.
	n.write("config.yml", stats("metrics"))
	reload(1)
	p.await(t, refused)
	p.await(t, `msg="Failed to reload stats from config"`)
	p.status(t)

	n.write("config.yml", stats("/metrics"))
	reload(0)
	served(http.StatusOK)

	// Twice, because the second reload must not take the invalid value as the previous one.
	n.write("config.yml", stats("metrics"))
	for range 2 {
		reload(1)
		p.await(t, refused)
		served(http.StatusOK)
	}

	// The check does not depend on the bok section.
	n.write("config.yml", strings.Replace(stats("metrics"), "key_file", "other", 1))
	reload(1)
	p.await(t, refused)
	served(http.StatusOK)

	// Nebula got the previous path and has nothing to complain about.
	if count := strings.Count(p.log.String(), "Failed to reload stats"); count != 1 {
		t.Errorf("%d errors of Nebula about the statistics, want 1", count)
	}

	n.write("config.yml", stats("/other"))
	reload(0)
	served(http.StatusNotFound)
	p.stop(t, syscall.SIGTERM)
}

// TestControlCharacters sends text that would control the terminal of the administrator.
func TestControlCharacters(t *testing.T) {
	const attack = "\x1b]0;owned\x07\u009b2J\r"
	n := newTestNode(t)
	l := slog.New(slog.DiscardHandler)
	c := config.NewC(l)
	if err := c.LoadString("local_api: " + n.ownSocket()); err != nil {
		t.Fatal(err)
	}
	registry := commands.New()
	registry.Register(&commands.Command{
		Name:             "attack",
		ShortDescription: attack,
		Run: func(_ any, args []string) (commands.Result, error) {
			if len(args) > 0 {
				return commands.Failed("%s", attack), nil
			}
			return commands.Value(attack), nil
		},
		Text: commands.Typed(func(s string, w io.Writer) error {
			_, err := io.WriteString(w, s+"\n")
			return err
		}),
	})
	local := localapi.Wire(t.Context(), l, c, registry, http.NotFoundHandler())
	defer local.Stop()

	for args, code := range map[string]int{
		"attack": 0, "attack -json": 0, "attack fail": 1, "attack fail -json": 1, "attack -h": 0, "help": 0,
	} {
		stdout, stderr, got := bok(t, append([]string{"ctl", "-socket", n.socket}, strings.Fields(args)...)...)
		if got != code || !strings.Contains(stdout+stderr, "]0;owned") {
			t.Errorf("%s: exit code %d, stdout %q, stderr %q", args, got, stdout, stderr)
		}
		if strings.ContainsAny(stdout+stderr, "\x1b\x07\u009b\r") {
			t.Errorf("%s: control characters in %q", args, stdout+stderr)
		}
	}
}

func TestPipeAsConfig(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skip("cannot create a named pipe:", err)
	}
	for _, args := range [][]string{{"-config", pipe}, {"-test", "-config", pipe}, {"ctl", "-config", pipe, "help"}} {
		stdout, stderr, code := bok(t, args...)
		if code != 1 || stdout != "" || stderr != "bok: "+pipe+": not a regular file or directory\n" {
			t.Errorf("exit code %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	}
}

// TestRefusedValueReload uses SIGHUP, because "bok ctl reload" survives a panic in Nebula.
func TestRefusedValueReload(t *testing.T) {
	n := newTestNode(t)
	n.writeKeys(1)
	base := n.section("") + n.base("port: 0", n.ownSocket())
	n.write("config.yml", base)
	p := n.start()
	n.write("config.yml", base+"lighthouse: {interval: -1}\n")
	p.signal(t, syscall.SIGHUP)
	p.await(t, `level=ERROR msg="An option would stop the node, its previous value stays active" subsystem=bok `+
		`error="lighthouse.interval: must be between 0 and 9223372036"`)
	p.await(t, `msg="Disguise settings reloaded"`)
	p.await(t, `msg="Config reload completed with errors, review the logs"`)
	p.status(t)
	p.stop(t, syscall.SIGTERM)
}

func TestLoggingReload(t *testing.T) {
	n := newTestNode(t)
	n.writeKeys(1)
	good := n.section("") + n.base("port: 0", n.ownSocket())
	n.write("config.yml", good)
	p := n.start()

	n.write("config.yml", good+"logging: {level: other}\n")
	if _, _, code := bok(t, "ctl", "-socket", n.socket, "reload"); code != 1 {
		t.Errorf("exit code %d", code)
	}
	p.await(t, `level=ERROR msg="Failed to reconfigure logger on reload"`)

	// The callback for logging runs before the one of Bok.
	n.write("config.yml", good+"logging: {format: json}\n")
	if _, _, code := bok(t, "ctl", "-socket", n.socket, "reload"); code != 0 {
		t.Errorf("exit code %d", code)
	}
	p.await(t, `"msg":"Disguise settings reloaded"`)

	n.write("config.yml", good)
	p.signal(t, syscall.SIGHUP)
	p.await(t, `msg="Config reload complete"`)
	p.stop(t, syscall.SIGTERM)
}

func TestNotifyError(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only Linux has systemd")
	}
	n := newTestNode(t)
	n.writeKeys(1)
	n.write("config.yml", n.section("")+n.base("port: 0", n.ownSocket()))
	p := n.start("NOTIFY_SOCKET=" + filepath.Join(n.dir, "missing"))
	p.await(t, `level=ERROR msg="Failed to notify systemd"`)
	p.status(t)
	p.stop(t, syscall.SIGTERM)
}
