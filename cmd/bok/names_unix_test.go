//go:build unix

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestNames(t *testing.T) {
	n := newTestNode(t)
	n.writeKeys(1)
	state := filepath.Join(n.dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	ask := func(want string, args ...string) {
		t.Helper()
		stdout, stderr, code := bok(t, append([]string{"ctl", "-socket", n.socket, "bok-names"}, args...)...)
		if code != 0 || stderr != "" || !regexp.MustCompile("^"+want+"$").MatchString(stdout) {
			t.Errorf("exit code %d, stderr %q, stdout\n%s\nwant %s", code, stderr, stdout, want)
		}
	}
	conn := must[net.PacketConn](t)(net.ListenPacket("udp4", "127.0.0.1:0"))
	port := conn.LocalAddr().(*net.UDPAddr).Port
	conn.Close()
	config := func(names string) string {
		return n.section(", public_addrs: [203.0.113.10]") + n.base(fmt.Sprintf("port: %d", port), n.ownSocket()) + "lighthouse: {am_lighthouse: true}\nbok_names: " + names + "\n"
	}
	reload := func(names string, wanted int) {
		t.Helper()
		n.write("config.yml", config(names))
		if stdout, stderr, code := bok(t, "ctl", "-socket", n.socket, "reload"); code != wanted {
			t.Errorf("exit code %d: %s%s", code, stdout, stderr)
		}
	}
	const until = `  until \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\n`

	n.write("config.yml", config("{hosts: {printer: 192.0.2.10}}"))
	p := n.start("STATE_DIRECTORY=" + state + ":/nonexistent")
	p.await(t, `msg="Names are handed out" subsystem=bok hosts=1 file=`+state+"/names")
	p.await(t, "path="+n.socket)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(state, "names")); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
	ask(`list: 1 certificates, \d+ bytes, stored in ` + regexp.QuoteMeta(state) + `/names\nprinter\.bok  192\.0\.2\.10  fixed\nnode\.bok  10\.20\.30\.1` + until)
	ask(`{"hosts":\[{"names":\["printer.bok"\],"certificate":null,.*,"connected":null},{"names":\["node.bok"\],"certificate":"node",.*,"connected":true}\]}\n`, "-json")

	reload("{zone: lab}", 0)
	p.await(t, "bok_names.zone: names in lab are never looked up on the Internet")
	ask(`list: .*\nnode\.lab  .*\n`)
	reload("{zone: local}", 1)
	p.await(t, `level=ERROR msg="The bok_names section cannot be used, the previous settings stay active" subsystem=bok error="`+n.config+`:10: bok_names.zone: reserved"`)
	ask(`list: .*\nnode\.lab  .*\n`)
	reload("{enabled: false}", 0)
	ask(`names: switched off\n`)
	ask(`{"hosts":\[\]}\n`, "-json")
	p.stop(t, syscall.SIGTERM)
	if content := string(must[[]byte](t)(os.ReadFile(filepath.Join(state, "names")))); !strings.HasPrefix(content, "boknames1\n") {
		t.Errorf("content %q", content)
	}

	// Without a directory, and on a node that is no lighthouse.
	n.write("config.yml", config("{}"))
	p = n.start("STATE_DIRECTORY=relative")
	p.await(t, `msg="Names are handed out" subsystem=bok hosts=1 file=""`)
	p.await(t, "path="+n.socket)
	ask(`list: 1 certificates, \d+ bytes, not stored\nnode\.bok  .*\n`)
	p.stop(t, syscall.SIGTERM)
	n.write("config.yml", n.section("")+n.base("port: 0", n.ownSocket()))
	p = n.start("STATE_DIRECTORY=" + state)
	p.await(t, "path="+n.socket)
	ask(`names: this node is no lighthouse\n`)
	p.stop(t, syscall.SIGTERM)
}

func TestStateDirectory(t *testing.T) {
	for value, want := range map[string]string{"": "", "/var/lib/bok": "/var/lib/bok", "/a:/b": "/a", "relative": "", "relative:/b": "", ":/b": ""} {
		t.Setenv("STATE_DIRECTORY", value)
		if got := stateDirectory(); got != want {
			t.Errorf("%q: %q", value, got)
		}
	}
}
