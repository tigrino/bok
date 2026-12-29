//go:build linux

package libbok

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestInvalidTunDescriptor: there is nothing to close.
func TestInvalidTunDescriptor(t *testing.T) {
	n := newTestNode(t, hooks{})
	for _, fd := range []int{-1, 999} {
		if got := n.Start(n.config, n.key, n.id.pki(), fd, int(n.log.Fd())); got != "tun descriptor: bad file descriptor" {
			t.Errorf("start: %q", got)
		}
	}
	// This error comes first.
	if got := n.Start("", "", "", -1, 999); got != "tun descriptor: bad file descriptor" {
		t.Errorf("start: %q", got)
	}
	if !strings.Contains(n.logText(), "tun descriptor: bad file descriptor") {
		t.Error("the error is not in the log")
	}
}

// TestUnsuitableTunDescriptor: a valid descriptor of the wrong kind belongs to the library
// as well.
func TestUnsuitableTunDescriptor(t *testing.T) {
	n := newTestNode(t, hooks{})
	low, err := unix.Open("/", unix.O_PATH|unix.O_CLOEXEC, 0)
	must(t, err)
	defer unix.Close(low)
	const fd = 299
	must(t, unix.Dup3(low, fd, unix.O_CLOEXEC))
	if got := n.Start(n.config, n.key, n.id.pki(), fd, -1); got != "tun descriptor: bad file descriptor" {
		t.Errorf("start: %q", got)
	}
	occupy(t, fd)()
}

// TestDescriptorAfterFailure covers a failure at each stage of the start.
func TestDescriptorAfterFailure(t *testing.T) {
	fail := func() error { return errors.New("failed") }
	busy := func(n *testNode) {
		s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		must(t, err)
		t.Cleanup(func() { unix.Close(s) })
		must(t, unix.Bind(s, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}))
		a, err := unix.Getsockname(s)
		must(t, err)
		n.config = with("listen", toJSON(map[string]any{"host": "127.0.0.1", "port": a.(*unix.SockaddrInet4).Port}))
	}
	for name, test := range map[string]struct {
		h       hooks
		prepare func(n *testNode)
	}{
		"argument":      {hooks{}, func(n *testNode) { n.id.ca = "x" }},
		"configuration": {hooks{}, func(n *testNode) { n.config = "bok: 1" }},
		"keys":          {hooks{}, func(n *testNode) { n.key = "x" }},
		"routes":        {hooks{}, func(n *testNode) { n.config = with("tun", "{routes: 1}") }},
		"before device": {hooks{}, func(n *testNode) { n.config = with("cipher", "x") }},
		"device":        {hooks{create: fail}, func(*testNode) {}},
		"port in use":   {hooks{}, busy},
		"after device":  {hooks{}, func(n *testNode) { n.config = with("lighthouse", "{hosts: [192.0.2.1]}") }},
		"activation":    {hooks{activate: fail}, func(*testNode) {}},
		"device panics": {hooks{activate: func() error { panic("x") }}, func(*testNode) {}},
		"closing fails": {hooks{close: fail}, func(n *testNode) { n.config = with("lighthouse", "{hosts: [192.0.2.1]}") }},
	} {
		t.Run(name, func(t *testing.T) {
			n := newTestNode(t, test.h)
			test.prepare(n)
			if got := n.start(); got == "" {
				t.Fatal("the node has started")
			}
			verify := occupy(t, n.fd)
			n.Stop()
			n.Wait()
			verify()
			if !strings.Contains(n.logText(), `msg="Failed to start"`) {
				t.Errorf("the error is not in the log: %s", n.logText())
			}
		})
	}
}
