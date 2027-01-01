//go:build linux && !android

package node

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/config"
	"golang.org/x/sys/unix"

	"github.com/tigrino/bok/internal/transport"
)

// netlinkMessage builds a message about an address. The attributes have a type and a value each.
func netlinkMessage(kind uint16, attributes ...[]byte) []byte {
	body := make([]byte, unix.SizeofIfAddrmsg)
	for _, a := range attributes {
		body = binary.NativeEndian.AppendUint16(body, uint16(4+len(a)-1))
		body = binary.NativeEndian.AppendUint16(body, uint16(a[0]))
		body = append(body, a[1:]...)
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
	}
	m := binary.NativeEndian.AppendUint32(nil, uint32(unix.SizeofNlMsghdr+len(body)))
	m = binary.NativeEndian.AppendUint16(m, kind)
	return append(append(m, make([]byte, 10)...), body...)
}

func TestRemovedAddrs(t *testing.T) {
	four := []byte{unix.IFA_LOCAL, 192, 168, 77, 70}
	six := append([]byte{unix.IFA_ADDRESS}, netip.MustParseAddr("2001:db8::7").AsSlice()...)
	label := []byte("\x03eth0\x00")
	both := slices.Concat(netlinkMessage(unix.RTM_DELADDR, label, four), netlinkMessage(unix.RTM_NEWADDR, four), netlinkMessage(unix.RTM_DELADDR, six))
	want := []netip.Addr{netip.MustParseAddr("192.168.77.70"), netip.MustParseAddr("2001:db8::7")}
	if got := removedAddrs(both); !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}
	for name, data := range map[string][]byte{
		"new address": netlinkMessage(unix.RTM_NEWADDR, four),
		"route":       netlinkMessage(unix.RTM_DELROUTE, four),
		"odd length":  netlinkMessage(unix.RTM_DELADDR, []byte{unix.IFA_LOCAL, 1, 2, 3}),
		"empty":       nil,
	} {
		if got := removedAddrs(data); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
	for n := range both {
		removedAddrs(both[:n]) // must not panic
		changed := slices.Clone(both)
		changed[n] ^= 0xff
		removedAddrs(changed)
	}
}

func TestSourceFor(t *testing.T) {
	local := netip.MustParseAddr("127.0.0.1")
	for _, mark := range []int{0, 7} { // without rights, the mark has no effect
		if got := sourceFor(local, mark); got != local {
			t.Errorf("mark %d: %v", mark, got)
		}
	}
	if got := sourceFor(netip.MustParseAddr("255.255.255.255"), 0); got.IsValid() {
		t.Errorf("a way that cannot be used: %v", got)
	}
}

func TestNetlinkEnds(t *testing.T) {
	events, err := openNetworkEvents()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		var err error
		for err == nil || err == errMissedEvents {
			_, err = events.next()
		}
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	events.close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("close does not end a read")
	}
}

// TestNetworkWatcherWired: who watches, and the option in a reload.
func TestNetworkWatcherWired(t *testing.T) {
	f := newFixture(t, "")
	isOn := false
	load := f.options.Load
	f.options.Load = func(c *config.C) (*transport.Settings, error) {
		s, err := load(c)
		changed := *s
		changed.WatchNetwork = isOn
		return &changed, err
	}
	n := f.start()
	watches := func() bool {
		n.watcher.mu.Lock()
		defer n.watcher.mu.Unlock()
		return n.watcher.cancel != nil
	}
	if watches() {
		t.Error("it watches although it is switched off")
	}
	for _, isOn = range []bool{true, false, true} {
		if f.options.Config.ReloadConfigString(f.config("")).Failed {
			t.Fatal("reload failed")
		}
		if watches() != isOn {
			t.Errorf("after a reload with %v", isOn)
		}
	}

	// It waits for the others, which know its address.
	lighthouse := newFixture(t, fmt.Sprintf("lighthouse: {am_lighthouse: true}\nlisten: {host: 127.0.0.1, port: %d}", freePort(t)))
	if n := lighthouse.start(); n.watcher != nil {
		t.Error("a lighthouse watches")
	}
	if log := f.log.take(); strings.Contains(log, "not noticed") {
		t.Error(log)
	}
}
