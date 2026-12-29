package transport

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/ratelimit"

	"github.com/tigrino/bok/internal/codec"
)

func TestLogLines(t *testing.T) {
	key := testKey(t, 0)
	e := newEnv(t, testSettings([]*codec.Key{key}, ownRoutable))
	stamped := func(ts int64) []byte {
		return e.seal(key, codec.Envelope{
			Kind: codec.KindPacket, Time: uint32(ts), Dest: codec.DestHash(ownRoutable), Packet: testPacket(),
		}, 0)
	}
	copied := e.sealPacket(key, testPacket(), ownRoutable)
	secret := testSecret(0)
	secretParts := []string{
		"bok1:",
		codec.EncodeKey(secret)[5:13],
		hex.EncodeToString(secret[:4]),
		hex.EncodeToString(copied[:8]),
		base64.StdEncoding.EncodeToString(copied[:6]),
		hex.EncodeToString(testPacket()[16:24]),
	}
	e.socket.receive(peer, bytes.Clone(copied))

	for _, c := range []struct {
		level, message, fields string
		cause                  func()
	}{
		{"DEBUG", "Dropped a packet that is not from this network", "udpAddr=198.51.100.7:4000 size=77",
			func() { e.socket.receive(peer, make([]byte, 77)) }},
		{"WARN", "Dropped a packet with a wrong time, check the clocks of both nodes", "udpAddr=198.51.100.7:4000 seconds=-150",
			func() { e.socket.receive(peer, stamped(e.clock.Now().Unix()-150)) }},
		{"WARN", "Dropped a packet sent to an address that is not in bok.public_addrs", "udpAddr=198.51.100.7:4000",
			func() { e.socket.receive(peer, e.sealPacket(key, testPacket(), ownPrivate)) }},
		{"INFO", "Dropped a repeated packet", "udpAddr=198.51.100.7:4000",
			func() { e.socket.receive(peer, bytes.Clone(copied)) }},
		{"DEBUG", "Held back a recv_error", "udpAddr=198.51.100.7:4000",
			func() { e.conn.WriteTo(recvError(1), peer) }},
		{"WARN", "The local clock was changed or the system was suspended", "seconds=-7",
			func() {
				e.clock.step(-7 * time.Second)
				e.socket.receive(peer, e.sealPacket(key, testPacket(), ownRoutable))
				e.clock.step(7 * time.Second)
			}},
		{"INFO", "Dropped a packet from before the start of this node", "udpAddr=198.51.100.7:4000",
			func() {
				e.tr.guard.startUptime = e.clock.Uptime()
				e.socket.receive(peer, stamped(e.clock.Now().Unix()))
				e.tr.guard.startUptime -= time.Hour
			}},
	} {
		for range 3 {
			c.cause()
		}
		lines := e.log.lines(c.message)
		if len(lines) != 1 {
			t.Errorf("%d lines %q", len(lines), c.message)
			continue
		}
		want := "level=" + c.level + ` msg="` + c.message + `" subsystem=bok ` + c.fields + "\n"
		if !strings.HasSuffix(lines[0], want) {
			t.Errorf("got  %swant %s", lines[0], want)
		}
	}

	// Filling the cache takes a million packets, so only its count is raised here.
	e.tr.guard.nonces.count += nonceMax
	oldest := len(e.tr.guard.nonces.groups[0].nonces)
	e.socket.receive(peer, e.sealPacket(key, testPacket(), ownRoutable))
	if lines := e.log.lines("Replay cache is full, dropped the oldest entries"); len(lines) != 1 ||
		!strings.Contains(lines[0], "level=WARN") || !strings.HasSuffix(lines[0], fmt.Sprintf("dropped=%d\n", oldest)) {
		t.Errorf("lines %q", lines)
	}
	for _, part := range secretParts {
		if strings.Contains(e.log.String(), part) {
			t.Errorf("the log contains %q", part)
		}
	}
}

func TestSuppressedLines(t *testing.T) {
	d, _, _, log := newDeps(slog.LevelDebug)
	m := newMessages(d.Log)
	var err error
	if m.foreignLimit, err = ratelimit.New(1, 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	m.foreign(peer, 1)
	m.foreign(peer, 2)
	m.foreign(peer, 3)
	time.Sleep(60 * time.Millisecond)
	m.foreign(peer, 4)
	lines := log.lines("Dropped a packet that is not from this network")
	if len(lines) != 2 || !strings.Contains(lines[1], "suppressed=2") || !strings.Contains(lines[1], "size=4") {
		t.Errorf("lines %q", lines)
	}
}

// Lines that the level hides must not use up the limit of a later debug session.
func TestHiddenLinesDoNotCount(t *testing.T) {
	d, _, _, log := newDeps(slog.LevelInfo)
	m := newMessages(d.Log)
	m.foreign(peer, 1)
	if _, ok := m.foreignLimit.Allow(); !ok || log.String() != "" {
		t.Error("a hidden line used up the limit or was written")
	}
}

func TestExtremeClockStep(t *testing.T) {
	d, _, _, log := newDeps(slog.LevelInfo)
	newMessages(d.Log).clockStep(math.MaxInt64)
	if !strings.Contains(log.String(), "seconds=9223372036") {
		t.Errorf("log %s", log)
	}
}
