package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// TestFatalError makes the UDP socket of a node fail, from outside and without privileges.
// The test takes a copy of the socket and switches it to non-blocking mode, which applies
// to the node as well. Its next read returns an error that Nebula does not expect.
func TestFatalError(t *testing.T) {
	n := newTestNode(t)
	n.writeKeys(1)
	n.write("config.yml", n.section("")+n.base("port: 0", n.ownSocket()))
	p := n.start()
	// With tun.disabled, Nebula v1.12.0 hangs if it stops before the reader of the tun
	// device has started. The round trip gives the reader time.
	p.status(t)

	socket, address := p.takeSocket(t)
	defer syscall.Close(socket)
	if err := syscall.SetNonblock(socket, true); err != nil {
		t.Fatal(err)
	}
	// Ends the read that is still blocking.
	conn, err := net.Dial("udp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}

	select {
	case <-p.done:
	case <-time.After(20 * time.Second):
		t.Fatal("the node does not stop")
	}
	if code := p.cmd.ProcessState.ExitCode(); code != 2 {
		t.Errorf("exit code %d, want 2", code)
	}
	p.await(t, `level=ERROR msg="Stopped because of a fatal error"`)
	if _, err := os.Lstat(n.socket); err == nil {
		t.Error("the control socket was not removed")
	}
}

// takeSocket returns a copy of the UDP socket of the node and its address.
func (p *process) takeSocket(t *testing.T) (int, string) {
	t.Helper()
	const pidfdOpen, pidfdGetfd = 434, 438 // not in package syscall
	pid := p.cmd.Process.Pid
	pidfd, _, errno := syscall.Syscall(pidfdOpen, uintptr(pid), 0, 0)
	if errno != 0 {
		t.Skip("no access to the sockets of another process, pidfd_open:", errno)
	}
	defer syscall.Close(int(pidfd))
	files, err := os.ReadDir(filepath.Join("/proc", strconv.Itoa(pid), "fd"))
	if err != nil {
		t.Skip("no access to the sockets of another process:", err)
	}
	for _, f := range files {
		number, err := strconv.Atoi(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		fd, _, errno := syscall.Syscall(pidfdGetfd, pidfd, uintptr(number), 0)
		if errno == syscall.EBADF {
			continue // closed in the meantime
		}
		if errno != 0 {
			t.Skip("no access to the sockets of another process, pidfd_getfd:", errno)
		}
		if a, err := syscall.Getsockname(int(fd)); err == nil {
			if in, ok := a.(*syscall.SockaddrInet4); ok {
				return int(fd), fmt.Sprintf("127.0.0.1:%d", in.Port)
			}
		}
		syscall.Close(int(fd))
	}
	t.Fatal("the node has no UDP socket")
	return 0, ""
}
