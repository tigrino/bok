//go:build linux

package libbok

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// newPipe returns a pipe in blocking mode, which is the dangerous one.
func newPipe(t *testing.T) (reader, writer int) {
	t.Helper()
	var p [2]int
	must(t, unix.Pipe2(p[:], unix.O_CLOEXEC))
	t.Cleanup(func() {
		unix.Close(p[0])
		unix.Close(p[1])
	})
	return p[0], p[1]
}

func newLogWriter(t *testing.T, fd int) *logWriter {
	t.Helper()
	w, err := openLog(fd)
	must(t, err)
	t.Cleanup(w.close)
	return w
}

func readAll(t *testing.T, fd int) string {
	t.Helper()
	must(t, unix.SetNonblock(fd, true))
	defer unix.SetNonblock(fd, false)
	var all []byte
	b := make([]byte, 1<<16)
	for {
		n, err := unix.Read(fd, b)
		if n <= 0 || err != nil {
			return string(all)
		}
		all = append(all, b[:n]...)
	}
}

func TestLogFullPipe(t *testing.T) {
	r, w := newPipe(t)
	size, err := unix.FcntlInt(uintptr(w), unix.F_SETPIPE_SZ, 4*4096)
	must(t, err)
	l := newLogWriter(t, w)

	// The last chunk of this line does not fit.
	long := strings.Repeat("x", size+100) + "\n"
	within(t, "write", func() {
		if n, err := l.Write([]byte(long)); n != len(long) || err != nil {
			t.Errorf("write: %d, %v", n, err)
		}
		io.WriteString(l, "lost\n")
	})
	if got := l.dropped.Load(); got != 2 {
		t.Errorf("%d lines dropped, want 2", got)
	}
	if got := readAll(t, r); got != long[:size] {
		t.Errorf("read %d bytes, want %d", len(got), size)
	}
	io.WriteString(l, "next\n")
	io.WriteString(l, "last\n")
	if got := readAll(t, r); got != "\nnext\nlast\n" {
		t.Errorf("after a cut line: %q", got)
	}
	if got := l.dropped.Load(); got != 2 {
		t.Errorf("%d lines dropped, want 2", got)
	}
}

func TestLogClosedReader(t *testing.T) {
	r, w := newPipe(t)
	l := newLogWriter(t, w)
	unix.Close(r)
	io.WriteString(l, "lost\n")
	if got := l.dropped.Load(); got != 1 {
		t.Errorf("%d lines dropped, want 1", got)
	}
}

// TestLogFailingWrite uses a descriptor that poll reports as ready.
func TestLogFailingWrite(t *testing.T) {
	f, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	l := newLogWriter(t, int(f.Fd()))
	for range 3 {
		io.WriteString(l, "lost\n")
	}
	if got := l.dropped.Load(); got != 3 {
		t.Errorf("%d lines dropped, want 3", got)
	}
}

func TestLogContent(t *testing.T) {
	r, w := newPipe(t)
	l := newLogWriter(t, w)
	key := newNetworkKey()
	io.WriteString(l, "key "+key+" \x1b[2J \xff\n")
	if got, want := readAll(t, r), "key bok1:(hidden) \uFFFD[2J \uFFFD\n"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
}

func TestLogAfterClose(t *testing.T) {
	_, w := newPipe(t)
	l := newLogWriter(t, w)
	fd := l.fd
	file, err := os.Create(filepath.Join(t.TempDir(), "other"))
	must(t, err)
	defer file.Close()
	l.close()
	l.close()

	// The number now belongs to somebody else.
	if isOpen(fd) {
		t.Fatal("the duplicate is still open")
	}
	must(t, unix.Dup3(int(file.Fd()), fd, unix.O_CLOEXEC))
	defer unix.Close(fd)
	io.WriteString(l, "late\n")
	info, err := file.Stat()
	must(t, err)
	if info.Size() != 0 {
		t.Error("a late line went into the file of somebody else")
	}
	if got := l.dropped.Load(); got != 1 {
		t.Errorf("%d lines dropped, want 1", got)
	}
}

func TestLogConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	must(t, err)
	defer f.Close()
	l := newLogWriter(t, int(f.Fd()))
	line := strings.Repeat("a line. ", 1000) + "\n" // more than one write
	var all sync.WaitGroup
	for range 8 {
		all.Go(func() {
			for range 10 {
				io.WriteString(l, line)
			}
		})
	}
	all.Wait()
	b, err := os.ReadFile(path)
	must(t, err)
	if string(b) != strings.Repeat(line, 80) {
		t.Error("lines are mixed")
	}
}

// TestNodeLog covers the log as the app sees it.
func TestNodeLog(t *testing.T) {
	t.Run("descriptors", func(t *testing.T) {
		n := newTestNode(t, hooks{})
		fd, other := newTun(t)
		defer other.Close()
		if got := n.Start(n.config, n.key, n.id.pki(), fd, 999999); got != "log descriptor: bad file descriptor" {
			t.Errorf("start: %q", got)
		}
		occupy(t, fd)()
		for _, none := range []int{-1, -100} {
			fd, other := newTun(t)
			defer other.Close()
			if got := n.Start(n.config, n.key, n.id.pki(), fd, none); got != "" {
				t.Errorf("start: %q", got)
			}
			if s := n.status(); s.LogDropped != 0 {
				t.Errorf("lines dropped without a log: %d", s.LogDropped)
			}
			n.Stop()
		}
	})
	t.Run("stays open", func(t *testing.T) {
		n := newTestNode(t, hooks{})
		n.mustStart()
		n.Stop()
		if _, err := n.log.WriteString("mine\n"); err != nil {
			t.Error(err)
		}
		if !strings.Contains(n.logText(), "msg=Goodbye\nmine\n") {
			t.Error("the end is not in the log")
		}
	})
	t.Run("failed start", func(t *testing.T) {
		n := newTestNode(t, hooks{})
		n.config = with("tun", "{mtu: 100}")
		n.start()
		if !strings.Contains(n.logText(), `msg="Failed to start" error="tun.mtu: must be at least 576"`) {
			t.Error(n.logText())
		}
	})
	t.Run("format", func(t *testing.T) {
		n := newTestNode(t, hooks{})
		n.config = with("logging", "{level: debug, format: json}")
		n.mustStart()
		n.Stop()
		if got := n.logText(); !strings.Contains(got, `"level":"DEBUG"`) {
			t.Error(got)
		}
	})
	t.Run("full pipe", func(t *testing.T) {
		n := newTestNode(t, hooks{})
		n.config = with("logging", "{level: debug}")
		r, w := newPipe(t)
		_, err := unix.FcntlInt(uintptr(w), unix.F_SETPIPE_SZ, 4096)
		must(t, err)
		fd, other := newTun(t)
		defer other.Close()
		within(t, "a node with a full log", func() {
			if got := n.Start(n.config, n.key, n.id.pki(), fd, w); got != "" {
				t.Errorf("start: %q", got)
			}
			begin := time.Now()
			for range 50 {
				n.Rebind()
				n.Status()
			}
			if d := time.Since(begin); d > time.Second {
				t.Errorf("50 calls took %v", d)
			}
			if s := n.status(); s.State != running || s.LogDropped == 0 {
				t.Errorf("status: %+v", s)
			}
			unix.Close(r)
			if got := n.reload(); got != "" {
				t.Errorf("reload: %q", got)
			}
			n.Stop()
		})
		if s := n.status(); s.LogDropped == 0 {
			t.Error("the number of lost lines disappears with the node")
		}
	})
}
