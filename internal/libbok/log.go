//go:build linux

package libbok

import (
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// maxLogWrite is what a pipe can take without blocking if poll reports it as writable.
const maxLogWrite = 4096

// maxLogLine limits a line. The filter needs 50 ms for this length, and Nebula can log a whole
// list of the configuration at once.
const maxLogLine = 64 << 10

// logWriter writes the log to a descriptor of the app. Every goroutine of the node may
// log, so a write must not wait for the reader. What cannot be written at once is lost
// and counted. The mode of the descriptor stays as it is, because the app shares it.
type logWriter struct {
	// mu protects fd and cut, and keeps lines apart. Nebula's logger has one handler for text and one for JSON,
	// each with its own lock.
	mu  sync.Mutex
	fd  int  // -1 after close
	cut bool // the last line was written only in part

	// dropped counts the lines that were lost as a whole or in part. It can be read while
	// a slow write holds mu.
	dropped atomic.Uint64
}

// openLog duplicates the descriptor, so that the app may close its own at any time. The
// duplicate is not one of the first three, which a process may use without asking.
func openLog(fd int) (*logWriter, error) {
	duplicate, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, fmt.Errorf("log descriptor: %w", err)
	}
	return &logWriter{fd: duplicate}, nil
}

// Write writes one line. It never returns an error, because the logger could do nothing
// about it.
func (w *logWriter) Write(line []byte) (int, error) {
	text := cleanBytes(line, maxLogLine)
	if len(text) == 0 || text[len(text)-1] != '\n' {
		text = append(text, '\n') // the end was cut off
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cut {
		text = slices.Concat([]byte("\n"), text)
	}
	written := w.write(text)
	if written > 0 {
		w.cut = text[written-1] != '\n'
	}
	if written < len(text) {
		w.dropped.Add(1)
	}
	return len(line), nil
}

// write returns how much of text the descriptor has accepted.
func (w *logWriter) write(text []byte) int {
	written := 0
	for written < len(text) && w.writable() {
		part := text[written:]
		n, err := unix.Write(w.fd, part[:min(len(part), maxLogWrite)])
		if err == unix.EINTR {
			continue
		}
		if err != nil || n <= 0 {
			break
		}
		written += n
	}
	return written
}

func (w *logWriter) writable() bool {
	if w.fd < 0 {
		return false
	}
	p := []unix.PollFd{{Fd: int32(w.fd), Events: unix.POLLOUT}}
	n, err := unix.Poll(p, 0)
	for err == unix.EINTR {
		n, err = unix.Poll(p, 0)
	}
	// Any other flag reports an error or a closed reader.
	return err == nil && n == 1 && p[0].Revents == unix.POLLOUT
}

// close ends the log. Nebula does not wait for all of its goroutines, so lines can still
// come. They must not reach the number of the descriptor, which may belong to another file.
func (w *logWriter) close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fd >= 0 {
		unix.Close(w.fd)
		w.fd = -1
	}
}
