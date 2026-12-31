//go:build unix

package node

import (
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/slackhq/nebula/config"
)

func makePipe(t *testing.T, path string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestFailedWrite uses a limit for the size of files, which looks like a full disk.
func TestFailedWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "names")
	f := newNameFile(filepath.Dir(path), nil)
	if err := f.replace([]byte("first")); err != nil {
		t.Fatal(err)
	}
	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	limited := old
	limited.Cur = 100
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limited); err != nil {
		t.Skip(err)
	}
	err := f.replace(make([]byte, 1000))
	syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old)
	if err == nil {
		t.Fatal("no error")
	}
	if _, err := os.Lstat(path + ".new"); !os.IsNotExist(err) {
		t.Errorf("names.new is still there: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != namesHeader+"first" {
		t.Errorf("the old file has changed: %q", b)
	}

	// Somebody else has created the file meanwhile.
	os.WriteFile(path+".new", []byte("x"), 0o600)
	if err := writeNew(path+".new", nil); !os.IsExist(err) {
		t.Errorf("an existing file was used: %v", err)
	}
}

// TestCertificateInPipe: opening the pipe and closing it again would end the program that writes the
// certificate for Nebula into it.
func TestCertificateInPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.crt")
	makePipe(t, path)
	c := config.NewC(slog.New(slog.DiscardHandler))
	c.Settings = map[string]any{"pki": map[string]any{"cert": path}}
	opened := make(chan struct{})
	go func() { // waits until somebody opens the other end
		defer close(opened)
		if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
			f.Close()
		}
	}()
	time.Sleep(200 * time.Millisecond)
	if got := sizeWarning(c); got != "" {
		t.Error(got)
	}
	select {
	case <-opened:
		t.Error("the check opened the pipe")
	case <-time.After(200 * time.Millisecond):
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		<-opened
		f.Close()
	}
}

// TestCertificateExchanged: a pipe that takes the place of the file between looking and opening does
// not stop the check.
func TestCertificateExchanged(t *testing.T) {
	directory := t.TempDir()
	path, pipe, file := filepath.Join(directory, "node.crt"), filepath.Join(directory, "pipe"), filepath.Join(directory, "file")
	makePipe(t, pipe)
	for _, name := range []string{path, file} {
		if err := os.WriteFile(name, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := config.NewC(slog.New(slog.DiscardHandler))
	c.Settings = map[string]any{"pki": map[string]any{"cert": path}}
	end, exchanged, checked := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(exchanged)
		for {
			select {
			case <-end:
				return
			default:
			}
			for _, name := range []string{pipe, file} {
				next := name + ".next"
				os.Link(name, next)
				os.Rename(next, path)
			}
		}
	}()
	go func() {
		defer close(checked)
		for start := time.Now(); time.Since(start) < time.Second; {
			sizeWarning(c)
		}
	}()
	select {
	case <-checked:
	case <-time.After(20 * time.Second):
		t.Error("the check waits for a pipe")
	}
	close(end)
	<-exchanged
}
