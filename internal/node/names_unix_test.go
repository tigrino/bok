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

// TestCertificateInPipe: whoever opened the pipe would take its content away from Nebula.
func TestCertificateInPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.crt")
	makePipe(t, path)
	c := config.NewC(slog.New(slog.DiscardHandler))
	c.Settings = map[string]any{"pki": map[string]any{"cert": path}}
	done := make(chan string)
	go func() { done <- sizeWarning(c) }()
	select {
	case got := <-done:
		if got != "" {
			t.Error(got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the check waits for a pipe")
	}
}
