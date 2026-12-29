//go:build unix

package config

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestKeyFilePipe(t *testing.T) {
	dir := t.TempDir()
	pipe := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skip("cannot create a named pipe:", err)
	}
	path := write(t, filepath.Join(dir, "config.yml"), "bok: {key_file: "+pipe+"}\n")
	result := make(chan error, 1)
	go func() {
		_, err := Load(path, 0)
		result <- err
	}()
	select {
	case err := <-result:
		wantError(t, err, "key file "+pipe+": not a regular file")
	case <-time.After(10 * time.Second):
		t.Fatal("blocked by a named pipe")
	}
}
