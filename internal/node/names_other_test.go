//go:build !unix

package node

import (
	"os"
	"testing"
)

// makePipe makes a directory, which is no regular file either.
func makePipe(t *testing.T, path string) {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
}
