package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/tigrino/bok/internal/codec"
)

const (
	maxKeys        = 4
	maxKeyFileSize = 64 << 10
)

var errNotRegular = errors.New("not a regular file")

// loadKeys returns the keys in the order of the file. Its errors do not contain the
// path.
func loadKeys(path string) ([]*codec.Key, error) {
	// Opening a named pipe would block, so the type is checked first.
	info, err := os.Stat(path)
	if err != nil {
		return nil, reason(err)
	}
	if !info.Mode().IsRegular() {
		return nil, errNotRegular
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, reason(err)
	}
	defer f.Close()

	// The path may lead to another file by now, so only the open file counts.
	if info, err = f.Stat(); err != nil {
		return nil, reason(err)
	}
	if !info.Mode().IsRegular() {
		return nil, errNotRegular
	}
	// Go does not report the access lists of Windows as file modes.
	if mode := info.Mode().Perm(); runtime.GOOS != "windows" && mode&0o006 != 0 {
		return nil, fmt.Errorf("accessible to all users (mode %04o)", mode)
	}
	text, err := io.ReadAll(io.LimitReader(f, maxKeyFileSize+1))
	if err != nil {
		return nil, reason(err)
	}
	return ParseKeys(text)
}

// ParseKeys reads the content of a key file and returns the keys in its order.
func ParseKeys(text []byte) ([]*codec.Key, error) {
	if len(text) > maxKeyFileSize {
		return nil, errors.New("larger than 64 KiB")
	}
	var keys []*codec.Key
	seen := make(map[[codec.KeyLen]byte]int)
	number := 0
	for line := range bytes.SplitSeq(text, []byte("\n")) {
		number++
		line = bytes.Trim(line, " \t\r")
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		secret, err := codec.DecodeKey(string(line))
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", number, err)
		}
		if first, ok := seen[secret]; ok {
			return nil, fmt.Errorf("line %d: repeats the key in line %d", number, first)
		}
		seen[secret] = number
		if len(keys) == maxKeys {
			return nil, errors.New("more than four keys")
		}
		key, err := codec.Derive(secret)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", number, err)
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, errors.New("no key")
	}
	return keys, nil
}
