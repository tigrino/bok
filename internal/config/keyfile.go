package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"

	"github.com/tigrino/bok/internal/codec"
)

const (
	maxKeys        = 4
	maxKeyFileSize = 64 << 10
)

var (
	errNotRegular = errors.New("not a regular file")
	errTooLarge   = errors.New("larger than 64 KiB")
)

// loadKeys returns the keys in the order of the file. Its errors do not contain the
// path.
func loadKeys(path string) ([]*codec.Key, error) {
	text, err := ReadSecretFile(path)
	if err != nil {
		return nil, err
	}
	return ParseKeys(text)
}

// ReadSecretFile reads a regular file of at most 64 KiB that is not accessible to all users.
// Its errors do not contain the path.
func ReadSecretFile(path string) ([]byte, error) {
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
	if len(text) > maxKeyFileSize {
		return nil, errTooLarge
	}
	return text, nil
}

// ParseKeys reads the content of a key file and returns the keys in its order.
func ParseKeys(text []byte) ([]*codec.Key, error) {
	secrets, lines, err := parseLines(text)
	if err != nil {
		return nil, err
	}
	keys := make([]*codec.Key, len(secrets))
	for i, secret := range secrets {
		if keys[i], err = codec.Derive(secret); err != nil {
			return nil, fmt.Errorf("line %d: %w", lines[i], err)
		}
	}
	return keys, nil
}

// ParseSecrets reads the content of a key file like ParseKeys, but returns the keys
// themselves. It is only for "bok enroll" and "bok invite", which have to
// pass them on.
func ParseSecrets(text []byte) ([][codec.KeyLen]byte, error) {
	secrets, _, err := parseLines(text)
	return secrets, err
}

// parseLines also returns the number of the line of each key.
func parseLines(text []byte) (secrets [][codec.KeyLen]byte, lines []int, err error) {
	// ParseKeys also gets texts that do not come from ReadSecretFile.
	if len(text) > maxKeyFileSize {
		return nil, nil, errTooLarge
	}
	number := 0
	for line := range bytes.SplitSeq(text, []byte("\n")) {
		number++
		line = bytes.Trim(line, " \t\r")
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		secret, err := codec.DecodeKey(string(line))
		if err != nil {
			return nil, nil, fmt.Errorf("line %d: %w", number, err)
		}
		if i := slices.Index(secrets, secret); i >= 0 {
			return nil, nil, fmt.Errorf("line %d: repeats the key in line %d", number, lines[i])
		}
		if len(secrets) == maxKeys {
			return nil, nil, errors.New("more than four keys")
		}
		secrets, lines = append(secrets, secret), append(lines, number)
	}
	if len(secrets) == 0 {
		return nil, nil, errors.New("no key")
	}
	return secrets, lines, nil
}
