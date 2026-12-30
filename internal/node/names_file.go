package node

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"

	"github.com/tigrino/bok/internal/names"
)

// namesHeader is the first line of the file in which a lighthouse stores the certificates.
const namesHeader = "boknames1\n"

// NamesFile is the name of this file in the directory for the state.
const NamesFile = "names"

// nameFile stores the certificates. Its errors are logged and never returned, because the names
// also work without it.
type nameFile struct {
	path   string // empty if nothing is stored
	log    *slog.Logger
	bad    bool         // the present file could not be used and is still there
	failed bool         // the last attempt to write failed, which is already in the log
	stored *atomic.Bool // the file has the last content
}

func newNameFile(directory string, log *slog.Logger) nameFile {
	f := nameFile{log: log, stored: new(atomic.Bool)}
	if directory != "" {
		f.path = filepath.Join(directory, NamesFile)
	}
	return f
}

// ReadNames reads the file of a lighthouse. skipped is the number of certificates in it that
// cannot be read. Errors do not contain the path.
func ReadNames(path string) (s *names.Store, skipped int, err error) {
	// The directory belongs to the service, and "bok invite" runs as root. So the type counts of
	// what was opened, and neither a link nor a named pipe may do any harm.
	f, err := os.OpenFile(path, os.O_RDONLY|openFlags, 0)
	if isLink(err) {
		return nil, 0, errNotRegular
	}
	if err != nil {
		return nil, 0, withoutPath(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, 0, withoutPath(err)
	}
	if !info.Mode().IsRegular() {
		return nil, 0, errNotRegular
	}
	const limit = len(namesHeader) + names.MaxStore
	text, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, 0, withoutPath(err)
	}
	if len(text) > limit {
		return nil, 0, errors.New("too large")
	}
	data, ok := bytes.CutPrefix(text, []byte(namesHeader))
	if !ok {
		return nil, 0, errors.New("damaged")
	}
	return names.ParseStore(data)
}

var errNotRegular = errors.New("not a regular file")

func withoutPath(err error) error {
	if e, ok := errors.AsType[*fs.PathError](err); ok {
		return e.Err
	}
	if e, ok := errors.AsType[*os.LinkError](err); ok {
		return e.Err
	}
	return err
}

// read returns an empty store if there is no file that can be used.
func (f *nameFile) read() *names.Store {
	if f.path == "" {
		return &names.Store{}
	}
	s, skipped, err := ReadNames(f.path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			f.bad = true
			f.log.Warn("The stored names cannot be used", "error", err, "file", f.path)
		}
		return &names.Store{}
	}
	if skipped > 0 {
		f.log.Warn("Certificates in the list of names cannot be read", "count", skipped, "file", f.path)
	}
	f.stored.Store(true)
	return s
}

// write replaces the file. It returns false after an error, which appears in the log only once
// until it has worked again.
func (f *nameFile) write(data []byte) bool {
	err := f.replace(data)
	f.stored.Store(err == nil)
	if err != nil && !f.failed {
		f.log.Warn("The names cannot be stored", "file", f.path, "error", withoutPath(err))
	}
	f.failed = err != nil
	return err == nil
}

// replace leaves either the old or the new file, also after a crash.
func (f *nameFile) replace(data []byte) error {
	// Somebody may want to know what was in it.
	if f.bad {
		if err := os.Rename(f.path, f.path+".bad"); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		f.bad = false
	}
	temporary := f.path + ".new"
	if err := os.Remove(temporary); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := writeNew(temporary, data); err != nil {
		os.Remove(temporary) // a full disk needs the space
		return err
	}
	if err := os.Rename(temporary, f.path); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(f.path))
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func writeNew(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(append([]byte(namesHeader), data...))
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}
