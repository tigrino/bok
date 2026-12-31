//go:build linux

package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/slackhq/nebula/cert"
	"golang.org/x/sys/unix"

	"github.com/tigrino/bok/internal/enroll"
)

const (
	updateEnding = ".update"
	stateEnding  = ".state"
	stateWord    = "bokupdate1"
	// No other program reads files with this ending.
	temporaryEnding = ".tmp"

	// keepExpired is how long a certificate stays in the record after its end. With a wrong clock, one that
	// is still valid would disappear otherwise, and nobody could block it.
	keepExpired = 365 * 24 * time.Hour
)

// lockWait is how long another program may hold a directory, for example "bok invite" while it waits for
// an answer. The tests make it shorter.
var lockWait = 5 * time.Minute

// lockForUpdate locks the directories of the two files, always in the same order, so that two calls never
// wait for each other.
func lockForUpdate(record, out string) (unlock func(), err error) {
	var open []*os.File
	unlock = func() {
		for _, f := range open {
			f.Close()
		}
	}
	for _, name := range []string{filepath.Dir(record), filepath.Dir(out)} {
		f, err := os.OpenFile(name, os.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			unlock()
			return nil, fmt.Errorf("%s: %w", name, reason(err))
		}
		open = append(open, f)
	}
	var stat [2]unix.Stat_t
	for i, f := range open {
		if err := unix.Fstat(int(f.Fd()), &stat[i]); err != nil {
			unlock()
			return nil, fmt.Errorf("%s: %w", f.Name(), err)
		}
	}
	// Two descriptors of one directory would wait for each other.
	order := []int{0, 1}
	switch a, b := stat[0], stat[1]; {
	case a.Dev == b.Dev && a.Ino == b.Ino:
		order = order[:1]
	case a.Dev > b.Dev || a.Dev == b.Dev && a.Ino > b.Ino:
		order = []int{1, 0}
	}
	until := time.Now().Add(lockWait)
	for _, i := range order {
		for {
			err := unix.Flock(int(open[i].Fd()), unix.LOCK_EX|unix.LOCK_NB)
			if err == nil {
				break
			}
			if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
				unlock()
				return nil, fmt.Errorf("%s: %w", open[i].Name(), err)
			}
			if time.Now().After(until) {
				unlock()
				return nil, fmt.Errorf("%s: is locked by another program", open[i].Name())
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	return unlock, nil
}

// findRecord follows symbolic links to the file with the record, because a new file takes its place. The
// record must not have the name of another file that is written, or it would be lost.
func (u *update) findRecord() error {
	real, err := filepath.EvalSymlinks(u.cert)
	if err != nil {
		return fmt.Errorf("%s: %w", u.cert, reason(err))
	}
	u.recordPath = real
	directory, err := filepath.EvalSymlinks(filepath.Dir(u.out))
	if err != nil {
		return fmt.Errorf("%s: %w", u.out, reason(err))
	}
	if real, err = filepath.Abs(real); err != nil {
		return err
	}
	out, err := filepath.Abs(filepath.Join(directory, filepath.Base(u.out)))
	if err != nil {
		return err
	}
	for _, name := range []string{out, out + stateEnding, out + temporaryEnding, out + stateEnding + temporaryEnding} {
		if real == name {
			return errSameFile
		}
	}
	return nil
}

var errSameFile = errors.New("-cert: is one of the files that are written for -out")

// readRecord reads the certificates of the node. The first one is the present one.
func (u *update) readRecord() error {
	var err error
	if u.recordText, err = readPublicFile(u.recordPath, maxEnrollFile); err != nil {
		return err
	}
	if u.record, err = readCertificates(u.recordText); err != nil {
		return fmt.Errorf("%s: %w", u.cert, err)
	}
	present := u.record[0]
	for _, c := range u.record {
		switch {
		case c.IsCA():
			return fmt.Errorf("%s: no certificate of a node", u.cert)
		case c.Curve() != cert.Curve_CURVE25519:
			return fmt.Errorf("%s: uses the curve %s, updates need Curve25519", u.cert, c.Curve())
		case !enroll.IsSameNode(c, present):
			return fmt.Errorf("%s: the certificates belong to different nodes", u.cert)
		}
	}
	return nil
}

// readLast compares with the last package. created is the time for the next one. isDone is true if the last
// one has the same content and is still there. Everything that is missing or damaged leads to a new one.
func (u *update) readLast() (created time.Time, isDone bool) {
	stateTime, digest := readState(u.out + stateEnding)
	u.last = stateTime
	packageTime := u.readPackage()
	u.last = max(u.last, packageTime)
	if !u.isNew && stateTime != 0 && packageTime == stateTime {
		now, err := enroll.UpdateDigest(u.reply(u.record[0], time.Unix(stateTime, 0)))
		if err == nil && hex.EncodeToString(now[:]) == digest {
			return time.Time{}, true
		}
	}
	return time.Unix(max(u.now.Unix(), u.last+1), 0), false
}

// readPackage returns the time of the package in -out, or 0. Its header counts only if a CA has signed it
// for this node. Somebody else could otherwise put a file there whose time leaves none for the next one.
func (u *update) readPackage() int64 {
	data, err := readRegularFile(u.out, enroll.MaxUpdate)
	if err != nil {
		return 0
	}
	p, err := enroll.ReadUpdate(data)
	if err != nil || !bytes.Equal(p.NodeKey[:], u.record[0].PublicKey()) {
		return 0
	}
	pool := cert.NewCAPool()
	for _, ca := range u.cas {
		pool.AddCA(ca)
	}
	if p.Verify(pool) != nil {
		return 0
	}
	return p.Created.Unix()
}

// readState returns zeros if there is no state that can be used.
func readState(name string) (created int64, digest string) {
	text, err := readRegularFile(name, 200)
	if err != nil {
		return 0, ""
	}
	var word string
	if n, err := fmt.Sscanf(string(text), "%s %d %s\n", &word, &created, &digest); err != nil || n != 3 || word != stateWord || created <= 0 {
		return 0, ""
	}
	return created, digest
}

// write writes the record first. If the program is interrupted afterwards, the next call takes the
// certificate from it and signs no further one.
func (u *update) write(crt cert.Certificate, p *enroll.Reply, data []byte) error {
	digest, err := enroll.UpdateDigest(p)
	if err != nil {
		return err
	}
	label := "Present certificate:"
	var removed []string
	if u.isNew {
		label = "Certificate:"
		if removed, err = u.writeRecord(crt); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "%s %s, fingerprint %s, valid until %s\n", label, u.cert, fingerprintOf(crt), minutes(crt.NotAfter()))
	for _, fingerprint := range removed {
		fmt.Fprintf(stdout, "Removed:     %s\n", fingerprint)
	}
	// It is encrypted, and the service of a lighthouse has to read it.
	if err := replaceFile(u.out, data, 0o644, nil); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Package:     %s, %d bytes, created %s\n", u.out, len(data), minutes(p.Created))
	state := fmt.Sprintf("%s %d %x\n", stateWord, p.Created.Unix(), digest)
	return replaceFile(u.out+stateEnding, []byte(state), 0o600, nil)
}

// writeRecord adds the new certificate and returns the fingerprints of those that ended long ago.
func (u *update) writeRecord(crt cert.Certificate) (removed []string, err error) {
	var text bytes.Buffer
	for _, c := range slices.Insert(slices.Clone(u.record), 0, crt) {
		if c != crt && c.NotAfter().Before(u.now.Add(-keepExpired)) {
			removed = append(removed, fingerprintOf(c))
			continue
		}
		b, err := c.MarshalPEM()
		if err != nil {
			return nil, fmt.Errorf("certificate: %w", err)
		}
		text.Write(b)
	}
	if text.Len() > maxEnrollFile {
		return nil, fmt.Errorf("%s: larger than %d KiB", u.cert, maxEnrollFile>>10)
	}
	return removed, replaceFile(u.recordPath, text.Bytes(), 0o644, func() error {
		now, err := readPublicFile(u.recordPath, maxEnrollFile)
		if err != nil {
			return err
		}
		if !bytes.Equal(now, u.recordText) {
			return fmt.Errorf("%s: was changed by another program", u.cert)
		}
		return nil
	})
}

// replaceFile leaves either the old or the new file, also after a crash. check runs directly before the
// new one takes its place.
func replaceFile(name string, content []byte, mode fs.FileMode, check func() error) error {
	failed := func(err error) error { return fmt.Errorf("%s: %w", name, reason(err)) }
	temporary := name + temporaryEnding // a rest of an interrupted call can be there
	if err := os.Remove(temporary); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return failed(err)
	}
	err := createFileWith(temporary, content, mode)
	if err != nil {
		return err
	}
	if check != nil {
		err = check()
	}
	if err == nil {
		if err = os.Rename(temporary, name); err != nil {
			err = fmt.Errorf("%s: %w", name, renameReason(err))
		}
	}
	if err != nil {
		os.Remove(temporary)
		return err
	}
	directory, err := os.Open(filepath.Dir(name))
	if err != nil {
		return failed(err)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return failed(err)
	}
	return nil
}

func renameReason(err error) error {
	if e, ok := errors.AsType[*os.LinkError](err); ok {
		return e.Err
	}
	return err
}
