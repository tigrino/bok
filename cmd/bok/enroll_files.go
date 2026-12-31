//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/slackhq/nebula/cert"
	bokconfig "github.com/tigrino/bok/internal/config"
	"github.com/tigrino/bok/internal/enroll"
	"golang.org/x/term"
)

const (
	maxEnrollFile = 64 << 10
	maxTemplate   = 32 << 10
	maxCAs        = 4
)

// readFiles reads everything and checks each file on its own.
func (e *enrolment) readFiles() error {
	text, err := readRequest(e.enrollOptions.request)
	if err != nil {
		return err
	}
	if e.request, err = enroll.ParseRequest(string(text)); err != nil {
		return fmt.Errorf("request: %w", err)
	}

	if err := e.readCommonFiles(); err != nil {
		return err
	}

	if e.given["cert"] {
		if text, err = readPublicFile(e.cert, maxEnrollFile); err != nil {
			return err
		}
		certificates, err := readCertificates(text)
		if err != nil {
			return fmt.Errorf("%s: %w", e.cert, err)
		}
		// The record of "bok update" has all certificates of one phone, the present one first.
		for _, c := range certificates {
			if !enroll.IsSameNode(c, certificates[0]) {
				return fmt.Errorf("%s: more than one certificate", e.cert)
			}
		}
		e.existing = certificates[0]
	}
	return nil
}

// readCommonFiles reads what an invitation needs as well.
func (e *enrolment) readCommonFiles() error {
	var err error
	if e.cas, err = readCAs(e.caCert); err != nil {
		return err
	}

	if e.caKeyText, err = bokconfig.ReadSecretFile(e.caKey); err != nil {
		return fmt.Errorf("%s: %w", e.caKey, err)
	}
	// Opening an encrypted key is left for later, because it needs the passphrase.
	_, _, _, err = cert.UnmarshalSigningPrivateKeyFromPEM(e.caKeyText)
	if err != nil && !errors.Is(err, cert.ErrPrivateKeyEncrypted) {
		return fmt.Errorf("%s: not the private key of a CA", e.caKey)
	}

	text, err := bokconfig.ReadSecretFile(e.keys)
	if err != nil {
		return fmt.Errorf("%s: %w", e.keys, err)
	}
	e.keysText = string(text)
	if e.networkKeys, err = bokconfig.ParseSecrets(text); err != nil {
		return fmt.Errorf("%s: %w", e.keys, err)
	}

	if text, err = readPublicFile(e.enrollOptions.template, maxTemplate); err != nil {
		return err
	}
	e.template = string(text)
	return nil
}

func readCAs(name string) ([]cert.Certificate, error) {
	text, err := readPublicFile(name, maxEnrollFile)
	if err != nil {
		return nil, err
	}
	cas, err := readCertificates(text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if len(cas) > maxCAs {
		return nil, fmt.Errorf("%s: more than four certificates", name)
	}
	return cas, nil
}

// readRequest never reads from a terminal. A pasted message could contain more than the
// request: the answer to the question for the code, or commands for the shell. A text that
// is too long is left to ParseRequest.
func readRequest(name string) ([]byte, error) {
	if name != "-" {
		return readRegularFile(name, maxEnrollFile)
	}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, errors.New("request: must come from a file or a pipe, not from the terminal")
	}
	text, err := io.ReadAll(io.LimitReader(os.Stdin, maxEnrollFile+1))
	if err != nil {
		return nil, fmt.Errorf("request: %w", reason(err))
	}
	return text, nil
}

// readPublicFile reads a file without a secret. Its errors begin with the name.
func readPublicFile(name string, limit int) ([]byte, error) {
	text, err := readRegularFile(name, limit)
	if err == nil && len(text) > limit {
		return nil, fmt.Errorf("%s: larger than %d KiB", name, limit>>10)
	}
	return text, err
}

// readRegularFile reads at most one byte more than limit.
func readRegularFile(name string, limit int) ([]byte, error) {
	failed := func(err error) ([]byte, error) { return nil, fmt.Errorf("%s: %w", name, reason(err)) }
	// Opening a named pipe would block, so the type is checked first.
	info, err := os.Stat(name)
	if err != nil {
		return failed(err)
	}
	if !info.Mode().IsRegular() {
		return failed(errors.New("not a regular file"))
	}
	f, err := os.Open(name)
	if err != nil {
		return failed(err)
	}
	defer f.Close()
	text, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return failed(err)
	}
	return text, nil
}

// readCertificates does not pass on the errors of Nebula, because they can quote the file.
func readCertificates(text []byte) ([]cert.Certificate, error) {
	var found []cert.Certificate
	scanner := cert.NewPEMScanner(bytes.NewReader(text))
	for scanner.Scan() {
		c, _, err := cert.UnmarshalCertificateFromPEM(scanner.Bytes())
		if err != nil {
			return nil, fmt.Errorf("certificate %d is not usable", len(found)+1)
		}
		found = append(found, c)
	}
	if scanner.Err() != nil || len(found) == 0 {
		return nil, errors.New("not a certificate of Nebula")
	}
	return found, nil
}

// reason removes the path from an error of package os, because the messages begin with it.
func reason(err error) error {
	if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
		return pathErr.Err
	}
	return err
}

// certificateFile is the name of the file for a new certificate.
func (e *enrolment) certificateFile() string { return e.out + ".crt" }

// checkOutput finds mistakes before somebody takes the trouble of a telephone call.
func (e *enrolment) checkOutput() error {
	files := []string{e.out}
	if e.existing == nil {
		files = append(files, e.certificateFile())
	}
	return checkNewFiles(files...)
}

// checkNewFiles needs names in the same directory.
func checkNewFiles(files ...string) error {
	for _, name := range files {
		// Lstat, because a symbolic link must not lead to another file.
		if _, err := os.Lstat(name); err == nil {
			return fmt.Errorf("%s: already exists", name)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s: %w", name, reason(err))
		}
	}
	if _, err := os.Stat(filepath.Dir(files[0])); err != nil {
		return fmt.Errorf("%s: %w", files[0], reason(err))
	}
	return nil
}

// write writes the certificate first. If the reply fails, it stays, because it exists from
// now on and its fingerprint could be needed.
func (e *enrolment) write(crt cert.Certificate, reply string) error {
	text, err := crt.MarshalPEM()
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	fingerprint, err := crt.Fingerprint()
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	e.signals.beginWriting()
	if e.existing == nil {
		if err := createFile(e.certificateFile(), text); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Certificate: %s, fingerprint %s\n", e.certificateFile(), fingerprint)
	}
	if err := createFile(e.out, []byte(reply)); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Reply:       %s, %d characters\n", e.out, len(reply))
	if e.existing == nil {
		fmt.Fprintln(stdout, "Keep the certificate. Its fingerprint is needed to block the phone if it is lost.")
	}
	return nil
}

// createFile never changes a file that exists already. Only its owner can read it.
func createFile(name string, content []byte) error { return createFileWith(name, content, 0o600) }

func createFileWith(name string, content []byte, mode fs.FileMode) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s: already exists", name)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", name, reason(err))
	}
	_, err = f.Write(content)
	if err == nil && mode != 0o600 {
		// The open file and not its name, because somebody could have put a link there.
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(name) // only a part of the text
		return fmt.Errorf("%s: %w", name, reason(err))
	}
	return nil
}
