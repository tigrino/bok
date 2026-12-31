package node

import (
	"bytes"
	"io"
	"os"
	"strings"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/handshake"
)

// maxCertificateFile is far more than a certificate with which a node can connect.
const maxCertificateFile = 1 << 20

// sizeWarning returns a warning if the own certificate makes the first packets of a connection too long,
// otherwise "". Nebula can use each certificate of a node, so the largest one counts. Errors are left to
// Nebula, which reads the option later.
func sizeWarning(c *config.C) string {
	var largest cert.Certificate
	most := 0
	// These certificates belong to this function. DatagramLen changes them for a moment.
	scanner := cert.NewPEMScanner(bytes.NewReader(ownCertificates(c)))
	for scanner.Scan() {
		crt, _, err := cert.UnmarshalCertificateFromPEM(scanner.Bytes())
		if err != nil || cert.CheckKnownCurve(crt) != nil {
			continue
		}
		if n, err := handshake.DatagramLen(crt); err == nil && n > most {
			largest, most = crt, n
		}
	}
	if largest == nil {
		return ""
	}
	return handshake.SizeWarning(largest)
}

// ownCertificates returns the text of pki.cert, or nil.
func ownCertificates(c *config.C) []byte {
	value := c.GetString("pki.cert", "")
	if strings.Contains(value, "-----BEGIN") { // the condition of Nebula
		return []byte(value)
	}
	// Whoever opens a pipe and closes it again ends the program at its other end, and Nebula would get
	// nothing.
	if info, err := os.Stat(value); err != nil || !info.Mode().IsRegular() {
		return nil
	}
	f, err := os.OpenFile(value, os.O_RDONLY|openAtOnce, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	// Somebody can have put a pipe in its place since then.
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil
	}
	// A section, because reading must not move the position of a file that Nebula shares, such as
	// /dev/stdin on some systems.
	text, err := io.ReadAll(io.NewSectionReader(f, 0, maxCertificateFile))
	if err != nil {
		return nil
	}
	return text
}
