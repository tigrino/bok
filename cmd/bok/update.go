//go:build linux

package main

import (
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/slackhq/nebula/cert"

	bokconfig "github.com/tigrino/bok/internal/config"
	"github.com/tigrino/bok/internal/enroll"
)

const (
	// exitNothing exists only here, because a timer has to tell it from an error, like exitUsage.
	exitNothing = 3

	defaultRenewal = 720 * time.Hour
	// aheadLimit is how far the time of a package may be ahead of the clock. Lighthouses and phones
	// refuse everything beyond.
	aheadLimit = 24 * time.Hour

	passphraseVariable = "NEBULA_CA_PASSPHRASE" // as in bok-cert
)

const updateUsage = `Usage: bok update -cert FILE -groups LIST -template FILE -out FILE [FLAGS]

Makes a package with a certificate, settings and network keys for a phone that is in the
network already. Lighthouses hand it out, and only this phone can read it. Asks nothing and
needs no terminal, so a timer can call it, once for each phone.

Flags:
  -cert FILE         all certificates of this phone, the newest first. A new one is added
  -groups LIST       groups of the phone, separated by commas, "" for none
  -template FILE     configuration for the phone, without keys and certificates
  -out FILE          file for the package, its name ends in .update. FILE.state is kept
                     beside it
  -duration TIME     validity of a new certificate from now on (default 8760h, always at
                     most until the CA ends)
  -renew-after TIME  age at which a certificate is replaced (default 720h)
  -ca-crt FILE       CA certificates for the phone, 1 to 4, the first one signs
                     (default ca.crt)
  -ca-key FILE       private key of the first CA certificate (default ca.key)
  -ca-passphrase-file FILE
                     file with the passphrase of this key (default: the environment
                     variable NEBULA_CA_PASSPHRASE)
  -keys FILE         network keys for the phone, as in a key file (default keys)

Exit code: 0 a new package was written, 3 nothing to do, 1 failed, 2 wrong call.
`

// update is one call of "bok update". It contains secrets and must not be printed.
type update struct {
	enrolment
	renewAfter     time.Duration
	passphraseFile string

	recordPath string // the file of -cert without symbolic links
	recordText []byte
	record     []cert.Certificate // its content, the present one first
	isNew      bool               // the package gets a new certificate
	last       int64              // time of the last package, 0 without one
}

func updatePhone(args []string) int {
	u, err := parseUpdate(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, updateUsage)
		return 0
	}
	if err != nil {
		fail(err)
		fmt.Fprintln(stderr, `Run "bok update -h" for the usage.`)
		return exitUsage
	}
	code, err := u.run()
	if errors.Is(err, errSameFile) {
		fail(err)
		return exitUsage
	}
	if err != nil {
		return fail(err)
	}
	return code
}

func parseUpdate(args []string) (*update, error) {
	u := &update{}
	fs := flag.NewFlagSet("bok update", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&u.cert, "cert", "", "")
	fs.StringVar(&u.groups, "groups", "", "")
	fs.StringVar(&u.enrollOptions.template, "template", "", "")
	fs.StringVar(&u.out, "out", "", "")
	fs.DurationVar(&u.duration, "duration", defaultDuration, "")
	fs.DurationVar(&u.renewAfter, "renew-after", defaultRenewal, "")
	fs.StringVar(&u.caCert, "ca-crt", "ca.crt", "")
	fs.StringVar(&u.caKey, "ca-key", "ca.key", "")
	fs.StringVar(&u.passphraseFile, "ca-passphrase-file", "", "")
	fs.StringVar(&u.keys, "keys", "keys", "")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	hasGroups := false
	fs.Visit(func(f *flag.Flag) { hasGroups = hasGroups || f.Name == "groups" })
	switch {
	case fs.NArg() > 0:
		return nil, errors.New("update accepts no arguments")
	case u.cert == "":
		return nil, errors.New("-cert is missing")
	case !hasGroups:
		// The groups in the file would be the wrong ones if somebody has put back an older certificate.
		return nil, errors.New("-groups is missing, an empty value means none")
	case u.enrollOptions.template == "":
		return nil, errors.New("-template is missing")
	case u.out == "":
		return nil, errors.New("-out is missing")
	case !strings.HasSuffix(u.out, updateEnding):
		return nil, errors.New("-out: the name must end in " + updateEnding)
	case u.renewAfter <= 0:
		return nil, errors.New("-renew-after: must be positive")
	case u.duration <= u.renewAfter:
		return nil, errors.New("-duration: must be longer than -renew-after")
	}
	return u, nil
}

// run does everything in the order of DESIGN 17.5 and returns the exit code.
func (u *update) run() (int, error) {
	// Before anything is read. Otherwise two calls could add a certificate to the same record, and one of
	// them would be lost, so that nobody could block it.
	if err := u.findRecord(); err != nil {
		return 0, err
	}
	unlock, err := lockForUpdate(u.recordPath, u.out)
	if err != nil {
		return 0, err
	}
	defer unlock()
	u.now = time.Now().Truncate(time.Second)

	if err := u.readRecord(); err != nil {
		return 0, err
	}
	if err := u.readCommonFiles(); err != nil {
		return 0, err
	}
	if err := u.checkCAs(); err != nil {
		return 0, err
	}
	if err := u.checkPresent(); err != nil {
		return 0, err
	}
	if err := u.determineContent(); err != nil {
		return 0, err
	}
	created, isDone := u.readLast()
	if isDone {
		u.warnEnd()
		fmt.Fprintf(stdout, "Nothing to do: %s, certificate valid until %s\n", u.out, minutes(u.content.NotAfter))
		return exitNothing, nil
	}
	if created.After(u.now.Add(aheadLimit)) {
		return 0, fmt.Errorf("clock: the last package was made at %s, more than a day in the future", minutes(time.Unix(u.last, 0)))
	}
	warnings, err := u.checkSettings()
	if err != nil {
		return 0, err
	}
	for _, w := range warnings {
		warn(w)
	}
	u.warnEnd()

	key, err := u.openKey()
	if err != nil {
		return 0, err
	}
	crt := u.record[0]
	if u.isNew {
		if crt, err = u.content.Sign(u.cas[0], cert.Curve_CURVE25519, key); err != nil {
			return 0, fmt.Errorf("certificate: %w", err)
		}
	}
	p := u.reply(crt, created)
	data, err := enroll.SealUpdate(p, u.record[0], key)
	if err != nil {
		return 0, err
	}
	return 0, u.write(crt, p, data)
}

func (u *update) reply(crt cert.Certificate, created time.Time) *enroll.Reply {
	return &enroll.Reply{Created: created, CAs: u.cas, Cert: crt, NetworkKeys: u.networkKeys, Config: u.template}
}

func warn(text string) { fmt.Fprintf(stderr, "Warning: %s\n", text) }

// checkPresent makes sure that the values of the present certificate are right, because a new one gets
// them, and that the phone can still connect with it. The older ones can come from an earlier CA.
func (u *update) checkPresent() error {
	present := u.record[0]
	if u.now.Before(present.NotBefore()) {
		return errors.New("clock: behind the present certificate. If the clock was wrong before, remove the first certificate from " +
			u.cert + " and block it")
	}
	pool := cert.NewCAPool()
	for _, ca := range u.cas {
		pool.AddCA(ca) // checkCAs has accepted them
	}
	if _, err := pool.VerifyCertificate(present.NotBefore(), present); err != nil {
		return fmt.Errorf("certificate: was not issued by a CA in %s", u.caCert)
	}
	if present.Expired(u.now) {
		return errors.New("certificate: expired, this node needs an invitation")
	}
	if slices.Contains(u.blocked(), fingerprintOf(present)) {
		return errors.New("certificate: is on the block list of the template")
	}
	return nil
}

// determineContent decides whether a new certificate is needed, and sets the content of the one that the
// package gets. Each certificate more would have to be blocked after a loss.
func (u *update) determineContent() error {
	present, ca := u.record[0], u.cas[0]
	groups, err := parseGroups(u.groups)
	if err != nil {
		return err
	}
	if err := checkVersion(ca, present.Networks()); err != nil {
		return err
	}
	// Without the mark that the duration was given, the end of the CA is the limit. A timer passes the same
	// value in the last year of the CA as before.
	if err := u.setContent(present.Name(), slices.Clone(present.Networks()), groups, present.PublicKey()); err != nil {
		return err
	}
	u.content.UnsafeNetworks = slices.Clone(present.UnsafeNetworks())

	fingerprint, err := ca.Fingerprint()
	if err != nil {
		return fmt.Errorf("CA certificate: %w", err)
	}
	isOld := u.now.Sub(present.NotBefore()) > u.renewAfter
	// Close to the end of the CA, a new certificate would end with it as well, and nothing is gained.
	gainsNothing := u.isLimited() && !u.content.NotAfter.After(present.NotAfter())
	u.isNew = !sameSet(groups, present.Groups()) || present.Issuer() != fingerprint || isOld && !gainsNothing
	if !u.isNew {
		u.existing = present
		u.content.Version, u.content.Groups = present.Version(), present.Groups()
		u.content.NotBefore, u.content.NotAfter = present.NotBefore(), present.NotAfter()
	}
	return nil
}

// isLimited reports whether the CA ends before the time that was asked for.
func (u *update) isLimited() bool { return u.now.Add(u.duration).After(u.cas[0].NotAfter()) }

// warnEnd warns about the end of the certificate in the package.
func (u *update) warnEnd() {
	ca, present := u.cas[0], u.record[0]
	switch end := u.content.NotAfter; {
	case u.isLimited():
		// Also for a certificate that ends a second before the CA, as bok-cert makes them.
		if ca.NotAfter().Sub(end) <= time.Second {
			warn(fmt.Sprintf("the certificate ends with the CA %s on %s, before the validity that was asked for", quotedASCII(ca.Name()), minutes(end)))
		}
	case u.isNew && end.Before(present.NotAfter()):
		warn(fmt.Sprintf("the new certificate ends before the present one, on %s instead of %s", minutes(end), minutes(present.NotAfter())))
	}
}

// checkSettings checks the template and returns the warnings about it.
func (u *update) checkSettings() ([]string, error) {
	warnings, err := u.checkTemplate()
	if err != nil {
		return nil, err
	}
	c, err := loadTemplate(u.template)
	if err != nil {
		return nil, err
	}
	// The phone refuses it, because it must not write more into its log than its user expects.
	if c.IsSet("logging") {
		return nil, errors.New("template: logging must not be set")
	}
	settings, err := bokconfig.ParseUpdates([]byte(u.template))
	if err != nil {
		return nil, fmt.Errorf("template: %w", err)
	}
	if !settings.IsFetchSet {
		return nil, errors.New("template: bok_updates.fetch is missing, the node would never ask again. " +
			"Set it to true, or to false to end its updates")
	}
	if !settings.Fetch {
		warnings = append(warnings, "bok_updates.fetch is false, this is the last package that the node takes")
	}
	return warnings, nil
}

// openKey returns the private key of the first CA. The passphrase never comes from a terminal.
func (u *update) openKey() (ed25519.PrivateKey, error) {
	key, _, _, err := cert.UnmarshalSigningPrivateKeyFromPEM(u.caKeyText)
	if errors.Is(err, cert.ErrPrivateKeyEncrypted) {
		var passphrase []byte
		if passphrase, err = u.passphrase(); err != nil {
			return nil, err
		}
		if len(passphrase) == 0 {
			return nil, errors.New("CA key: needs a passphrase")
		}
		if _, key, _, err = cert.DecryptAndUnmarshalSigningPrivateKey(passphrase, slices.Clone(u.caKeyText)); err != nil {
			return nil, errWrongPassphrase
		}
	}
	if err != nil {
		return nil, err
	}
	return u.checkCAKey(key)
}

func (u *update) passphrase() ([]byte, error) {
	if u.passphraseFile == "" {
		return []byte(os.Getenv(passphraseVariable)), nil
	}
	text, err := bokconfig.ReadSecretFile(u.passphraseFile)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", u.passphraseFile, err)
	}
	line, _, _ := strings.Cut(string(text), "\n")
	return []byte(strings.TrimSuffix(line, "\r")), nil
}
