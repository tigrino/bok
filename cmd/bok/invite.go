//go:build linux

package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/tigrino/bok/internal/enroll"
	"golang.org/x/sys/unix"
)

const inviteUsage = `Usage: bok invite [FLAGS] NAME
       bok invite -settings [-config PATH]
       bok invite -list

Creates the private key and the certificate of a phone and shows everything that it needs as
a sequence of small QR codes. Whoever photographs them can join as this phone.

Flags:
  -file FILE       write an encrypted file and show its password, instead of the QR codes
  -networks LIST   VPN addresses of the phone with prefix length, separated by commas
                   (default: the next free address)
  -groups LIST     groups of the phone, separated by commas (default: none, or those of
                   the earlier certificate, which an empty value removes)
  -duration TIME   validity of the certificate from now on, for example 2160h
                   (default 8760h, at most until the CA ends)
  -template FILE   configuration for the phone, without keys and certificates
                   (default phone.yml)
  -ca-crt FILE     CA certificates for the phone, 1 to 4, the first one signs
                   (default ca.crt)
  -ca-key FILE     private key of the first CA certificate (default ca.key)
  -keys FILE       network keys for the phone, as in a key file (default keys)

The certificates are kept in the directory "phones". A name that has a certificate there
gets a new one with the same address and groups.

  -settings        print a configuration for phones, taken from the one of a node:
                   sudo bok invite -settings > phone.yml
  -config PATH     with -settings: configuration of the node
                   (default ` + defaultConfigName + `)
  -list            list the certificates in "phones" with their fingerprints
`

const (
	defaultTemplate = "phone.yml"
	phonesDirectory = "phones"
)

// invitation is one call of "bok invite NAME". It contains secrets and must not be printed.
type invitation struct {
	enrolment
	name string
	file string // empty for QR codes

	known   []issued // all certificates that were found
	earlier []issued // those of this phone
	// unsafeLost: the earlier certificate has unsafe networks, which are not taken over.
	unsafeLost bool
	settings   *config.C // the template
}

// inviteOptions are the flags that select something else than an invitation.
type inviteOptions struct {
	settings, list bool
	config         string
}

func invitePhone(args []string) int {
	i, o, err := parseInvite(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, inviteUsage)
		return 0
	}
	if err != nil {
		code := fail(err)
		fmt.Fprintln(stderr, `Run "bok invite -h" for the usage.`)
		return code
	}
	switch {
	case o.settings:
		err = printSettings(o.config)
	case o.list:
		err = listPhones()
	default:
		err = i.runOnTerminal()
	}
	if err != nil {
		return fail(err)
	}
	return 0
}

func parseInvite(args []string) (*invitation, *inviteOptions, error) {
	i, o := &invitation{}, &inviteOptions{}
	i.given = make(map[string]bool)
	i.now = time.Now().Truncate(time.Second)
	flags := flag.NewFlagSet("bok invite", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&i.file, "file", "", "")
	flags.StringVar(&i.networks, "networks", "", "")
	flags.StringVar(&i.groups, "groups", "", "")
	flags.DurationVar(&i.duration, "duration", defaultDuration, "")
	flags.StringVar(&i.enrollOptions.template, "template", defaultTemplate, "")
	flags.StringVar(&i.caCert, "ca-crt", "ca.crt", "")
	flags.StringVar(&i.caKey, "ca-key", "ca.key", "")
	flags.StringVar(&i.keys, "keys", "keys", "")
	flags.BoolVar(&o.settings, "settings", false, "")
	flags.StringVar(&o.config, "config", "", "")
	flags.BoolVar(&o.list, "list", false, "")

	var names []string
	for rest := args; ; {
		if err := flags.Parse(rest); err != nil {
			return nil, nil, err
		}
		if flags.NArg() == 0 {
			break
		}
		// The flags may continue behind the name.
		names, rest = append(names, flags.Arg(0)), flags.Args()[1:]
	}
	flags.Visit(func(f *flag.Flag) { i.given[f.Name] = true })

	others := len(i.given) + len(names)
	switch {
	case o.settings:
		if i.given["config"] {
			others--
		}
		if others > 1 {
			return nil, nil, errors.New("-settings accepts only -config")
		}
		return i, o, nil
	case o.list:
		if others > 1 {
			return nil, nil, errors.New("-list accepts nothing else")
		}
		return i, o, nil
	case i.given["config"]:
		return nil, nil, errors.New("-config needs -settings")
	case len(names) != 1:
		return nil, nil, errors.New("invite needs one name for the phone")
	case i.given["file"] && i.file == "":
		return nil, nil, errors.New("-file needs a name")
	}
	i.name = names[0]
	if !enroll.ValidName(i.name) || !displayable(i.name) {
		return nil, nil, errors.New("name: not allowed")
	}
	return i, o, nil
}

func (i *invitation) runOnTerminal() error {
	if i.terminal = openTerminal(); i.terminal == nil {
		return errors.New("invite needs a terminal")
	}
	i.signals = watchSignals(i.terminal)
	defer i.terminal.close()
	return i.run()
}

// run does everything in the order of DESIGN 14.3. Nothing is signed before the question was
// answered, and nothing secret is shown or written before the certificate is on the disk.
func (i *invitation) run() error {
	if err := i.readFiles(); err != nil {
		return err
	}
	i.terminal.prepare()
	unlock, err := lockPhones()
	if err != nil {
		return err
	}
	defer unlock()

	if err := i.checkCAs(); err != nil {
		return err
	}
	if err := i.determineContent(); err != nil {
		return err
	}
	warnings, err := i.checkTemplate()
	if err != nil {
		return err
	}
	var known, phones []cert.Certificate
	for _, c := range i.known {
		known = append(known, c.crt)
		if c.phone {
			phones = append(phones, c.crt)
		}
	}
	warnings = slices.Concat(warnings, i.nameWarnings(known), i.groupWarning(phones))
	if err := i.rehearse(); err != nil {
		return err
	}
	lines, err := i.summary(warnings)
	if err != nil {
		return err
	}
	if err := i.showLines(lines, ""); err != nil {
		return err
	}
	if err := i.confirm(); err != nil {
		return err
	}
	caKey, err := i.openCAKey()
	if err != nil {
		return err
	}

	i.signals.check()
	nodeKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	i.content.PublicKey = nodeKey.PublicKey().Bytes()
	crt, err := i.content.Sign(i.cas[0], cert.Curve_CURVE25519, caKey)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	complete := i.complete(&identity{i.cas[0], crt, caKey, nodeKey})
	if i.file != "" {
		text, password, err := complete.SealFile(caKey)
		if err != nil {
			return err
		}
		return i.deliverFile(crt, text, password)
	}
	text, err := complete.Text(caKey)
	if err != nil {
		return err
	}
	parts, err := enroll.Parts(text)
	if err != nil {
		return err
	}
	name, err := i.keep(crt)
	if err != nil {
		return err
	}
	unlock()
	// Before the codes, so that it is there however the display ends.
	fmt.Fprintf(stdout, "Certificate: %s\n%s", name, advice)
	i.signals.endWriting()
	return i.terminal.showParts(parts)
}

const advice = "If somebody else could have seen the codes, first block this certificate on all lighthouses, then change the network key.\n"

func (i *invitation) readFiles() error {
	if !i.given["template"] {
		info, err := os.Stat(defaultTemplate)
		// The shell leaves an empty file if the command that creates it fails.
		if errors.Is(err, fs.ErrNotExist) || err == nil && info.Size() == 0 {
			return errors.New(defaultTemplate + ": missing or empty, create it once with: sudo bok invite -settings > " + defaultTemplate)
		}
	}
	return i.readCommonFiles()
}

// lockPhones creates the directory for the certificates if necessary. Two programs at the same
// time could otherwise give out the same address.
func lockPhones() (unlock func(), err error) {
	if err := os.Mkdir(phonesDirectory, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("%s: %w", phonesDirectory, reason(err))
	}
	f, err := os.OpenFile(phonesDirectory, os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", phonesDirectory, reason(err))
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errors.New("another bok invite is running")
		}
		return nil, fmt.Errorf("%s: %w", phonesDirectory, err)
	}
	return func() { f.Close() }, nil
}

// complete adds everything else to the certificate and the key of the phone.
func (i *invitation) complete(own *identity) *enroll.Invitation {
	return &enroll.Invitation{
		Reply: enroll.Reply{
			Created:     time.Now(),
			CAs:         append([]cert.Certificate{own.ca}, i.cas[1:]...),
			Cert:        own.crt,
			NetworkKeys: i.networkKeys,
			Config:      i.template,
		},
		NodeKey: [32]byte(own.nodeKey.Bytes()),
	}
}

// rehearse creates an invitation of the same size with temporary keys. It finds everything
// that the phone would refuse, and whether the result can be shown or written.
func (i *invitation) rehearse() error {
	own, err := i.temporaryIdentity()
	if err != nil {
		return err
	}
	text, err := i.complete(own).Text(own.caKey)
	if err != nil {
		return err
	}
	if i.file != "" {
		if err := checkNewFiles(i.file); err != nil {
			return err
		}
		if err := unix.Access(filepath.Dir(i.file), unix.W_OK|unix.X_OK); err != nil {
			return fmt.Errorf("%s: %w", i.file, err)
		}
		return nil
	}
	if _, err := enroll.Parts(text); err != nil {
		return err
	}
	if name := os.Getenv("TERM"); name == "" || name == "dumb" {
		return errors.New("this terminal cannot show QR codes, use -file")
	}
	if width, height := i.terminal.size(); width < displayWidth || height < displayHeight {
		return fmt.Errorf("the window has %d x %d characters, the QR codes need %d x %d", width, height, displayWidth, displayHeight)
	}
	return nil
}

func (i *invitation) summary(warnings []string) ([]string, error) {
	s := &summary{complete: true}
	if len(i.earlier) == 0 {
		s.lines = append(s.lines, "Invitation for a new phone")
	} else {
		s.lines = append(s.lines, "Invitation for a phone that already has a certificate")
	}
	if err := i.describe(s); err != nil {
		return nil, err
	}
	if err := i.addEarlier(s); err != nil {
		return nil, err
	}
	reached, private := i.lighthouses()
	for _, line := range reached {
		s.add("Reached:", line)
	}
	if i.unsafeLost {
		warnings = append(slices.Clone(warnings), "the earlier certificate has unsafe networks, the new one has none")
	}
	if private {
		warnings = append(slices.Clone(warnings), "the lighthouses only have private addresses, the phone cannot connect from the Internet")
	}
	return s.finish(warnings)
}

// addEarlier shows the latest certificate that the phone could still use, and how many there
// are. A line for each of them would push the name and the addresses out of the window.
func (i *invitation) addEarlier(s *summary) error {
	var valid []issued
	for _, c := range i.earlier {
		if !c.crt.Expired(i.now) {
			valid = append(valid, c)
		}
	}
	if len(valid) == 0 {
		return nil
	}
	latest := slices.MaxFunc(valid, func(a, b issued) int { return a.crt.NotBefore().Compare(b.crt.NotBefore()) })
	fingerprint, err := latest.crt.Fingerprint()
	if err != nil {
		return fmt.Errorf("%s: %w", latest.file, err)
	}
	label := "Earlier:"
	if len(valid) > 1 {
		s.add(label, fmt.Sprintf("%d certificates are still valid, see bok invite -list. The latest:", len(valid)))
		label = ""
	}
	s.add(label, fingerprint+", valid until "+minutes(latest.crt.NotAfter()))
	return nil
}

// confirm needs a word, because Enter alone looks the same as a terminal that is gone.
func (i *invitation) confirm() error {
	answer, pasted, err := i.terminal.ask("Type yes to sign: ", false)
	if err != nil {
		return err
	}
	if pasted || !bytes.Equal(bytes.TrimSpace(answer), []byte("yes")) {
		return errors.New("stopped, nothing was signed")
	}
	return nil
}

// keep writes the certificate, whose fingerprint is needed if the phone is lost. No signal
// has an effect from now on.
func (i *invitation) keep(crt cert.Certificate) (name string, err error) {
	text, err := crt.MarshalPEM()
	if err != nil {
		return "", fmt.Errorf("certificate: %w", err)
	}
	fingerprint, err := crt.Fingerprint()
	if err != nil {
		return "", fmt.Errorf("certificate: %w", err)
	}
	name = filepath.Join(phonesDirectory, fingerprint+".crt")
	i.signals.beginWriting()
	return name, createFile(name, text)
}

func (i *invitation) deliverFile(crt cert.Certificate, text, password string) error {
	name, err := i.keep(crt)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Certificate: %s\n", name)
	if err := createFile(i.file, []byte(text)); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Invitation:  %s, %d characters\n", i.file, len(text))
	return i.terminal.print("Password:    " + password + "\n" +
		"Read the password to the user by telephone or in person, never send it in a message.\n")
}

// listPhones prints one line for each certificate.
func listPhones() error {
	known, err := readPhones()
	if err != nil {
		return err
	}
	slices.SortStableFunc(known, func(a, b issued) int {
		if order := strings.Compare(a.crt.Name(), b.crt.Name()); order != 0 {
			return order
		}
		return a.crt.NotAfter().Compare(b.crt.NotAfter())
	})
	for _, c := range known {
		fingerprint, err := c.crt.Fingerprint()
		if err != nil {
			return fmt.Errorf("%s: %w", c.file, err)
		}
		if _, err := fmt.Fprintf(stdout, "%s  %s  until %s  %s\n", quotedASCII(c.crt.Name()), joined(c.crt.Networks()), minutes(c.crt.NotAfter()), fingerprint); err != nil {
			return err
		}
	}
	return nil
}
