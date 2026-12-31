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
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/tigrino/bok/internal/codec"
	"github.com/tigrino/bok/internal/enroll"
	"golang.org/x/term"
)

// defaultDuration is the validity of a certificate, if the CA does not end earlier.
const defaultDuration = 8760 * time.Hour

const enrollUsage = `Usage: bok enroll -template FILE -out FILE (-networks LIST | -cert FILE) [FLAGS] REQUEST

Answers the request of a phone: signs a certificate and creates the reply, which only this
phone can read. REQUEST is a file with the text from the phone, or - for a pipe. Never
paste that text into a terminal, it comes from somebody else.

Flags:
  -template FILE   configuration for the phone, without keys and certificates
  -out FILE        file for the reply, the new certificate goes to FILE.crt
  -networks LIST   VPN addresses of the phone with prefix length, separated by commas
  -groups LIST     groups of the phone, separated by commas
  -name NAME       name in the certificate (default: the name in the request)
  -duration TIME   validity of the certificate from now on, for example 2160h
                   (default 8760h, at most until the CA ends)
  -cert FILE       existing certificate of this phone, instead of a new one
  -ca-crt FILE     CA certificates for the phone, 1 to 4, the first one signs
                   (default ca.crt)
  -ca-key FILE     private key of the first CA certificate (default ca.key)
  -keys FILE       network keys for the phone, as in a key file (default keys)
  -check CODE      code of the request, instead of the question for it, only together
                   with -name or -cert
  -qr              also show the reply as a QR code
`

// enrollOptions are the flags of "bok enroll" as they were given.
type enrollOptions struct {
	request, template, out, networks, groups, name, cert, caCert, caKey, keys, check string

	duration time.Duration
	qr       bool
	given    map[string]bool // names of the flags on the command line
}

// enrolment is one call of "bok enroll". It contains secrets and must not be printed.
type enrolment struct {
	enrollOptions
	now      time.Time // whole seconds, like the times in a certificate
	terminal *terminal // nil if there is none
	signals  *signals

	request     *enroll.Request
	cas         []cert.Certificate // the first one signs
	caKeyText   []byte             // PEM, possibly encrypted
	keysText    string
	networkKeys [][codec.KeyLen]byte
	template    string
	existing    cert.Certificate // from -cert, otherwise nil

	// content of the new certificate, or that of the existing one
	content cert.TBSCertificate
}

func enrollPhone(args []string) int {
	o, err := parseEnroll(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, enrollUsage)
		return 0
	}
	if err != nil {
		code := fail(err)
		fmt.Fprintln(stderr, `Run "bok enroll -h" for the usage.`)
		return code
	}
	e := &enrolment{enrollOptions: *o, now: time.Now().Truncate(time.Second), terminal: openTerminal()}
	e.signals = watchSignals(e.terminal)
	// Also after an error, because a pasted message can contain commands for the shell.
	defer e.terminal.close()
	if err := e.run(); err != nil {
		return fail(err)
	}
	return 0
}

// networkCode shows the code that a phone asks for when it joins the network. The checks are
// those of "bok enroll", so that both show the same code or none.
func networkCode(name string) int {
	cas, err := readCAs(name)
	if err != nil {
		return fail(err)
	}
	e := &enrolment{now: time.Now(), cas: cas}
	if err := e.checkCAs(); err != nil {
		return fail(err)
	}
	s := &summary{complete: true}
	if err := s.addCAs(cas); err != nil {
		return fail(err)
	}
	if !s.complete {
		return fail(errNotShown)
	}
	// As in the summary, a long name must not look like another line in the window.
	width, _, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil {
		width = 0 // a file or a pipe
	}
	for _, line := range s.lines {
		for _, row := range wrap(line, width) {
			// Without the filter, like printRow: it would change nothing in the complete line.
			if _, err := os.Stdout.WriteString(row + "\n"); err != nil {
				return fail(err)
			}
		}
	}
	return 0
}

func parseEnroll(args []string) (*enrollOptions, error) {
	o := &enrollOptions{given: make(map[string]bool)}
	fs := flag.NewFlagSet("bok enroll", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.template, "template", "", "")
	fs.StringVar(&o.out, "out", "", "")
	fs.StringVar(&o.networks, "networks", "", "")
	fs.StringVar(&o.groups, "groups", "", "")
	fs.StringVar(&o.name, "name", "", "")
	fs.DurationVar(&o.duration, "duration", defaultDuration, "")
	fs.StringVar(&o.cert, "cert", "", "")
	fs.StringVar(&o.caCert, "ca-crt", "ca.crt", "")
	fs.StringVar(&o.caKey, "ca-key", "ca.key", "")
	fs.StringVar(&o.keys, "keys", "keys", "")
	fs.StringVar(&o.check, "check", "", "")
	fs.BoolVar(&o.qr, "qr", false, "")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	fs.Visit(func(f *flag.Flag) { o.given[f.Name] = true })

	if fs.NArg() != 1 {
		return nil, errors.New("enroll needs the file with the request as its last argument, or - for a pipe")
	}
	o.request = fs.Arg(0)
	if o.template == "" {
		return nil, errors.New("-template is missing")
	}
	if o.out == "" {
		return nil, errors.New("-out is missing")
	}
	if o.given["cert"] {
		for _, name := range []string{"networks", "groups", "name", "duration"} {
			if o.given[name] {
				return nil, fmt.Errorf("-cert and -%s exclude each other", name)
			}
		}
	} else if o.networks == "" {
		return nil, errors.New("-networks or -cert is missing")
	}
	// Without the question, nobody might look at the name that somebody else has chosen.
	if o.given["check"] && !o.given["name"] && !o.given["cert"] {
		return nil, errors.New("-check needs -name or -cert")
	}
	return o, nil
}

// run does everything in the order of DESIGN 13.7. Nothing is signed before the code was
// compared, and nothing written before everything else has succeeded.
func (e *enrolment) run() error {
	if err := e.readFiles(); err != nil {
		return err
	}
	e.terminal.prepare()
	if err := e.checkOutput(); err != nil {
		return err
	}
	if err := e.checkCAs(); err != nil {
		return err
	}
	if err := e.determineContent(); err != nil {
		return err
	}
	warnings, err := e.checkTemplate()
	if err != nil {
		return err
	}
	phones, nodes, unreadable := readableCertificates()
	warnings = slices.Concat(warnings, unreadable, e.nameWarnings(slices.Concat(phones, nodes)), e.groupWarning(phones))
	if err := e.showSummary(warnings); err != nil {
		return err
	}
	if err := e.compareCode(); err != nil {
		return err
	}
	caKey, err := e.openCAKey()
	if err != nil {
		return err
	}

	e.signals.check()
	crt := e.existing
	if crt == nil {
		if crt, err = e.content.Sign(e.cas[0], cert.Curve_CURVE25519, caKey); err != nil {
			return fmt.Errorf("certificate: %w", err)
		}
	}
	reply, err := e.seal(crt, caKey)
	if err != nil {
		return err
	}
	if err := e.write(crt, reply); err != nil {
		return err
	}
	if e.qr {
		showQR(reply)
	}
	// Behind the QR code, which could push it out of the window.
	fmt.Fprint(stdout, networkCodeLabel+enroll.CACheck(e.cas[0])+"\n"+networkCodeText)
	return nil
}

func (e *enrolment) seal(crt cert.Certificate, caKey ed25519.PrivateKey) (string, error) {
	return e.request.Seal(&enroll.Reply{
		Created:     time.Now(),
		CAs:         e.cas,
		Cert:        crt,
		NetworkKeys: e.networkKeys,
		Config:      e.template,
	}, caKey)
}
