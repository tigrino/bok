//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/slackhq/nebula/cert"
	"github.com/tigrino/bok/internal/codec"
	bokconfig "github.com/tigrino/bok/internal/config"
	"github.com/tigrino/bok/internal/enroll"
)

const maxAttempts = 3

const pastedText = "There was more input behind this line, so it does not count. "

// displayable reports whether a name reaches the terminal as it is. The filter for the output
// would hide a name that looks like a secret, and somebody would sign what he cannot see.
func displayable(name string) bool {
	for _, form := range []string{strconv.Quote(name), strconv.QuoteToASCII(name)} {
		if string(bokconfig.Clean([]byte(form))) != form {
			return false
		}
	}
	return true
}

// summary collects the lines that describe what is about to be signed.
type summary struct {
	lines []string
	// complete becomes false if the filter would change a line. The lines must not be shown
	// then.
	complete bool
}

const labelWidth = 11

func (s *summary) add(label, text string) {
	line := fmt.Sprintf("%-*s%s", labelWidth, label, text)
	// Each line on its own, so that none can hide another one.
	s.complete = s.complete && string(bokconfig.Clean([]byte(line))) == line
	s.lines = append(s.lines, line)
}

// addNames shows names in quotes. If there are characters outside ASCII, each name has a
// line of its own, because letters that are written from right to left would change the order
// of names in one line. Another line shows the same characters as numbers, because different
// names can look the same.
func (s *summary) addNames(label string, names []string) {
	quoted := make([]string, len(names))
	plain := true
	for i, name := range names {
		quoted[i] = strconv.Quote(name)
		plain = plain && strconv.QuoteToASCII(name) == quoted[i]
	}
	if plain {
		s.add(label, strings.Join(quoted, ", "))
		return
	}
	for i, name := range names {
		s.add(label, quoted[i])
		if numbers := strconv.QuoteToASCII(name); numbers != quoted[i] {
			s.add("", numbers)
		}
		label = ""
	}
}

// summary returns an error if something that is about to be signed cannot be shown.
func (e *enrolment) summary(warnings []string) ([]string, error) {
	s := &summary{complete: true}
	if e.existing != nil {
		s.lines = append(s.lines, "Existing certificate, no new one is signed")
	}
	if err := e.describe(s); err != nil {
		return nil, err
	}
	s.addNetworkCode(e.cas)
	return s.finish(warnings)
}

// describe adds the content of the certificate, the network keys and the CAs.
func (e *enrolment) describe(s *summary) error {
	s.addNames("Name:", []string{e.content.Name})
	s.add("Networks:", joined(e.content.Networks))
	if len(e.content.UnsafeNetworks) > 0 {
		s.add("Unsafe:", joined(e.content.UnsafeNetworks))
	}
	if len(e.content.Groups) == 0 {
		s.add("Groups:", "none")
	} else {
		s.addNames("Groups:", e.content.Groups)
	}
	s.add("Valid:", minutes(e.content.NotBefore)+" to "+minutes(e.content.NotAfter))
	fingerprints := make([]string, len(e.networkKeys))
	for i, secret := range e.networkKeys {
		key, err := codec.Derive(secret)
		if err != nil {
			return fmt.Errorf("%s: %w", e.keys, err)
		}
		fingerprints[i] = key.Fingerprint()
	}
	s.add("Keys:", strings.Join(fingerprints, ", "))
	return s.addTrusted(e.cas)
}

// finish adds the warnings.
func (s *summary) finish(warnings []string) ([]string, error) {
	if !s.complete {
		return nil, errNotShown
	}
	for _, warning := range warnings {
		s.lines = append(s.lines, string(bokconfig.Clean([]byte("Warning: "+warning))))
	}
	return s.lines, nil
}

// addCAs shows all CAs and the code of the first one, which the app calls the code of the
// network. The user of a new phone types it.
func (s *summary) addCAs(cas []cert.Certificate) error {
	if err := s.addTrusted(cas); err != nil {
		return err
	}
	s.addNetworkCode(cas)
	return nil
}

func (s *summary) addNetworkCode(cas []cert.Certificate) {
	if len(cas) > 0 {
		s.lines = append(s.lines, networkCodeLabel+enroll.CACheck(cas[0]))
	}
}

// addTrusted shows all CAs, because the phone will trust all of them.
func (s *summary) addTrusted(cas []cert.Certificate) error {
	role := "signs"
	for i, ca := range cas {
		code := enroll.CACheck(ca)
		if code == "" {
			return errNoCode
		}
		name := enroll.DisplayName(ca.Name())
		shown := strconv.Quote(name)
		if !displayable(name) {
			// Without quotes, so that no name can look like this.
			name, shown = "", "name cannot be shown"
		}
		if i > 0 {
			role = "code " + code + ", also trusted"
		}
		s.add("CA:", shown+", "+role)
		if numbers := strconv.QuoteToASCII(name); name != "" && numbers != shown {
			s.add("", numbers)
		}
	}
	return nil
}

// networkCodeLabel uses the name that the user of the phone sees in the app.
const networkCodeLabel = "Code of the network: "

var (
	errNoCode   = errors.New("the codes cannot be calculated")
	errNotShown = errors.New("certificate: contains a name that cannot be shown")
)

func joined(networks []netip.Prefix) string {
	texts := make([]string, len(networks))
	for i, network := range networks {
		texts[i] = network.String()
	}
	return strings.Join(texts, ", ")
}

// showSummary shows the summary on the terminal, or without one on stderr, so that it is
// always visible next to the question.
func (e *enrolment) showSummary(warnings []string) error {
	lines, err := e.summary(warnings)
	if err != nil {
		return err
	}
	return e.showLines(lines, instructions)
}

// showLines shows the lines in front of a question. between is the text that follows them.
func (e *enrolment) showLines(lines []string, between string) error {
	if e.terminal == nil {
		for _, line := range lines {
			if _, err := fmt.Fprintln(stderr, line); err != nil {
				return err
			}
		}
		return nil
	}
	width, height := e.terminal.size()
	var rows []string
	for _, line := range lines {
		rows = append(rows, wrap(line, width)...)
	}
	for _, row := range rows {
		if err := e.terminal.printRow(row); err != nil {
			return err
		}
	}
	// The text in front of the question follows, and the question itself.
	needed := len(rows) + 1
	for line := range strings.Lines(between) {
		// The terminal breaks these lines.
		needed += 1 + max(0, len(line)-2)/max(1, width)
	}
	if height > 0 && needed > height {
		return e.terminal.print(fmt.Sprintf("\nThe window has %d lines, but this needs %d. Scroll up and read all of it.\n", height, needed))
	}
	return nil
}

// wrap breaks a line itself. The terminal would continue at the left edge, and a name with
// the right length could then look like another line of the summary.
func wrap(line string, width int) []string {
	// A window that is too narrow for it gets the line as it is.
	if width < 2*labelWidth {
		return []string{line}
	}
	var rows []string
	row, used := strings.Builder{}, 0
	for _, r := range line {
		cells := 1
		if r > unicode.MaxASCII {
			cells = 2 // or less, but then the row only ends too early
		}
		if used+cells > width {
			rows = append(rows, row.String())
			row.Reset()
			row.WriteString(strings.Repeat(" ", labelWidth))
			used = labelWidth
		}
		row.WriteRune(r)
		used += cells
	}
	return append(rows, row.String())
}

func minutes(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

const instructions = `
Ask the user for the code on the phone, by telephone or in person, not the way
the request came. If the phone does not know this network yet, read the code of
the network to the user in the same call.
`

// networkCodeText stands at the end, because the app asks for the code when the reply has
// arrived.
const networkCodeText = `If the phone does not know this network yet, the app asks for this code. Read
it to the user by telephone or in person, never send it in a message.
`

// compareCode never shows the expected code, not even after a wrong answer. Otherwise it
// would be tempting to copy it.
func (e *enrolment) compareCode() error {
	wrong := errors.New("the code does not belong to this request, nothing was signed")
	expected := e.request.Check()
	if expected == "" {
		return errNoCode
	}
	if e.given["check"] {
		if !enroll.SameCheck(expected, e.check) {
			return wrong
		}
		return nil
	}
	if e.terminal == nil {
		return errors.New("no terminal for the question, use -check")
	}
	if err := e.terminal.print(instructions); err != nil {
		return err
	}
	for range maxAttempts {
		answer, pasted, err := e.terminal.ask("Code on the phone: ", false)
		if err != nil {
			return err
		}
		switch {
		case pasted:
			// A pasted message could begin with the code of an attacker.
			e.terminal.print(pastedText + "Type the code.\n")
		case len(bytes.TrimSpace(answer)) == 0:
			return errors.New("no code, nothing was signed")
		case enroll.SameCheck(expected, string(answer)):
			return nil
		default:
			e.terminal.print("This is not the code of the request.\n")
		}
	}
	return wrong
}
