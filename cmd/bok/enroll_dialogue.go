//go:build linux

package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/tigrino/bok/internal/codec"
	"github.com/tigrino/bok/internal/enroll"
)

const maxAttempts = 3

// showSummary shows what is about to be signed, on the terminal or without one on stderr,
// so that it is always visible next to the question.
func (e *enrolment) showSummary(warnings []string) error {
	var b strings.Builder
	line := func(label, text string) { fmt.Fprintf(&b, "%-11s%s\n", label, text) }
	// The same characters again as numbers, because different names can look the same.
	quoted := func(label string, names ...string) {
		plain, numbers := make([]string, len(names)), make([]string, len(names))
		for i, name := range names {
			plain[i], numbers[i] = strconv.Quote(name), strconv.QuoteToASCII(name)
		}
		line(label, strings.Join(plain, ", "))
		if strings.ContainsFunc(strings.Join(names, ""), func(r rune) bool { return r > unicode.MaxASCII }) {
			line("", strings.Join(numbers, ", "))
		}
	}

	if e.existing != nil {
		b.WriteString("Existing certificate, no new one is signed\n")
	}
	quoted("Name:", e.content.Name)
	networks := make([]string, len(e.content.Networks))
	for i, network := range e.content.Networks {
		networks[i] = network.String()
	}
	line("Networks:", strings.Join(networks, ", "))
	if len(e.content.Groups) == 0 {
		line("Groups:", "none")
	} else {
		quoted("Groups:", e.content.Groups...)
	}
	line("Valid:", minutes(e.content.NotBefore)+" to "+minutes(e.content.NotAfter))
	fingerprints := make([]string, len(e.networkKeys))
	for i, secret := range e.networkKeys {
		key, err := codec.Derive(secret)
		if err != nil {
			return fmt.Errorf("%s: %w", e.keys, err)
		}
		fingerprints[i] = key.Fingerprint()
	}
	line("Keys:", strings.Join(fingerprints, ", "))
	name := enroll.DisplayName(e.cas[0].Name())
	code := enroll.CACheck(e.cas[0])
	if code == "" || e.request.Check() == "" {
		return errors.New("the codes cannot be calculated")
	}
	quotedName := strconv.Quote(name)
	line("CA:", quotedName+", code "+code)
	if numbers := strconv.QuoteToASCII(name); numbers != quotedName {
		line("", numbers)
	}
	for _, warning := range warnings {
		b.WriteString("Warning: " + warning + "\n")
	}
	if e.terminal == nil {
		_, err := fmt.Fprint(stderr, b.String())
		return err
	}
	return e.terminal.print(b.String())
}

func minutes(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

const instructions = `
Ask the user for the code on the phone, by telephone or in person, not the way the
request came. If the phone does not know this network yet, read the code of the CA to
the user.
`

// compareCode never shows the expected code, not even after a wrong answer. Otherwise it
// would be tempting to copy it.
func (e *enrolment) compareCode() error {
	wrong := errors.New("the code does not belong to this request, nothing was signed")
	expected := e.request.Check()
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
		answer, pasted, err := e.terminal.ask("Code on the phone: ")
		if err != nil {
			return err
		}
		switch {
		case pasted:
			// A pasted message could begin with the code of an attacker.
			e.terminal.print("There was more input behind this line, so it does not count. Type the code.\n")
		case strings.TrimSpace(answer) == "":
			return errors.New("no code, nothing was signed")
		case enroll.SameCheck(expected, answer):
			return nil
		default:
			e.terminal.print("This is not the code of the request.\n")
		}
	}
	return wrong
}
