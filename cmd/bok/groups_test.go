//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/slackhq/nebula/cert"
)

const noGroups = "Warning: no groups, although certificates in phones have some: %s. " +
	"Firewall rules for groups do not let this phone in. %s\n"

// grouped sets the groups, and the validity if from and to differ.
func grouped(from, to int, groups ...string) func(*cert.TBSCertificate) {
	return func(tbs *cert.TBSCertificate) {
		if from != to {
			days(from, to)(tbs)
		}
		tbs.Groups = groups
	}
}

// enrolWarnings returns the lines with warnings of "bok enroll" and leaves the certificate in "last".
func (o *office) enrolWarnings(args ...string) string {
	o.t.Helper()
	args = append(args, "-template", "phone.yml", "-out", "reply", "-check", o.phone.Check, "request.txt")
	_, stderr, code := o.run(o.command(args...))
	if code != 0 {
		o.t.Fatalf("%q: exit code %d, %s", args, code, stderr)
	}
	os.Remove(filepath.Join(o.dir, "reply"))
	os.Rename(filepath.Join(o.dir, "reply.crt"), filepath.Join(o.dir, "last"))
	return warningsIn(stderr)
}

func warningsIn(text string) (warnings string) {
	for line := range strings.Lines(text) {
		if strings.HasPrefix(line, "Warning") {
			warnings += line
		}
	}
	return warnings
}

func TestEnrollWithoutGroups(t *testing.T) {
	const use, sign = "Use -groups to set them.", "Sign a new certificate with -groups to set them."
	plain := []string{"-networks", "10.20.30.7/24", "-name", "tablet"}
	for name, c := range map[string]struct {
		prepare func(o *office)
		want    string // the groups in the warning
	}{
		"no directory":      {func(o *office) {}, ""},
		"other nodes":       {func(o *office) { o.issue("nas.crt", "nas", "10.20.30.5/24", grouped(0, 0, "servers")) }, ""},
		"phone, no groups":  {func(o *office) { o.issue("phones/a.crt", "a", "10.20.30.8/24", nil) }, ""},
		"phone with groups": {func(o *office) { o.issue("phones/a.crt", "a", "10.20.30.8/24", grouped(0, 0, "phones", "family")) }, `"family", "phones"`},
		"the same name":     {func(o *office) { o.issue("phones/a.crt", "tablet", "10.20.30.7/24", grouped(0, 0, "phones")) }, `"phones"`},
		"expired":           {func(o *office) { o.issue("phones/a.crt", "a", "10.20.30.8/24", grouped(-9, -1, "phones")) }, ""},
		"not valid yet":     {func(o *office) { o.issue("phones/a.crt", "a", "10.20.30.8/24", grouped(1, 9, "phones")) }, ""},
		"certificate of a CA": {func(o *office) {
			ca, _ := signCA(o.t, func(tbs *cert.TBSCertificate) { tbs.Groups = []string{"phones"} })
			os.Mkdir(filepath.Join(o.dir, "phones"), 0o700)
			o.write("phones/a.crt", pemOf(o.t, ca))
		}, ""},
		"another CA": {func(o *office) {
			other := newOffice(o.t, nil)
			other.issue("a.crt", "a", "10.20.30.8/24", grouped(0, 0, "phones"))
			os.Mkdir(filepath.Join(o.dir, "phones"), 0o700)
			o.write("phones/a.crt", other.read("a.crt"))
		}, ""},
		"blocked": {func(o *office) {
			fingerprint := o.issue("phones/a.crt", "a", "10.20.30.8/24", grouped(0, 0, "phones"))
			o.write("phone.yml", phoneTemplate+"pki: {blocklist: [' "+strings.ToUpper(fingerprint)+"']}\n")
		}, ""},
		"five": {func(o *office) {
			o.issue("phones/a.crt", "a", "10.20.30.8/24", grouped(0, 0, "e", "b", "d"))
			o.issue("phones/b.crt", "b", "10.20.30.9/24", grouped(0, 0, "a", "b", "ä"))
		}, `"a", "b", "d", "e", "\u00e4"`},
		"seven": {func(o *office) {
			o.issue("phones/a.crt", "a", "10.20.30.8/24", grouped(0, 0, "e", "b", "d", "f"))
			o.issue("phones/b.crt", "b", "10.20.30.9/24", grouped(0, 0, "a", "c", "ä"))
		}, `"a", "b", "c", "d", "e" and 2 more`},
		"equal after cleaning": {func(o *office) {
			o.issue("phones/a.crt", "a", "10.20.30.8/24", grouped(0, 0, "a\x1b", "a\n"))
		}, `"a\ufffd"`},
	} {
		t.Run(name, func(t *testing.T) {
			o := newOffice(t, oldCA)
			c.prepare(o)
			want, existing := "", ""
			if c.want != "" {
				want, existing = fmt.Sprintf(noGroups, c.want, use), fmt.Sprintf(noGroups, c.want, sign)
			}
			if got := o.enrolWarnings(plain...); got != want {
				t.Errorf("%s\nwant\n%s", got, want)
			}
			if got := o.enrolWarnings("-cert", "last"); got != existing {
				t.Errorf("-cert: %s\nwant\n%s", got, existing)
			}
			if got := o.enrolWarnings(append(plain, "-groups", "guests")...); got != "" {
				t.Errorf("-groups: %s", got)
			}
			if got := o.enrolWarnings("-cert", "last"); got != "" {
				t.Errorf("-cert with groups: %s", got)
			}
		})
	}
}

// TestWarningOrder has one warning of each kind.
func TestWarningOrder(t *testing.T) {
	o := newOffice(t, oldCA)
	o.issue("phones/a.crt", "a", "10.20.30.8/24", grouped(0, 0, "phones"))
	o.issue("nas.crt", "nas", "10.20.30.5/24", nil)
	o.issue("desk.crt", "desk", "10.20.30.7/24", nil)
	o.write("damaged.crt", "-----BEGIN NEBULA CERTIFICATE-----\n")
	o.write("phone.yml", phoneTemplate+"listen: {port: 4242}\n")
	networks := []string{"10.20.30.7/24"}
	for i := range 130 {
		networks = append(networks, fmt.Sprintf("10.20.30.%d/24", 100+i))
	}
	got := o.enrolWarnings("-networks", strings.Join(networks, ","), "-name", "nas")
	last := -1
	for _, part := range []string{
		"listen.port 4242", `the certificate "nas" is large (groups: 0, networks: 131)`, "names could not be compared with damaged.crt",
		"would be reached as nas.bok", "takes the address 10.20.30.7", "no groups, although",
	} {
		at := strings.Index(got, part)
		if at <= last {
			t.Errorf("%q is missing or at the wrong place in\n%s", part, got)
		}
		last = at
	}
}

func TestInviteWithoutGroups(t *testing.T) {
	t.Parallel()
	o := newOffice(t, nil)
	o.issue("phones/a.crt", "a", "10.20.30.8/24", grouped(0, 0, "phones"))
	refuse := func(args ...string) string {
		s := o.invite(300, 40, args...)
		s.answer(yesQuestion, "no")
		if code := s.wait(); code != 1 {
			t.Errorf("exit code %d", code)
		}
		return s.text.String()
	}
	want := strings.TrimSpace(fmt.Sprintf(noGroups, `"phones"`, "Use -groups to set them."))
	if got := refuse("-networks", "10.20.30.7/24", "tablet"); !strings.Contains(got, want) {
		t.Errorf("no warning: %s", got)
	}
	// A renewal keeps the groups, unless they are taken away.
	if got := refuse("a"); strings.Contains(got, "no groups") {
		t.Errorf("a warning without a reason: %s", got)
	}
	if got := refuse("-groups", "", "a"); !strings.Contains(got, want) {
		t.Errorf("no warning: %s", got)
	}
}
