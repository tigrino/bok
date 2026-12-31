//go:build linux

package main

import (
	"fmt"
	"net/netip"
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
		"second CA": {func(o *office) { o.addCA("phones/a.crt", "phones") }, `"phones"`},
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

// addCA adds a CA to ca.crt, behind the one that signs. A phone of this CA goes into file.
func (o *office) addCA(file string, groups ...string) {
	o.t.Helper()
	other := newOffice(o.t, nil)
	other.issue("a.crt", "b", "10.20.30.9/24", grouped(0, 0, groups...))
	os.Mkdir(filepath.Join(o.dir, "phones"), 0o700)
	o.write(file, other.read("a.crt"))
	o.write("ca.crt", pemOf(o.t, o.ca)+pemOf(o.t, other.ca))
}

// wantOrder checks that the text contains all parts, one behind the other.
func wantOrder(t *testing.T, text string, parts ...string) {
	t.Helper()
	last := -1
	for _, part := range parts {
		at := strings.Index(text, part)
		if at <= last {
			t.Errorf("%q is missing or at the wrong place in\n%s", part, text)
		}
		last = at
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
	wantOrder(t, got, "listen.port 4242", `the certificate "nas" is large (groups: 0, networks: 131)`,
		"names could not be compared with damaged.crt", "would be reached as nas.bok", "takes the address 10.20.30.7", "no groups, although")
}

func TestInviteWithoutGroups(t *testing.T) {
	t.Parallel()
	o := newOffice(t, nil)
	refuse := func(args ...string) string {
		s := o.invite(300, 60, args...)
		s.answer(yesQuestion, "no")
		if code := s.wait(); code != 1 {
			t.Errorf("exit code %d", code)
		}
		return s.text.String()
	}
	// Groups of computers say nothing about phones.
	o.issue("nas.crt", "nas", "10.20.30.5/24", grouped(0, 0, "servers"))
	o.issue("phones/c.crt", "c", "10.20.30.6/24", nil)
	if got := refuse("tablet"); strings.Contains(got, "no groups") {
		t.Errorf("a warning without a reason: %s", got)
	}
	o.issue("phones/a.crt", "a", "10.20.30.8/24", grouped(0, 0, "phones"))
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

func TestInviteSecondCA(t *testing.T) {
	t.Parallel()
	o := newOffice(t, nil)
	o.addCA("phones/b.crt", "phones")
	s := o.invite(300, 60, "tablet")
	s.await(strings.TrimSpace(fmt.Sprintf(noGroups, `"phones"`, "Use -groups to set them.")))
	s.answer(yesQuestion, "no")
	s.wait()
}

// TestInviteWarningOrder has one warning of each kind.
func TestInviteWarningOrder(t *testing.T) {
	t.Parallel()
	o := newOffice(t, nil)
	o.issue("phones/a.crt", "a", "10.20.30.8/24", grouped(0, 0, "phones"))
	o.issue("phones/nas.crt", "nas", "10.20.30.7/24", func(tbs *cert.TBSCertificate) {
		tbs.UnsafeNetworks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	})
	o.issue("nas.bok.crt", "nas.bok", "10.20.30.5/24", nil)
	o.write("phone.yml", strings.Replace(phoneTemplate, "203.0.113.10", "192.168.1.10", 1)+"listen: {port: 4242}\n")
	s := o.invite(300, 60, "-groups", "phones", "nas")
	s.answer(yesQuestion, "no")
	s.wait()
	if strings.Contains(s.text.String(), "no groups, although") {
		t.Error("a warning although there are groups")
	}
	networks := []string{"10.20.30.7/24"}
	for i := range 130 {
		networks = append(networks, fmt.Sprintf("10.20.30.%d/24", 100+i))
	}
	s = o.invite(300, 60, "-networks", strings.Join(networks, ","), "nas")
	s.answer(yesQuestion, "no")
	s.wait()
	wantOrder(t, s.text.String(), "listen.port 4242", `the certificate "nas" is large (groups: 0, networks: 131)`, "would be reached as nas.bok",
		"no groups, although", "the earlier certificate has unsafe networks", "the lighthouses only have private addresses")
}
