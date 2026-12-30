//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/tigrino/bok/internal/enroll"
)

// days sets the validity, counted from now.
func days(from, to int) func(*cert.TBSCertificate) {
	return func(tbs *cert.TBSCertificate) {
		now := time.Now().Truncate(time.Second)
		tbs.NotBefore, tbs.NotAfter = now.Add(time.Duration(from)*24*time.Hour), now.Add(time.Duration(to)*24*time.Hour)
	}
}

// oldCA is a CA that is old enough for expired certificates.
func oldCA(tbs *cert.TBSCertificate) { days(-400, 400)(tbs) }

func collision(name, answered, known, address, fingerprint string) string {
	return fmt.Sprintf("Warning: %q would be reached as %s, like %q at %s, fingerprint %s. Neither is answered until one of them is blocked.\n",
		name, answered, known, address, fingerprint)
}

func TestEnrollCollisions(t *testing.T) {
	o := newOffice(t, oldCA)
	nas := o.issue("nas.crt", "nas", "10.20.30.5/24", nil)
	recent := o.issue("phones/recent.crt", "cam.bok", "10.20.30.29/24", days(-100, -29))
	o.issue("phones/old.crt", "old", "10.20.30.31/24", days(-100, -31))
	o.write("damaged.crt", "-----BEGIN NEBULA CERTIFICATE-----\n")
	run := func(args ...string) (warnings string) {
		t.Helper()
		_, stderr, code := o.run(o.command(append(args, "-template", "phone.yml", "-out", "reply", "-check", o.phone.Check, "request.txt")...))
		if code != 0 {
			t.Fatalf("%q: %s", args, stderr)
		}
		for line := range strings.Lines(stderr) {
			if strings.HasPrefix(line, "Warning") {
				warnings += line
			}
		}
		os.Remove(filepath.Join(o.dir, "reply"))
		os.Rename(filepath.Join(o.dir, "reply.crt"), filepath.Join(o.dir, "last"))
		return warnings
	}
	for _, c := range []struct{ name, address, want string }{
		{"NAS", "10.20.30.7", collision("NAS", "nas.bok", "nas", "10.20.30.5", nas)},
		{"nas.bok", "10.20.30.7", collision("nas.bok", "nas.bok", "nas", "10.20.30.5", nas)},
		{"nas", "10.20.30.7", collision("nas", "nas.bok", "nas", "10.20.30.5", nas)},
		{"nas", "10.20.30.5", ""},
		{"cam", "10.20.30.7", collision("cam", "cam.bok", "cam.bok", "10.20.30.29", recent)},
		{"old", "10.20.30.7", ""},
		{"nas.lab", "10.20.30.7", ""},
		{"tablet", "10.20.30.7", ""},
		{"damaged", "10.20.30.7", ""},
	} {
		if got := run("-networks", c.address+"/24", "-name", c.name); got != c.want {
			t.Errorf("%s at %s:\n%s\nwant\n%s", c.name, c.address, got, c.want)
		}
	}
	// The zone comes from the template.
	o.write("phone.yml", phoneTemplate+"bok_names: {zone: dev.example.com}\n")
	if got := run("-networks", "10.20.30.7/24", "-name", "nas"); got != collision("nas", "nas.dev.example.com", "nas", "10.20.30.5", nas) {
		t.Error(got)
	}
	if got := run("-networks", "10.20.30.7/24", "-name", "cam"); got != "" {
		t.Error(got)
	}
	// Also for an existing certificate.
	o.write("phone.yml", phoneTemplate)
	run("-networks", "10.20.30.7/24", "-name", "NAS")
	if got := run("-cert", "last"); got != collision("NAS", "nas.bok", "nas", "10.20.30.5", nas) {
		t.Error(got)
	}
	o.write("phone.yml", phoneTemplate+"bok_names: {zone: local}\n")
	if _, stderr, code := o.run(o.command(with("-name", "a", "-check", o.phone.Check, "request.txt")...)); code != 1 || stderr != "bok: template: config:9: bok_names.zone: reserved\n" {
		t.Errorf("exit code %d, stderr %q", code, stderr)
	}
}

func TestInviteCollision(t *testing.T) {
	t.Parallel()
	o := newOffice(t, nil)
	nas := o.issue("nas.crt", "nas", "10.20.30.5/24", nil)
	s := o.invite(300, 24, "nas.bok")
	s.await(strings.TrimSpace(collision("nas.bok", "nas.bok", "nas", "10.20.30.5", nas)))
	s.answer(yesQuestion, "no")
	if code := s.wait(); code != 1 {
		t.Errorf("exit code %d", code)
	}
	s = o.invite(300, 24, "tablet")
	s.answer(yesQuestion, "no")
	s.wait()
	if strings.Contains(s.text.String(), "Warning") {
		t.Errorf("a warning without a reason: %s", s.text.String())
	}
}

// TestLighthouseNames: on a lighthouse, all nodes are known.
func TestLighthouseNames(t *testing.T) {
	defer func(name string) { lighthouseNames = name }(lighthouseNames)
	o := newOffice(t, nil)
	t.Chdir(o.dir)
	lighthouseNames = filepath.Join(o.dir, "names")
	o.issue("nas.crt", "nas", "10.20.30.5/24", nil)
	nas := o.certificate(o.read("nas.crt"))
	b := must[[]byte](t)(nas.Marshal())
	content := "boknames1\n" + string(append([]byte{byte(nas.Version()), byte(len(b) >> 8), byte(len(b))}, b...))
	e := &enrolment{now: time.Now(), template: phoneTemplate, content: cert.TBSCertificate{Name: "NAS"}}
	for name, c := range map[string]struct {
		content string
		want    int
	}{"missing": {"", 0}, "damaged": {content[1:], 0}, "good": {content, 1}} {
		if os.Remove(lighthouseNames); c.content != "" {
			o.write("names", c.content)
		}
		if got := e.collisions(nil); len(got) != c.want {
			t.Errorf("%s: %q", name, got)
		}
		// The certificate from both places counts once.
		if got := e.collisions(readableCertificates()); len(got) != 1 {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// TestManyNamesFit: a template with 64 fixed names fits into the QR codes.
func TestManyNamesFit(t *testing.T) {
	o := newOffice(t, nil)
	t.Chdir(o.dir)
	text := phoneTemplate + "bok_names:\n  hosts:\n"
	for i := range 64 {
		text += fmt.Sprintf("    printer-%02d: 10.20.30.%d\n", i, i+100)
	}
	o.write("phone.yml", text)
	i, _, err := parseInvite([]string{"tablet", "-networks", "10.20.30.7/24"})
	if err != nil {
		t.Fatal(err)
	}
	os.Mkdir("phones", 0o700)
	for _, step := range []func() error{i.readFiles, i.determineContent, func() error { _, err := i.checkTemplate(); return err }} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	own := must[*identity](t)(i.temporaryIdentity())
	complete := must[string](t)(i.complete(own).Text(own.caKey))
	parts, err := enroll.Parts(complete)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d parts", len(parts))
}
