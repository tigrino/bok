//go:build linux

package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	bokconfig "github.com/tigrino/bok/internal/config"
	"github.com/tigrino/bok/internal/enroll"
	"github.com/tigrino/bok/internal/names"
	"golang.org/x/sys/unix"
)

const yesQuestion = "Type yes to sign: "

// invite runs "bok invite" in a window of this size, or without a terminal if width is 0.
func (o *office) invite(width, height int, args ...string) *screen {
	o.t.Helper()
	cmd := command(o.t.Context(), append([]string{"invite"}, args...)...)
	cmd.Dir = o.dir
	cmd.Env = append(cmd.Environ(), "TERM=xterm")
	master, slave := openPty(o.t)
	size := &unix.Winsize{Row: uint16(height), Col: uint16(width)}
	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, size); err != nil {
		o.t.Fatal(err)
	}
	return startOnTerminal(o.t, master, slave, cmd)
}

// issue writes a certificate of the CA into a file and returns its fingerprint.
func (o *office) issue(file, name, networks string, change func(*cert.TBSCertificate)) string {
	o.t.Helper()
	tbs := &cert.TBSCertificate{
		Version: o.ca.Version(), Name: name, PublicKey: make([]byte, 32),
		NotBefore: o.ca.NotBefore(), NotAfter: o.ca.NotAfter(),
	}
	tbs.PublicKey[0] = 9
	for _, network := range strings.Fields(networks) {
		tbs.Networks = append(tbs.Networks, netip.MustParsePrefix(network))
	}
	if change != nil {
		change(tbs)
	}
	c, err := tbs.Sign(o.ca, cert.Curve_CURVE25519, o.caKey)
	if err != nil {
		o.t.Fatal(err)
	}
	os.MkdirAll(filepath.Dir(filepath.Join(o.dir, file)), 0o700)
	o.write(file, pemOf(o.t, c))
	return must[string](o.t)(c.Fingerprint())
}

// phones returns the certificates that the program has written.
func (o *office) phones() (found []cert.Certificate) {
	o.t.Helper()
	files, _ := filepath.Glob(filepath.Join(o.dir, "phones", "*.crt"))
	for _, file := range files {
		c := o.certificate(string(must[[]byte](o.t)(os.ReadFile(file))))
		if must[string](o.t)(c.Fingerprint())+".crt" == filepath.Base(file) {
			found = append(found, c)
		}
	}
	return found
}

func TestInvite(t *testing.T) {
	t.Parallel()
	o := newOffice(t, nil)
	o.issue("laptop.crt", "laptop", "10.20.30.2/24", nil)
	s := o.invite(80, 24, "tablet", "-groups", "phones")
	s.await("Invitation for a new phone")
	s.await("Networks:  10.20.30.3/24")
	s.answer(yesQuestion, "yes")
	s.await(openScreen)
	s.await("Scan this with the app. Enter ends it.")
	s.write("x ")
	time.Sleep(3 * time.Second) // all parts at least once
	s.write("\r")
	if code := s.wait(); code != 0 {
		t.Fatalf("exit code %d, %s", code, s.stderr.String())
	}
	crts := o.phones()
	if len(crts) != 1 || crts[0].Name() != "tablet" || fmt.Sprint(crts[0].Networks()) != "[10.20.30.3/24]" || !slices.Equal(crts[0].Groups(), []string{"phones"}) {
		t.Fatalf("certificates %v", crts)
	}
	fingerprint := must[string](t)(crts[0].Fingerprint())
	if want := "Certificate: phones/" + fingerprint + ".crt\n" + advice; s.stdout.String() != want {
		t.Errorf("stdout %q", s.stdout.String())
	}

	text := s.text.String()
	_, shown, _ := strings.Cut(text, openScreen)
	shown, rest, ok := strings.Cut(shown, closeScreen)
	if !ok {
		t.Fatal("the alternate screen is still open")
	}
	if strings.Contains(rest, "\u2588") {
		t.Error("a part of a code behind the end")
	}
	var erased strings.Builder
	for row := range 24 {
		fmt.Fprintf(&erased, "\x1b[%d;1H%80s", row+1, "")
	}
	if !strings.HasSuffix(shown, "Enter ends it."+erased.String()+"\x1b[2J"+topLeft) {
		t.Errorf("the codes are not overwritten: %q", shown[strings.LastIndex(shown, "Enter ends it."):])
	}
	drawings := strings.Split(shown, topLeft)
	count := 0
	for _, d := range drawings {
		code, line, ok := strings.Cut(d, "Scan this")
		if !ok {
			continue
		}
		if strings.Contains(line[:strings.IndexAny(line+"\x1b", "\x1b")], "\n") {
			t.Fatal("a line break behind the last line")
		}
		if m := readQR(t, code); len(m) != 46 || len(m[0]) != 45 {
			t.Fatalf("size %d x %d", len(m[0]), len(m))
		}
		count++
	}
	if count < 13 {
		t.Errorf("only %d drawings", count)
	}

	// The same name again.
	s = o.invite(80, 24, "tablet")
	s.await("Invitation for a phone that already has a certificate")
	s.await("Networks:  10.20.30.3/24")
	s.await(`Groups:    "phones"`)
	s.await("Earlier:   " + fingerprint)
	s.answer(yesQuestion, "yes")
	s.await(openScreen)
	s.await("Enter ends it.")
	s.write("q")
	if code := s.wait(); code != 0 || len(o.phones()) != 2 {
		t.Errorf("exit code %d, %d certificates", code, len(o.phones()))
	}
}

func TestInviteFile(t *testing.T) {
	t.Parallel()
	o := newOffice(t, nil)
	s := o.invite(30, 10, "-networks", "10.20.30.9/24", "-file", "tablet.invite", "tablet")
	s.answer(yesQuestion, "yes")
	if code := s.wait(); code != 0 {
		t.Fatalf("exit code %d, %s", code, s.stderr.String())
	}
	s.await("never send it in a message.")
	m := regexp.MustCompile(`Password:    (\S{19})\r\n`).FindStringSubmatch(s.text.String())
	if m == nil || strings.Contains(s.stdout.String()+s.stderr.String(), m[1]) {
		t.Fatal("no password on the terminal, or in the output")
	}
	i, err := enroll.OpenInvitation(o.read("tablet.invite"), false, m[1], pemOf(t, o.ca))
	if err != nil {
		t.Fatal(err)
	}
	if i.Config != phoneTemplate || i.Cert.Name() != "tablet" || !strings.Contains(s.stdout.String(), fmt.Sprintf("Invitation:  tablet.invite, %d characters\n", len(o.read("tablet.invite")))) {
		t.Errorf("content, or stdout %q", s.stdout.String())
	}
	if info := must[os.FileInfo](t)(os.Stat(filepath.Join(o.dir, "tablet.invite"))); info.Mode() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
}

// showTestParts shows codes for a short time, if the variable is set.
func showTestParts() {
	if os.Getenv(displayVariable) == "" {
		return
	}
	displayLimit, _ = time.ParseDuration(os.Getenv(displayVariable))
	terminal := openTerminal()
	watchSignals(terminal)
	err := terminal.showParts([]string{"bokpart1:AAAA:1/2:a", "bokpart1:AAAA:2/2:b"})
	terminal.close()
	if err != nil {
		os.Exit(fail(err))
	}
	os.Exit(0)
}

const displayVariable = "BOK_TEST_DISPLAY"

// TestInviteEnds: the codes disappear by themselves and after a signal.
func TestInviteEnds(t *testing.T) {
	t.Parallel()
	for _, number := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP} {
		o := newOffice(t, nil)
		s := o.invite(80, 24, "-networks", "10.20.30.9/24", "tablet")
		s.answer(yesQuestion, "yes")
		s.await("Enter ends it.")
		s.cmd.Process.Signal(number)
		if code := s.wait(); code != 1 {
			t.Errorf("%v: exit code %d", number, code)
		}
		s.await(closeScreen)
		// Whoever stops because somebody was watching needs the advice.
		if !strings.HasSuffix(s.stdout.String(), ".crt\n"+advice) || len(o.phones()) != 1 {
			t.Errorf("%v: stdout %q", number, s.stdout.String())
		}
	}

	// In this process, because the limit is too long for a test.
	master, slave := openPty(t)
	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80}); err != nil {
		t.Fatal(err)
	}
	cmd := command(t.Context(), "invite")
	cmd.Env = append(cmd.Environ(), displayVariable+"=4s")
	s := startOnTerminal(t, master, slave, cmd)
	s.await("Enter ends it.")
	for _, size := range []unix.Winsize{{Row: 23, Col: 80}, {Row: 24, Col: 80}, {Row: 24, Col: 44}} {
		unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &size)
		if size.Row == 24 && size.Col == 80 {
			s.await("Enter ends it.")
		} else {
			s.await("The window is too small.")
		}
	}
	begin := time.Now()
	if code := s.wait(); code != 0 || time.Since(begin) > 8*time.Second {
		t.Errorf("exit code %d after %v", code, time.Since(begin))
	}
	s.await(closeScreen)
}

func TestInviteRefused(t *testing.T) {
	t.Parallel()
	o := newOffice(t, nil)
	o.issue("laptop.crt", "laptop", "10.20.30.2/24", nil)
	o.write("taken", "")
	try := func(name string, s *screen, want string, f func()) {
		t.Helper()
		if f != nil {
			f()
		}
		if code := s.wait(); code != 1 || !strings.HasPrefix(s.stderr.String(), "bok: "+want+"\n") || s.stdout.String() != "" {
			t.Errorf("%s: exit code %d, stderr %q, stdout %q", name, code, s.stderr.String(), s.stdout.String())
		}
		if len(o.phones()) != 0 {
			t.Errorf("%s: a certificate was written", name)
		}
	}
	for _, answer := range []string{"", "no", "Yes", "yes\nyes", "\x04", pasteBegins + "yes" + pasteEnd} {
		s := o.invite(80, 24, "tablet")
		try("answer", s, "stopped, nothing was signed", func() { s.answer(yesQuestion, answer) })
	}
	// A paste without marks, whose second part arrives a little later.
	parts := o.invite(80, 24, "tablet")
	try("two parts", parts, "stopped, nothing was signed", func() {
		parts.answer(yesQuestion, "yes")
		time.Sleep(20 * time.Millisecond)
		parts.write("x")
	})
	for want, args := range map[string][]string{
		"the window has 80 x 23 characters, the QR codes need 45 x 24": {"tablet"},
		"taken: already exists":                {"-file", "taken", "tablet"},
		"missing/x: no such file or directory": {"-file", "missing/x", "tablet"},
		`name: "laptop" already has a certificate in laptop.crt, move it to phones to renew it`: {"laptop"},
		"networks: 10.20.30.2 is already in use":                                                {"tablet", "-networks", "10.20.30.2/24"},
		"networks: 10.20.30.1 is already in use":                                                {"tablet", "-networks", "10.20.30.1/24"},
		"name: not allowed":                                                                     {"a\u200bb"},
		"invite needs one name for the phone":                                                   {"a", "b"},
		"-config needs -settings":                                                               {"a", "-config", "x"},
		"-settings accepts only -config":                                                        {"-settings", "a"},
		"-list accepts nothing else":                                                            {"-list", "-groups", "a"},
	} {
		try(want, o.invite(80, 23, args...), want, nil)
	}
	os.Mkdir(filepath.Join(o.dir, "closed"), 0o500)
	if os.Getuid() != 0 {
		try("closed directory", o.invite(80, 24, "-file", "closed/x", "tablet"), "closed/x: permission denied", nil)
	}
	unlock := func() func() {
		f := must[*os.File](t)(os.Open(filepath.Join(o.dir, "phones")))
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		return func() { f.Close() }
	}()
	try("locked", o.invite(80, 24, "tablet"), "another bok invite is running", nil)
	unlock()
	o.write("phone.yml", phoneTemplate+"#"+strings.Repeat("x", 5000))
	try("too large", o.invite(80, 24, "tablet"), "the invitation is too large for QR codes, use -file", nil)
	o.write("phone.yml", "")
	try("no template", o.invite(80, 24, "tablet"), "phone.yml: missing or empty, create it once with: sudo bok invite -settings > phone.yml", nil)

	cmd := command(t.Context(), "invite", "tablet")
	cmd.Dir, cmd.SysProcAttr = o.dir, &syscall.SysProcAttr{Setsid: true}
	if _, stderr, code := o.run(cmd); code != 1 || stderr != "bok: invite needs a terminal\n" {
		t.Errorf("exit code %d, stderr %q", code, stderr)
	}
}

func TestInviteContent(t *testing.T) {
	later := func(tbs *cert.TBSCertificate) { tbs.NotBefore = tbs.NotBefore.Add(time.Hour) }
	groups := func(names ...string) func(*cert.TBSCertificate) {
		return func(tbs *cert.TBSCertificate) { tbs.Groups = names }
	}
	type file struct {
		name, crt, networks string
		change              func(*cert.TBSCertificate)
	}
	for name, c := range map[string]struct {
		files []file
		args  []string
		want  string // networks and groups, or the error
	}{
		"after a node":        {[]file{{"laptop.crt", "laptop", "10.20.30.2/24", nil}}, nil, "[10.20.30.3/24] []"},
		"after a phone":       {[]file{{"laptop.crt", "laptop", "10.20.30.2/24", nil}, {"phones/a.crt", "a", "10.20.30.40/24", nil}}, nil, "[10.20.30.41/24] []"},
		"end of the network":  {[]file{{"laptop.crt", "laptop", "10.20.30.254/24", nil}}, nil, "[10.20.30.2/24] []"},
		"lowest free one":     {[]file{{"a.crt", "a", "10.20.30.254/24", nil}, {"b.crt", "b", "10.20.30.2/24", nil}, {"phones/c.crt", "c", "10.20.30.4/24", nil}}, nil, "[10.20.30.3/24] []"},
		"full":                {[]file{{"a.crt", "a", "10.20.30.2/30", nil}}, nil, "networks: no free address, use -networks"},
		"two addresses":       {[]file{{"a.crt", "a", "10.20.31.2/31", nil}}, nil, "[10.20.31.3/31] []"},
		"both versions":       {[]file{{"a.crt", "a", "10.20.30.7/24 2001:db8::7/64", nil}}, nil, "[10.20.30.8/24 2001:db8::8/64] []"},
		"different networks":  {[]file{{"a.crt", "a", "10.20.30.7/24", nil}, {"b.crt", "b", "10.20.40.7/24", nil}}, nil, "networks: cannot be determined, use -networks"},
		"phones before nodes": {[]file{{"phones/a.crt", "a", "10.20.30.7/24", nil}, {"b.crt", "b", "10.20.40.7/24", nil}}, nil, "[10.20.30.8/24] []"},
		"nothing known":       {nil, nil, "networks: cannot be determined, use -networks"},
		"explicit":            {nil, []string{"-networks", "10.20.30.77/24", "-groups", "a, b"}, "[10.20.30.77/24] [a b]"},
		"renewal":             {[]file{{"phones/a.crt", "tablet", "10.20.30.7/24", groups("x")}, {"phones/b.crt", "b", "10.20.30.9/24", nil}}, nil, "[10.20.30.7/24] [x]"},
		"no groups any more":  {[]file{{"phones/a.crt", "tablet", "10.20.30.7/24", groups("x")}}, []string{"-groups", ""}, "[10.20.30.7/24] []"},
		"the latest":          {[]file{{"phones/a.crt", "tablet", "10.20.30.7/24", groups("x")}, {"phones/b.crt", "tablet", "10.20.30.9/24", later}}, nil, "[10.20.30.9/24] []"},
		"not clear":           {[]file{{"phones/a.crt", "tablet", "10.20.30.7/24", groups("x")}, {"phones/b.crt", "tablet", "10.20.30.7/24", nil}}, nil, `name: "tablet" has several certificates, use -networks and -groups`},
		"copied, not moved":   {[]file{{"phones/a.crt", "tablet", "10.20.30.7/24", nil}, {"a.crt", "tablet", "10.20.30.7/24", nil}}, []string{"-networks", "10.20.30.7/24"}, "[10.20.30.7/24] []"},
		"address, old groups": {[]file{{"phones/a.crt", "tablet", "10.20.30.7/24", groups("x")}}, []string{"-networks", "10.20.30.9/24"}, "[10.20.30.9/24] [x]"},
		"taken by another":    {[]file{{"phones/a.crt", "tablet", "10.20.30.7/24", nil}, {"b.crt", "server", "10.20.30.7/24", nil}}, nil, "networks: 10.20.30.7 is already in use"},
		"unusable group":      {[]file{{"phones/a.crt", "tablet", "10.20.30.7/24", groups("BEGIN PRIVATE KEY")}}, nil, "certificate: contains a name that cannot be shown"},
		"not clear, explicit": {[]file{{"phones/a.crt", "tablet", "10.20.30.7/24", groups("x")}, {"phones/b.crt", "tablet", "10.20.30.7/24", nil}}, []string{"-networks", "10.20.30.7/24", "-groups", "y"}, "[10.20.30.7/24] [y]"},
	} {
		t.Run(name, func(t *testing.T) {
			o := newOffice(t, nil)
			t.Chdir(o.dir)
			for _, f := range c.files {
				o.issue(f.name, f.crt, f.networks, f.change)
			}
			os.Mkdir("phones", 0o700)
			o.write("other.crt", "something else")
			i, _, err := parseInvite(append(c.args, "tablet"))
			if err != nil {
				t.Fatal(err)
			}
			if err = i.readFiles(); err == nil {
				err = i.determineContent()
			}
			got := fmt.Sprint(i.content.Networks, " ", i.content.Groups)
			if err != nil {
				got = err.Error()
			}
			if got != c.want {
				t.Errorf("%s, want %s", got, c.want)
			}
		})
	}
	t.Run("hidden address", func(t *testing.T) {
		o := newOffice(t, nil)
		t.Chdir(o.dir)
		o.issue("laptop.crt", "laptop", "10.20.30.2/24", nil)
		good := o.read("laptop.crt")
		for text, want := range map[string]string{
			good + "-----BEGIN NEBULA CERTIFICATE V2-----\nAAAA\n-----END NEBULA CERTIFICATE V2-----\n": `"a\nb.crt": certificate 2 is not usable`,
			good + strings.Repeat("x", 1<<20):                              `"a\nb.crt": too large`,
			"-----BEGIN CERTIFICATE-----\n" + strings.Repeat("x", 1<<20+5): "",
			good + strings.Repeat("\n", 100000):                            "",
		} {
			o.write("a\nb.crt", text)
			i, _, err := parseInvite([]string{"tablet"})
			if err != nil {
				t.Fatal(err)
			}
			if err = i.readFiles(); err == nil {
				os.Mkdir("phones", 0o700)
				err = i.determineContent()
			}
			if want == "" && (err != nil || fmt.Sprint(i.content.Networks) != "[10.20.30.3/24]") || want != "" && (err == nil || err.Error() != want) {
				t.Errorf("%v, %v, want %q", i.content.Networks, err, want)
			}
		}
	})
	// Each of the three options alone keeps an address from being given out.
	t.Run("addresses of the template", func(t *testing.T) {
		o := newOffice(t, nil)
		t.Chdir(o.dir)
		for _, text := range []string{"lighthouse: {hosts: [10.20.30.5]}", "relay: {relays: [10.20.30.5]}", "static_host_map: {10.20.30.5: ['192.0.2.1:5']}"} {
			i := &invitation{settings: must[*config.C](t)(loadTemplate(text))}
			if used := i.usedAddresses(); len(used) != 1 || !used[netip.MustParseAddr("10.20.30.5")] {
				t.Errorf("%s: %v", text, used)
			}
		}
	})
	t.Run("another CA", func(t *testing.T) {
		o := newOffice(t, nil)
		t.Chdir(o.dir)
		o.issue("phones/a.crt", "tablet", "10.20.30.7/24", nil)
		o.issue("phones/b.crt", "b", "10.20.30.9/24", nil)
		o.ca, o.caKey = signCA(t, nil)
		o.write("ca.crt", pemOf(t, o.ca))
		o.issue("phones/c.crt", "c", "10.20.30.3/24", nil)
		for name, want := range map[string]string{"tablet": `name: "tablet" has a certificate of another CA, use -networks and -groups`, "new": ""} {
			i, _, err := parseInvite([]string{name})
			if err != nil {
				t.Fatal(err)
			}
			if err = i.readFiles(); err == nil {
				err = i.determineContent()
			}
			if want == "" && (err != nil || fmt.Sprint(i.content.Networks) != "[10.20.30.10/24]") || want != "" && (err == nil || err.Error() != want) {
				t.Errorf("%s: %v, %v", name, i.content.Networks, err)
			}
		}
	})
}

// TestInviteKeeps: no signal ends the program between the certificate and what follows.
func TestInviteKeeps(t *testing.T) {
	o := newOffice(t, nil)
	t.Chdir(o.dir)
	o.issue("phones/a.crt", "tablet", "10.20.30.7/24", func(tbs *cert.TBSCertificate) {
		tbs.UnsafeNetworks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	})
	for _, args := range [][]string{{"tablet"}, {"tablet", "-networks", "10.20.30.7/24", "-groups", "a"}} {
		i, _, err := parseInvite(args)
		if err != nil {
			t.Fatal(err)
		}
		if err = i.readFiles(); err == nil {
			err = i.determineContent()
		}
		if err != nil {
			t.Fatal(err)
		}
		lines, err := i.summary(nil)
		if err != nil || !slices.Contains(lines, "Warning: the earlier certificate has unsafe networks, the new one has none") {
			t.Errorf("%q: %q, %v", args, lines, err)
		}
		i.signals = &signals{}
		name, err := i.keep(o.ca)
		if err != nil {
			t.Fatal(err)
		}
		if i.signals.end() {
			t.Error("a signal would still end the program")
		}
		if i.signals.endWriting(); !i.signals.end() {
			t.Error("a signal has no effect afterwards")
		}
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
}

// TestInviteEarlier: many renewals do not push the important lines out of the window.
func TestInviteEarlier(t *testing.T) {
	o := newOffice(t, nil)
	t.Chdir(o.dir)
	fingerprints := make([]string, 4)
	for n := range fingerprints {
		fingerprints[n] = o.issue(fmt.Sprintf("phones/%d.crt", n), "tablet", "10.20.30.7/24", func(tbs *cert.TBSCertificate) {
			tbs.NotBefore = tbs.NotBefore.Add(time.Duration(n%3) * time.Hour) // number 2 is the latest
			if n == 3 {
				tbs.NotAfter = time.Now().Add(-time.Hour)
			}
		})
	}
	until := ", valid until " + minutes(o.ca.NotAfter())
	for step, want := range [][]string{
		{"Earlier:   3 certificates are still valid, see bok invite -list. The latest:", "           " + fingerprints[2] + until},
		{"Earlier:   2 certificates are still valid, see bok invite -list. The latest:", "           " + fingerprints[1] + until},
		{"Earlier:   " + fingerprints[0] + until},
		{},
	} {
		i, _, err := parseInvite([]string{"tablet"})
		if err != nil {
			t.Fatal(err)
		}
		if err = i.readFiles(); err == nil {
			err = i.determineContent()
		}
		if err != nil {
			t.Fatal(err)
		}
		s := &summary{complete: true}
		if err := i.addEarlier(s); err != nil || !slices.Equal(s.lines, want) {
			t.Errorf("%q, %v, want %q", s.lines, err, want)
		}
		if latest := 2 - step; latest >= 0 {
			if err := os.Remove(fmt.Sprintf("phones/%d.crt", latest)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestInviteList(t *testing.T) {
	o := newOffice(t, nil)
	b := o.issue("phones/1.crt", "b", "10.20.30.7/24 2001:db8::7/64", nil)
	a := o.issue("phones/2.crt", "\u0430", "10.20.30.8/24", nil)
	cmd := command(t.Context(), "invite", "-list")
	cmd.Dir = o.dir
	until := minutes(o.ca.NotAfter())
	want := `"b"  10.20.30.7/24, 2001:db8::7/64  until ` + until + "  " + b + "\n" + `"\u0430"  10.20.30.8/24  until ` + until + "  " + a + "\n"
	if stdout, stderr, code := o.run(cmd); code != 0 || stdout != want || stderr != "" {
		t.Errorf("exit code %d, stderr %q, stdout\n%s\nwant\n%s", code, stderr, stdout, want)
	}
	o.write("phones/x.crt", "x")
	cmd = command(t.Context(), "invite", "-list")
	cmd.Dir = o.dir
	if _, stderr, code := o.run(cmd); code != 1 || stderr != "bok: phones/x.crt: not a certificate of Nebula\n" {
		t.Errorf("exit code %d, stderr %q", code, stderr)
	}
}

func TestInviteSettings(t *testing.T) {
	const node = "bok: {key_file: /x, public_addrs: [192.0.2.1, '[2001:db8::1]:5'], junk: {count_max: 3}}\nlisten: {port: 9}\n"
	const hosts = "static_host_map: {'10.20.30.1': ['198.51.100.1:7'], '10.20.30.9': ['198.51.100.9:7']}\n"
	const end = "punchy: {punch: true, respond: true}\nfirewall:\n  outbound: [{host: any, port: any, proto: any}]\n  inbound: [{host: any, port: any, proto: icmp}]\n"
	const junk = "bok:\n  junk:\n    count_max: 3\n"
	for name, c := range map[string]struct{ config, want, stderr string }{
		"node": {node + hosts + "lighthouse: {hosts: [10.20.30.1]}\ntun: {mtu: 1200, dev: x}\ncipher: chachapoly\npki: {blocklist: [ab], key: x}\nsshd: {enabled: true}\n",
			"lighthouse:\n  hosts: [10.20.30.1]\nstatic_host_map:\n  10.20.30.1: [\"198.51.100.1:7\"]\ntun:\n  mtu: 1200\ncipher: chachapoly\npki:\n  blocklist:\n    - ab\n" + end + junk, ""},
		"names": {node + "static_map: {network: ip, cadence: 1m}\nstatic_host_map: {'10.20.30.1': ['a.example.com:7']}\nlighthouse: {hosts: [10.20.30.1]}\n",
			"lighthouse:\n  hosts: [10.20.30.1]\nstatic_host_map:\n  10.20.30.1: [\"a.example.com:7\"]\nstatic_map:\n  network: ip\nlisten:\n  host: '::'\n" + end + junk, ""},
		"lighthouse and relay": {node + hosts + "lighthouse: {am_lighthouse: true}\nrelay: {am_relay: true}\npki: {cert: laptop.crt}\n",
			"lighthouse:\n  hosts: [10.20.30.2]\nstatic_host_map:\n  10.20.30.2: [\"192.0.2.1:9\", \"[2001:db8::1]:5\"]\nrelay:\n  relays: [\"10.20.30.2\"]\nlisten:\n  host: '::'\n" + end + junk, ""},
		"names, IPv6": {node + "static_map: {network: ip6}\nstatic_host_map: {'10.20.30.1': ['a.example.com:7']}\nlighthouse: {hosts: [10.20.30.1]}\n",
			"lighthouse:\n  hosts: [10.20.30.1]\nstatic_host_map:\n  10.20.30.1: [\"a.example.com:7\"]\nstatic_map:\n  network: ip6\nlisten:\n  host: '::'\n" + end + junk, ""},
		"zone and hosts": {node + hosts + "lighthouse: {hosts: [10.20.30.1]}\nbok_names: {enabled: false, zone: lab, hosts: {printer: 192.0.2.10, cam: [10.20.30.91, '2001:db8::10']}}\n",
			"lighthouse:\n  hosts: [10.20.30.1]\nstatic_host_map:\n  10.20.30.1: [\"198.51.100.1:7\"]\n" + end +
				"bok_names:\n  hosts:\n    cam:\n      - 10.20.30.91\n      - 2001:db8::10\n    printer: 192.0.2.10\n  zone: lab\n" + junk, ""},
		"names like numbers": {node + hosts + "lighthouse: {hosts: [10.20.30.1]}\nbok_names: {zone: BOK, hosts: {1e3: 192.0.2.1, 0x10: 192.0.2.2, 2026-12-30: 192.0.2.3, 5.bok: 192.0.2.4, a.b.bok: 192.0.2.5, Bok: 192.0.2.6, bok.bok: 192.0.2.7}}\n",
			"lighthouse:\n  hosts: [10.20.30.1]\nstatic_host_map:\n  10.20.30.1: [\"198.51.100.1:7\"]\n" + end +
				"bok_names:\n  hosts:\n    \"0x10\": 192.0.2.2\n    \"1e3\": 192.0.2.1\n    5.bok: 192.0.2.4\n    \"2026-12-30\": 192.0.2.3\n    a.b.bok: 192.0.2.5\n    bok: 192.0.2.6\n    bok.bok: 192.0.2.7\n  zone: bok\n" + junk, ""},
		"option for computers": {strings.Replace(node, "junk:", "watch_network: false, junk:", 1) + hosts + "lighthouse: {hosts: [10.20.30.1]}\n",
			"lighthouse:\n  hosts: [10.20.30.1]\nstatic_host_map:\n  10.20.30.1: [\"198.51.100.1:7\"]\n" + end + junk, ""},
		"names are off": {node + hosts + "lighthouse: {hosts: [10.20.30.1]}\nbok_names: {enabled: true}\n",
			"lighthouse:\n  hosts: [10.20.30.1]\nstatic_host_map:\n  10.20.30.1: [\"198.51.100.1:7\"]\n" + end + junk, ""},
		"wrong names":    {node + hosts + "lighthouse: {hosts: [10.20.30.1]}\nbok_names: {zone: local}\n", "", "bok: DIR/config.yml:5: bok_names.zone: reserved\n"},
		"only a relay":   {node + hosts + "relay: {relays: [10.20.30.1]}\n", "", "bok: settings: no lighthouse with an address in config.yml\n"},
		"no address":     {node + "lighthouse: {hosts: [10.20.30.1]}\n", "", "bok: settings: no lighthouse with an address in config.yml\n"},
		"hidden":         {"bok: {}\nlighthouse: {am_lighthouse: true}\npki: {cert: laptop.crt}\n", "", "bok: settings: the node is a lighthouse without bok.public_addrs\n"},
		"no port":        {strings.Replace(node, "port: 9", "port: 0", 1) + hosts, "", "bok: DIR/config.yml:1: bok.public_addrs: entry 1 has no port and listen.port is 0\n"},
		"no certificate": {node + "lighthouse: {am_lighthouse: true}\npki: {cert: missing}\n", "", "bok: settings: missing: no such file or directory\n"},
		"unknown option": {"bok: {x: 1}\n" + hosts, "", "bok: DIR/config.yml:1: bok.x: unknown option\n"},
		"no section":     {hosts, "", "bok: no bok section in config.yml\n"},
	} {
		t.Run(name, func(t *testing.T) {
			o := newOffice(t, nil)
			o.issue("laptop.crt", "laptop", "10.20.30.2/24", nil)
			o.write("config.yml", c.config)
			cmd := command(t.Context(), "invite", "-settings", "-config", "config.yml")
			cmd.Dir = o.dir
			stdout, stderr, code := o.run(cmd)
			if stdout != c.want || stderr != strings.ReplaceAll(c.stderr, "DIR", o.dir) {
				t.Errorf("stderr %q, stdout\n%s\nwant\n%s", stderr, stdout, c.want)
			}
			if code != 0 {
				return
			}
			// Phones get the same hosts and the same zone.
			before, after := must[*names.Settings](t)(bokconfig.ParseNames([]byte(c.config))), must[*names.Settings](t)(bokconfig.ParseNames([]byte(stdout)))
			if after.Enabled = before.Enabled; !reflect.DeepEqual(before, after) {
				t.Errorf("%+v becomes %+v", before, after)
			}
		})
	}
}

// TestInviteStalled: a terminal that accepts no output cannot keep a signal from ending the
// program.
func TestInviteStalled(t *testing.T) {
	t.Parallel()
	master, slave := openPty(t)
	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80}); err != nil {
		t.Fatal(err)
	}
	cmd := command(t.Context(), "invite")
	cmd.Env = append(cmd.Environ(), displayVariable+"=1m")
	cmd.Stdin, cmd.SysProcAttr = slave, &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second) // nobody reads from master, so that its buffer is full
	cmd.Process.Signal(syscall.SIGTERM)
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	select {
	case <-ended:
		if code := cmd.ProcessState.ExitCode(); code != 1 {
			t.Errorf("exit code %d", code)
		}
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		t.Fatal("the signal has no effect")
	}

	// When the terminal goes on, the codes must not appear again and stay.
	go slave.WriteString("the end")
	shown := make(chan string, 1)
	go func() {
		var text strings.Builder
		for buffer := make([]byte, 1<<16); !strings.HasSuffix(text.String(), "the end"); {
			n, err := master.Read(buffer)
			if err != nil {
				break
			}
			text.Write(buffer[:n])
		}
		shown <- text.String()
	}()
	var text string
	select {
	case text = <-shown:
	case <-time.After(10 * time.Second):
		t.Fatal("the terminal does not go on")
	}
	if _, rest, ok := strings.Cut(text, closeScreen); !ok || strings.ContainsAny(rest, "\u2580\u2584\u2588") {
		t.Error("the alternate screen is still open, or there are codes behind it")
	}
}

// TestInviteClosed: without its terminal the display did not end as it should.
func TestInviteClosed(t *testing.T) {
	t.Parallel()
	o := newOffice(t, nil)
	s := o.invite(80, 24, "-networks", "10.20.30.9/24", "tablet")
	s.answer(yesQuestion, "yes")
	s.await("Enter ends it.")
	s.master.Close()
	if code := s.wait(); code != 1 {
		t.Errorf("exit code %d", code)
	}
}
