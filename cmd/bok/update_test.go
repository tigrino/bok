//go:build linux

package main

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"golang.org/x/sys/unix"

	"github.com/tigrino/bok/internal/codec"
	"github.com/tigrino/bok/internal/enroll"
)

const updateTemplate = phoneTemplate + "bok_updates: {fetch: true}\n"

// updater is an administrator with the record of one phone.
type updater struct {
	*office
	phoneKey *ecdh.PrivateKey
	env      []string
}

// newUpdater issues the first certificate with the group phones, valid from and to these days from now.
func newUpdater(t *testing.T, ca func(*cert.TBSCertificate), from, to int) *updater {
	t.Helper()
	u := &updater{office: newOffice(t, ca), phoneKey: must[*ecdh.PrivateKey](t)(ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{5}, 32)))}
	u.write("phone.yml", updateTemplate)
	u.issue("nodes/phone1.crt", "phone1.bok", "10.20.30.7/24", u.sameKey(func(tbs *cert.TBSCertificate) {
		days(from, to)(tbs)
		tbs.Groups = []string{"phones"}
	}))
	os.Mkdir(filepath.Join(u.dir, "updates"), 0o700)
	return u
}

func (u *updater) sameKey(change func(*cert.TBSCertificate)) func(*cert.TBSCertificate) {
	return func(tbs *cert.TBSCertificate) {
		tbs.PublicKey = u.phoneKey.PublicKey().Bytes()
		if change != nil {
			change(tbs)
		}
	}
}

var usualUpdate = []string{"-cert", "nodes/phone1.crt", "-template", "phone.yml", "-out", "updates/phone1.update"}

func (u *updater) update(args ...string) (stdout, stderr string, code int) {
	u.t.Helper()
	cmd := command(u.t.Context(), append([]string{"update"}, args...)...)
	cmd.Dir = u.dir
	cmd.Env = append(cmd.Environ(), u.env...)
	stdout, stderr, code = u.run(cmd)
	if strings.Contains(stdout+stderr, u.key) || strings.Contains(stdout+stderr, "PRIVATE") {
		u.t.Error("a secret in the output")
	}
	return stdout, stderr, code
}

// want calls the program with the group phones and more flags.
func (u *updater) want(what string, code int, args ...string) (stdout, stderr string) {
	u.t.Helper()
	stdout, stderr, got := u.update(slices.Concat(usualUpdate, []string{"-groups", "phones"}, args)...)
	if got != code {
		u.t.Fatalf("%s: exit code %d, want %d\n%s%s", what, got, code, stdout, stderr)
	}
	return stdout, stderr
}

func (u *updater) record() []cert.Certificate {
	u.t.Helper()
	return must[[]cert.Certificate](u.t)(readCertificates([]byte(u.read("nodes/phone1.crt"))))
}

// open opens the package as the phone does.
func (u *updater) open(present cert.Certificate) *enroll.Opened {
	u.t.Helper()
	p := must[*enroll.Update](u.t)(enroll.ReadUpdate([]byte(u.read("updates/phone1.update"))))
	pool := cert.NewCAPool()
	for _, ca := range must[[]cert.Certificate](u.t)(readCertificates([]byte(u.read("ca.crt")))) {
		pool.AddCA(ca)
	}
	if err := p.Verify(pool); err != nil {
		u.t.Fatal(err)
	}
	return must[*enroll.Opened](u.t)(p.Open(string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, u.phoneKey.Bytes())), present))
}

func TestUpdateCommand(t *testing.T) {
	u := newUpdater(t, oldCA, -1, 100)
	first := u.record()[0]
	stdout, stderr := u.want("first package", 0)
	o := u.open(first)
	created := o.Created
	want := fmt.Sprintf("Present certificate: nodes/phone1.crt, fingerprint %s, valid until %s\nPackage:     updates/phone1.update, %d bytes, created %s\n",
		fingerprintOf(first), minutes(first.NotAfter()), len(u.read("updates/phone1.update")), minutes(created))
	if stdout != want || stderr != "" {
		t.Errorf("%s%s\nwant\n%s", stdout, stderr, want)
	}
	if o.Config != updateTemplate || codec.EncodeKey(o.NetworkKeys[0]) != u.key || fingerprintOf(o.Cert) != fingerprintOf(first) ||
		time.Since(created) > time.Minute {
		t.Error("another content")
	}
	for name, mode := range map[string]os.FileMode{"updates/phone1.update": 0o644, "updates/phone1.update.state": 0o600} {
		if info := must[os.FileInfo](t)(os.Stat(filepath.Join(u.dir, name))); info.Mode() != mode {
			t.Errorf("%s: %v", name, info.Mode())
		}
	}
	if state := u.read("updates/phone1.update.state"); !strings.HasPrefix(state, fmt.Sprintf("bokupdate1 %d ", created.Unix())) || len(state) != 87 {
		t.Errorf("state %q", state)
	}

	// Nothing has changed.
	before := u.read("updates/phone1.update")
	stdout, stderr = u.want("the same", 3)
	if stdout != "Nothing to do: updates/phone1.update, certificate valid until "+minutes(first.NotAfter())+"\n" || stderr != "" || u.read("updates/phone1.update") != before {
		t.Errorf("%s%s", stdout, stderr)
	}

	// Each change leads to a new package with a greater time and, only for groups, to a new certificate.
	step := func(what string, certificates int, args ...string) *enroll.Opened {
		t.Helper()
		present := u.record()[0]
		stdout, _ := u.want(what, 0, args...)
		o := u.open(present)
		if !o.Created.After(created) || len(u.record()) != certificates || fingerprintOf(o.Cert) != fingerprintOf(u.record()[0]) {
			t.Fatalf("%s: %v after %v, %d certificates", what, o.Created, created, len(u.record()))
		}
		if strings.HasPrefix(stdout, "Certificate:") != (fingerprintOf(present) != fingerprintOf(o.Cert)) {
			t.Errorf("%s: %s", what, stdout)
		}
		created = o.Created
		u.want(what+", again", 3, args...)
		return o
	}
	u.write("phone.yml", updateTemplate+"# x\n")
	step("settings", 1)
	u.write("keys", newNetworkKeyLine()+u.key+"\n")
	if o := step("network keys", 1); len(o.NetworkKeys) != 2 {
		t.Error("the new key is missing")
	}
	more := u.commandGroups("family", "phones")
	if o := step("groups", 2, more...); !slices.Equal(o.Cert.Groups(), []string{"family", "phones"}) || o.Cert.Name() != "phone1.bok" {
		t.Errorf("%v", o.Cert.Groups())
	}
	// The order of the groups does not matter.
	u.want("other order", 3, u.commandGroups("phones", "family")...)
	if o := step("no groups", 3, u.commandGroups()...); len(o.Cert.Groups()) != 0 {
		t.Error(o.Cert.Groups())
	}
	if info := must[os.FileInfo](t)(os.Stat(filepath.Join(u.dir, "nodes/phone1.crt"))); info.Mode() != 0o644 {
		t.Errorf("record: %v", info.Mode())
	}

	// What is missing or damaged leads to a new package, never to an error.
	for what, change := range map[string]func(){
		"no state":        func() { os.Remove(filepath.Join(u.dir, "updates/phone1.update.state")) },
		"damaged state":   func() { u.write("updates/phone1.update.state", "x") },
		"no package":      func() { os.Remove(filepath.Join(u.dir, "updates/phone1.update")) },
		"damaged package": func() { u.write("updates/phone1.update", u.read("updates/phone1.update")[:300]) },
		"interrupted":     func() { u.write("updates/phone1.update.tmp", "x"); u.write("updates/phone1.update.state", "") },
	} {
		change()
		step(what, 3, u.commandGroups()...)
	}
	for _, name := range []string{"updates", "nodes"} {
		files, _ := filepath.Glob(filepath.Join(u.dir, name, "*.tmp"))
		if len(files) != 0 {
			t.Errorf("left: %q", files)
		}
	}
}

func newNetworkKeyLine() string {
	return codec.EncodeKey([codec.KeyLen]byte(bytes.Repeat([]byte{byte(time.Now().Nanosecond())}, codec.KeyLen))) + "\n"
}

// commandGroups replaces the usual groups, because the last flag counts.
func (u *updater) commandGroups(groups ...string) []string {
	return []string{"-groups", strings.Join(groups, ",")}
}

func TestUpdateRenewal(t *testing.T) {
	u := newUpdater(t, oldCA, -31, 100)
	first := u.record()[0]
	// Older than -renew-after.
	stdout, stderr := u.want("renewal", 0)
	next := u.record()[0]
	if len(u.record()) != 2 || fingerprintOf(u.record()[1]) != fingerprintOf(first) || stderr != "" || !strings.HasPrefix(stdout, "Certificate: nodes/phone1.crt, fingerprint "+fingerprintOf(next)) {
		t.Fatalf("%s%s", stdout, stderr)
	}
	if d := time.Until(next.NotAfter()); d > 365*24*time.Hour || d < 364*24*time.Hour || !slices.Equal(next.Groups(), []string{"phones"}) {
		t.Errorf("valid for %v", d)
	}
	u.want("young", 3)
	// A shorter validity is allowed, with a warning.
	if _, stderr = u.want("shorter", 0, "-duration", "800h", "-groups", "a"); !strings.HasPrefix(stderr, "Warning: the new certificate ends before the present one, on ") {
		t.Error(stderr)
	}

	// Another CA in front: a new certificate from it.
	other := newOffice(t, nil)
	u.write("both.crt", other.read("ca.crt")+u.read("ca.crt"))
	u.write("other.key", other.read("ca.key"))
	u.want("another CA", 0, "-ca-crt", "both.crt", "-ca-key", "other.key")
	if issuer := u.record()[0].Issuer(); issuer != fingerprintOf(other.ca) {
		t.Error("the certificate comes from the old CA")
	}
	// The record contains certificates of the old CA, which is gone now.
	u.write("ca.crt", other.read("ca.crt"))
	u.want("only the new CA", 0, "-ca-key", "other.key")
}

// TestUpdateEndOfCA: in the last year of a CA everything ends with it, also with a value for -duration.
func TestUpdateEndOfCA(t *testing.T) {
	u := newUpdater(t, days(-300, 20), -40, 10)
	end := u.ca.NotAfter()
	warning := fmt.Sprintf("Warning: the certificate ends with the CA \"example-net\" on %s, before the validity that was asked for\n", minutes(end))
	for i, args := range [][]string{{"-duration", "8760h"}, nil} {
		_, stderr := u.want("renewal", []int{0, 3}[i], args...)
		if stderr != warning {
			t.Errorf("%q", stderr)
		}
	}
	if !u.record()[0].NotAfter().Equal(end) {
		t.Errorf("ends at %v", u.record()[0].NotAfter())
	}
	// Although the certificate is old, a new one would gain nothing.
	u.issue("nodes/phone1.crt", "phone1.bok", "10.20.30.7/24", u.sameKey(func(tbs *cert.TBSCertificate) {
		days(-40, 0)(tbs)
		tbs.NotAfter = end
		tbs.Groups = []string{"phones"}
	}))
	u.want("changed file", 0)
	u.want("old, but nothing to gain", 3)
	u.write("phone.yml", updateTemplate+"# x\n")
	u.want("changed settings", 0)
	if len(u.record()) != 1 {
		t.Errorf("%d certificates", len(u.record()))
	}
}

func TestUpdateRecord(t *testing.T) {
	u := newUpdater(t, func(tbs *cert.TBSCertificate) { days(-900, 400)(tbs) }, -40, 10)
	present := u.read("nodes/phone1.crt")
	old := func(from, to int) (string, string) {
		fingerprint := u.issue("old.crt", "phone1.bok", "10.20.30.7/24", u.sameKey(days(from, to)))
		return u.read("old.crt"), fingerprint
	}
	recent, _ := old(-700, -364)
	ancient, gone := old(-800, -366)
	u.write("nodes/phone1.crt", present+recent+ancient)
	stdout, _ := u.want("renewal", 0)
	if !strings.Contains(stdout, "\nRemoved:     "+gone+"\nPackage:") || len(u.record()) != 3 {
		t.Errorf("%d certificates, %s", len(u.record()), stdout)
	}
}

func TestUpdateErrors(t *testing.T) {
	u := newUpdater(t, oldCA, -1, 100)
	usage := "Run \"bok update -h\" for the usage.\n"
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "-cert is missing"},
		{[]string{"-cert", "x"}, "-groups is missing, an empty value means none"},
		{[]string{"-cert", "x", "-groups", ""}, "-template is missing"},
		{[]string{"-cert", "x", "-groups", "", "-template", "x"}, "-out is missing"},
		{[]string{"-cert", "x", "-groups", "", "-template", "x", "-out", "x"}, "-out: the name must end in .update"},
		{append(slices.Clone(usualUpdate), "-groups", "", "x"), "update accepts no arguments"},
		{append(slices.Clone(usualUpdate), "-groups", "", "-renew-after", "0"), "-renew-after: must be positive"},
		{append(slices.Clone(usualUpdate), "-groups", "", "-duration", "720h"), "-duration: must be longer than -renew-after"},
		{[]string{"-x"}, "flag provided but not defined: -x"},
	} {
		stdout, stderr, code := u.update(c.args...)
		if code != 2 || stdout != "" || stderr != "bok: "+c.want+"\n"+usage {
			t.Errorf("%q: exit code %d, %s", c.args, code, stderr)
		}
	}
	if stdout, _, code := u.update("-h"); code != 0 || !strings.HasPrefix(stdout, "Usage: bok update ") {
		t.Errorf("exit code %d, %s", code, stdout)
	}

	record, fingerprint := u.read("nodes/phone1.crt"), fingerprintOf(u.record()[0])
	issued := func(change func(*cert.TBSCertificate)) string {
		u.issue("other.crt", "phone1.bok", "10.20.30.7/24", change)
		return u.read("other.crt")
	}
	foreign := newOffice(t, nil)
	future := time.Now().Add(25 * time.Hour).Unix()
	for _, c := range []struct {
		file, content string
		want          string
		args          []string
	}{
		{"nodes/phone1.crt", "x", "nodes/phone1.crt: not a certificate of Nebula", nil},
		{"nodes/phone1.crt", strings.Repeat("\n", 1<<16+1), "nodes/phone1.crt: larger than 64 KiB", nil},
		{"nodes/phone1.crt", u.read("ca.crt"), "nodes/phone1.crt: no certificate of a node", nil},
		{"nodes/phone1.crt", record + issued(nil), "nodes/phone1.crt: the certificates belong to different nodes", nil},
		{"nodes/phone1.crt", record + issued(u.sameKey(func(tbs *cert.TBSCertificate) { tbs.Name = "x" })), "nodes/phone1.crt: the certificates belong to different nodes", nil},
		{"nodes/phone1.crt", record + issued(u.sameKey(func(tbs *cert.TBSCertificate) { tbs.Networks[0] = netip.MustParsePrefix("10.20.30.8/24") })), "nodes/phone1.crt: the certificates belong to different nodes", nil},
		{"nodes/phone1.crt", record + issued(u.sameKey(func(tbs *cert.TBSCertificate) {
			tbs.UnsafeNetworks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		})), "nodes/phone1.crt: the certificates belong to different nodes", nil},
		{"nodes/phone1.crt", issued(u.sameKey(days(-10, -1))), "certificate: expired, this node needs an invitation", nil},
		{"nodes/phone1.crt", issued(u.sameKey(days(1, 10))), "clock: behind the present certificate. If the clock was wrong before, remove the first certificate from nodes/phone1.crt and block it", nil},
		{"ca.crt", foreign.read("ca.crt"), "certificate: was not issued by a CA in ca.crt", nil},
		{"phone.yml", updateTemplate + "pki: {blocklist: [' " + strings.ToUpper(fingerprint) + "']}\n", "certificate: is on the block list of the template", nil},
		// Also if the package would get a new certificate, which is not on the list.
		{"phone.yml", updateTemplate + "pki: {blocklist: [" + fingerprint + "]}\n", "certificate: is on the block list of the template", []string{"-groups", "x"}},
		{"phone.yml", phoneTemplate, "template: bok_updates.fetch is missing, the node would never ask again. Set it to true, or to false to end its updates", nil},
		{"phone.yml", phoneTemplate + "bok_updates: {}\n", "template: bok_updates.fetch is missing, the node would never ask again. Set it to true, or to false to end its updates", nil},
		{"phone.yml", updateTemplate + "logging: {level: info}\n", "template: logging must not be set", nil},
		{"phone.yml", updateTemplate + "x: 1\nx: 2\n", "template: config:11: x: repeats the name in line 10", nil},
		{"updates/phone1.update.state", fmt.Sprintf("bokupdate1 %d %s\n", future, strings.Repeat("0", 64)),
			"clock: the last package was made at " + minutes(time.Unix(future, 0)) + ", more than a day in the future", nil},
		{"keys", "x", "keys: line 1: not a bok1 key", nil},
		{"x", "", "groups: entry 2 is empty", []string{"-groups", "a,"}},
	} {
		before := ""
		if u.exists(c.file) {
			before = u.read(c.file)
		}
		u.write(c.file, c.content)
		stdout, stderr := u.want(c.want, 1, c.args...)
		if stdout != "" || stderr != "bok: "+c.want+"\n" {
			t.Errorf("%s%s\nwant %s", stdout, stderr, c.want)
		}
		if u.write(c.file, before); before == "" {
			os.Remove(filepath.Join(u.dir, c.file))
		}
		if u.exists("updates/phone1.update") {
			t.Fatalf("%s: a package was written", c.want)
		}
	}
	// An explicit "false" is allowed.
	u.write("phone.yml", phoneTemplate+"bok_updates: {fetch: false}\n")
	if _, stderr := u.want("the last update", 0); stderr != "Warning: bok_updates.fetch is false, this is the last package that the node takes\n" {
		t.Error(stderr)
	}
}

// TestUpdateForeignPackage: a file that somebody else has put into -out decides nothing.
func TestUpdateForeignPackage(t *testing.T) {
	u := newUpdater(t, oldCA, -1, 100)
	header := append([]byte("bokupd1\n"), u.phoneKey.PublicKey().Bytes()...)
	header = append(header, 0xff, 0xff, 0xff, 0xf0)
	header = append(header, must[[]byte](t)(hex.DecodeString(fingerprintOf(u.ca)))...)
	u.write("updates/phone1.update", string(append(header, make([]byte, 300)...)))
	u.want("foreign package", 0)
	if o := u.open(u.record()[0]); time.Until(o.Created) > time.Minute {
		t.Errorf("created %v", o.Created)
	}
	// One that is a few hours ahead, after a wrong clock.
	ahead := time.Now().Add(3 * time.Hour).Unix()
	u.write("updates/phone1.update.state", fmt.Sprintf("bokupdate1 %d %s\n", ahead, strings.Repeat("0", 64)))
	u.want("ahead", 0)
	if o := u.open(u.record()[0]); o.Created.Unix() != ahead+1 {
		t.Errorf("created %v", o.Created)
	}
}

func TestUpdatePassphrase(t *testing.T) {
	u := newUpdater(t, oldCA, -1, 100)
	u.write("ca.key", string(must[[]byte](t)(cert.EncryptAndMarshalSigningPrivateKey(cert.Curve_CURVE25519, u.caKey, []byte("secret words"),
		cert.NewArgon2Parameters(64, 1, 1)))))
	if _, stderr := u.want("none", 1); stderr != "bok: CA key: needs a passphrase\n" {
		t.Error(stderr)
	}
	u.env = []string{"NEBULA_CA_PASSPHRASE=x"}
	if _, stderr := u.want("wrong", 1); stderr != "bok: CA key: wrong passphrase or damaged file\n" {
		t.Error(stderr)
	}
	u.write("words", "secret words\nmore\n")
	u.want("from a file", 0, "-ca-passphrase-file", "words")
	os.Chmod(filepath.Join(u.dir, "words"), 0o644)
	u.write("phone.yml", updateTemplate+"# x\n")
	if _, stderr := u.want("readable by all", 1, "-ca-passphrase-file", "words"); !strings.HasPrefix(stderr, "bok: words: ") {
		t.Error(stderr)
	}
	u.env = []string{"NEBULA_CA_PASSPHRASE=secret words"}
	u.want("from the environment", 0)
}

// TestUpdatesAtOnce: each call adds its certificate, and none is lost.
func TestUpdatesAtOnce(t *testing.T) {
	u := newUpdater(t, oldCA, -1, 100)
	var all sync.WaitGroup
	for i := range 8 {
		all.Go(func() {
			u.want("at once", 0, "-groups", fmt.Sprint("g", i), "-out", fmt.Sprintf("updates/%d.update", i%2))
		})
	}
	all.Wait()
	groups := make(map[string]bool)
	for _, c := range u.record() {
		groups[c.Groups()[0]] = true
	}
	if len(u.record()) != 9 || len(groups) != 9 {
		t.Errorf("%d certificates", len(u.record()))
	}
}

func TestUpdateLock(t *testing.T) {
	defer func(d time.Duration) { lockWait = d }(lockWait)
	lockWait = 300 * time.Millisecond
	a, b := t.TempDir(), t.TempDir()
	unlock, err := lockForUpdate(filepath.Join(a, "x"), filepath.Join(a, "y")) // one directory for both
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockForUpdate(filepath.Join(b, "x"), filepath.Join(a, "y")); err == nil || err.Error() != a+": is locked by another program" {
		t.Error(err)
	}
	// What was locked before the error is free again.
	again, err := lockForUpdate(filepath.Join(b, "x"), filepath.Join(b, "y"))
	if err != nil {
		t.Fatal(err)
	}
	again()
	unlock()
	for _, pair := range [][2]string{{a, b}, {b, a}} {
		unlock, err := lockForUpdate(filepath.Join(pair[0], "x"), filepath.Join(pair[1], "y"))
		if err != nil {
			t.Fatal(err)
		}
		unlock()
	}
	// "bok invite" uses the same kind of lock.
	f := must[*os.File](t)(os.Open(a))
	defer f.Close()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if _, err := lockForUpdate(filepath.Join(a, "x"), filepath.Join(b, "y")); err == nil {
		t.Error("the lock of another program does not count")
	}
}

// TestUpdateRecordChanged: somebody else changes the record while the program works.
func TestUpdateRecordChanged(t *testing.T) {
	u := newUpdater(t, oldCA, -1, 100)
	t.Chdir(u.dir)
	c := &update{}
	c.enrollOptions.cert = "nodes/phone1.crt"
	c.recordPath = c.enrollOptions.cert
	c.now = time.Now()
	if err := c.readRecord(); err != nil {
		t.Fatal(err)
	}
	changed := u.read("nodes/phone1.crt") + "\n"
	u.write("nodes/phone1.crt", changed)
	if _, err := c.writeRecord(c.record[0]); err == nil || err.Error() != "nodes/phone1.crt: was changed by another program" {
		t.Error(err)
	}
	if u.read("nodes/phone1.crt") != changed || u.exists("nodes/phone1.crt.tmp") {
		t.Error("the file was changed")
	}
}

// TestEnrollWithRecord: "bok enroll -cert" takes the present certificate of a record.
func TestEnrollWithRecord(t *testing.T) {
	o := newOffice(t, oldCA)
	request := must[*enroll.Request](t)(enroll.ParseRequest(o.phone.Request))
	key := func(from, to int) func(*cert.TBSCertificate) {
		return func(tbs *cert.TBSCertificate) { days(from, to)(tbs); tbs.PublicKey = request.NodeKey[:] }
	}
	want := o.issue("a.crt", "phone", "10.20.30.7/24", key(-1, 10))
	o.issue("b.crt", "phone", "10.20.30.7/24", key(-30, 5))
	o.write("record", o.read("a.crt")+o.read("b.crt"))
	_, stderr, code := o.run(o.command("-cert", "record", "-template", "phone.yml", "-out", "reply", "-check", o.phone.Check, "request.txt"))
	if code != 0 {
		t.Fatal(stderr)
	}
	if got := o.open(""); fingerprintOf(o.certificate(got.PKI.Cert)) != want {
		t.Error("not the present certificate")
	}
	o.issue("b.crt", "nas", "10.20.30.7/24", key(-30, 5))
	o.write("record", o.read("a.crt")+o.read("b.crt"))
	_, stderr, code = o.run(o.command("-cert", "record", "-template", "phone.yml", "-out", "reply2", "-check", o.phone.Check, "request.txt"))
	if code != 1 || stderr != "bok: record: more than one certificate\n" {
		t.Errorf("exit code %d, %s", code, stderr)
	}
}

// TestUpdateFileNames: the record is never lost, whatever its name is.
func TestUpdateFileNames(t *testing.T) {
	u := newUpdater(t, oldCA, -31, 100)
	record := u.read("nodes/phone1.crt")
	os.Symlink("nodes", filepath.Join(u.dir, "other"))
	for _, name := range []string{"x.update", "x.update.state", "x.update.tmp", "x.update.state.tmp"} {
		u.write("nodes/"+name, record)
		for _, out := range []string{"nodes/x.update", "other/x.update", "nodes/../nodes/x.update"} {
			_, stderr := u.want(name, 2, "-cert", "nodes/"+name, "-out", out)
			if stderr != "bok: -cert: is one of the files that are written for -out\n" || u.read("nodes/"+name) != record {
				t.Errorf("%s with %s: %s", name, out, stderr)
			}
		}
		os.Remove(filepath.Join(u.dir, "nodes", name))
	}
	// A link stays, and the file behind it gets the new certificate.
	os.Symlink("nodes/phone1.crt", filepath.Join(u.dir, "link.crt"))
	u.want("through a link", 0, "-cert", "link.crt")
	if info := must[os.FileInfo](t)(os.Lstat(filepath.Join(u.dir, "link.crt"))); info.Mode()&os.ModeSymlink == 0 || len(u.record()) != 2 {
		t.Errorf("%v, %d certificates", info.Mode(), len(u.record()))
	}
	if _, stderr := u.want("nothing there", 1, "-cert", "nodes/x"); stderr != "bok: nodes/x: no such file or directory\n" {
		t.Error(stderr)
	}
}

// TestReplaceFileLink: somebody puts a link in the place of the temporary file. The mode of the file behind
// it must not change.
func TestReplaceFileLink(t *testing.T) {
	directory := t.TempDir()
	victim, name := filepath.Join(directory, "victim"), filepath.Join(directory, "x")
	if err := os.WriteFile(victim, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	end, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		for {
			select {
			case <-end:
				return
			default:
			}
			if info, err := os.Lstat(name + ".tmp"); err == nil && info.Mode().IsRegular() {
				os.Remove(name + ".tmp")
				os.Symlink(victim, name+".tmp")
			}
		}
	}()
	for range 200 {
		replaceFile(name, []byte("x"), 0o644, nil) // can fail, because the file is gone
	}
	close(end)
	<-ended
	if info := must[os.FileInfo](t)(os.Stat(victim)); info.Mode() != 0o600 || info.Size() != 0 {
		t.Errorf("%v, %d bytes", info.Mode(), info.Size())
	}
}

// TestUpdateInterrupted: the record is written first, so a certificate that was signed is never lost, and the
// next call signs no further one.
func TestUpdateInterrupted(t *testing.T) {
	u := newUpdater(t, oldCA, -31, 100)
	blocked := filepath.Join(u.dir, "updates/phone1.update")
	os.Mkdir(blocked, 0o700)
	os.WriteFile(filepath.Join(blocked, "x"), nil, 0o600)
	stdout, _ := u.want("the package cannot be written", 1)
	if len(u.record()) != 2 || stdout != fmt.Sprintf("Certificate: nodes/phone1.crt, fingerprint %s, valid until %s\n", fingerprintOf(u.record()[0]), minutes(u.record()[0].NotAfter())) {
		t.Fatalf("%d certificates, %s", len(u.record()), stdout)
	}
	os.RemoveAll(blocked)
	if u.want("again", 0); len(u.record()) != 2 {
		t.Errorf("%d certificates", len(u.record()))
	}
}

// TestUpdateOfAnotherNode: a package for another phone in -out says nothing about this one.
func TestUpdateOfAnotherNode(t *testing.T) {
	u := newUpdater(t, oldCA, -1, 100)
	ahead := time.Now().Add(5 * time.Hour).Unix()
	u.write("updates/phone1.update.state", fmt.Sprintf("bokupdate1 %d %s\n", ahead, strings.Repeat("0", 64)))
	u.want("ahead", 0)
	foreign := u.read("updates/phone1.update")
	os.Remove(filepath.Join(u.dir, "updates/phone1.update.state"))
	u.phoneKey = must[*ecdh.PrivateKey](t)(ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{6}, 32)))
	u.issue("nodes/phone1.crt", "phone2.bok", "10.20.30.8/24", u.sameKey(func(tbs *cert.TBSCertificate) { tbs.Groups = []string{"phones"} }))
	u.write("updates/phone1.update", foreign)
	u.want("another phone", 0)
	if o := u.open(u.record()[0]); o.Created.Unix() >= ahead {
		t.Errorf("created %v", o.Created)
	}
}
