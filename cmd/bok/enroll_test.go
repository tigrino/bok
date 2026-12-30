//go:build linux

package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/skip2/go-qrcode"
	"github.com/slackhq/nebula/cert"
	"github.com/tigrino/bok/internal/codec"
	"github.com/tigrino/bok/internal/enroll"
	"github.com/tigrino/bok/internal/libbok"
	"golang.org/x/sys/unix"
)

const phoneTemplate = `# Configuration for all phones
static_host_map: {10.20.30.1: ["203.0.113.10:23817"]}
lighthouse: {hosts: [10.20.30.1]}
firewall:
  outbound: [{port: any, proto: any, host: any}]
  inbound:
    - {port: any, proto: icmp, host: any}
bok: {}
`

type phoneRequest struct{ Request, Check, State string }

// office is the directory of the administrator, and a phone that has sent a request.
type office struct {
	t     *testing.T
	dir   string
	ca    cert.Certificate
	caKey ed25519.PrivateKey
	key   string // network key
	phone phoneRequest
}

func signCA(t *testing.T, change func(*cert.TBSCertificate)) (cert.Certificate, ed25519.PrivateKey) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	tbs := &cert.TBSCertificate{
		Version: cert.Version2, Name: "example-net", IsCA: true, PublicKey: public,
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(1000 * 24 * time.Hour),
	}
	if change != nil {
		change(tbs)
	}
	return must[cert.Certificate](t)(tbs.Sign(nil, cert.Curve_CURVE25519, key)), key
}

func pemOf(t *testing.T, c cert.Certificate) string {
	t.Helper()
	return string(must[[]byte](t)(c.MarshalPEM()))
}

func newPhone(t *testing.T, name, nodeKey string) phoneRequest {
	t.Helper()
	var r struct {
		phoneRequest
		Error string
	}
	if err := json.Unmarshal([]byte(new(libbok.Library).EnrollRequest(name, nodeKey)), &r); err != nil || r.Error != "" {
		t.Fatal(err, r.Error)
	}
	return r.phoneRequest
}

func newOffice(t *testing.T, change func(*cert.TBSCertificate)) *office {
	t.Helper()
	o := &office{t: t, dir: t.TempDir()}
	o.ca, o.caKey = signCA(t, change)
	var secret [codec.KeyLen]byte
	rand.Read(secret[:])
	o.key = codec.EncodeKey(secret)
	o.write("ca.crt", pemOf(t, o.ca))
	o.write("ca.key", string(cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, o.caKey)))
	o.write("keys", o.key+"\n")
	o.write("phone.yml", phoneTemplate)
	o.receive(newPhone(t, "phone", ""))
	return o
}

func (o *office) receive(r phoneRequest) {
	o.t.Helper()
	o.phone = r
	o.write("request.txt", r.Request+"\n")
}

func (o *office) write(name, content string) {
	o.t.Helper()
	if err := os.WriteFile(filepath.Join(o.dir, name), []byte(content), 0o600); err != nil {
		o.t.Fatal(err)
	}
}

func (o *office) exists(name string) bool {
	_, err := os.Lstat(filepath.Join(o.dir, name))
	return err == nil
}

func (o *office) read(name string) string {
	o.t.Helper()
	return string(must[[]byte](o.t)(os.ReadFile(filepath.Join(o.dir, name))))
}

// command runs in the directory of the administrator, without a terminal.
func (o *office) command(args ...string) *exec.Cmd {
	cmd := command(o.t.Context(), append([]string{"enroll"}, args...)...)
	cmd.Dir = o.dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd
}

func (o *office) run(cmd *exec.Cmd) (stdout, stderr string, code int) {
	o.t.Helper()
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	var exit *exec.ExitError
	if err := cmd.Run(); err != nil && !errors.As(err, &exit) {
		o.t.Fatal(err)
	}
	checkRaces(o.t, errOut.String())
	return out.String(), errOut.String(), cmd.ProcessState.ExitCode()
}

// onTerminal starts the program with a terminal and the request from stdin or a file.
func (o *office) onTerminal(stdin string, args ...string) *screen {
	o.t.Helper()
	cmd := o.command(args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	master, slave := openPty(o.t)
	return startOnTerminal(o.t, master, slave, cmd)
}

var usual = []string{"-networks", "10.20.30.7/24", "-template", "phone.yml", "-out", "reply"}

func with(args ...string) []string { return append(slices.Clone(usual), args...) }

type opened struct {
	Network, Config, Keys string
	CACheck               string `json:"ca_check"`
	Known                 bool
	PKI                   struct{ CA, Cert, Key string }
	Error                 string
}

// open opens the reply on the phone, and lets the library check the result.
func (o *office) open(known string) opened {
	o.t.Helper()
	var library libbok.Library
	var r opened
	if err := json.Unmarshal([]byte(library.EnrollOpen(o.phone.State, o.read("reply"), known)), &r); err != nil || r.Error != "" {
		o.t.Fatal(err, r.Error)
	}
	pki := must[[]byte](o.t)(json.Marshal(map[string]string{"ca": r.PKI.CA, "cert": r.PKI.Cert, "key": r.PKI.Key}))
	if result := library.Check(r.Config, r.Keys, string(pki)); strings.Contains(result, `"error"`) {
		o.t.Fatalf("the library refuses the content of the reply: %s", result)
	}
	return r
}

func (o *office) certificate(text string) cert.Certificate {
	o.t.Helper()
	c, _, err := cert.UnmarshalCertificateFromPEM([]byte(text))
	if err != nil {
		o.t.Fatal(err)
	}
	return c
}

// secretsIn returns the first secret of the administrator or the phone in a text.
func (o *office) secretsIn(text string) string {
	for name, secret := range map[string]string{
		"network key": o.key[5:],
		"CA key":      strings.Split(string(cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, o.caKey)), "\n")[1],
		"state":       o.phone.State[10:],
	} {
		if strings.Contains(text, secret[:20]) {
			return name
		}
	}
	return ""
}

func TestEnroll(t *testing.T) {
	for name, version := range map[string]cert.Version{"version 1": cert.Version1, "version 2": cert.Version2} {
		t.Run(name, func(t *testing.T) {
			o := newOffice(t, func(tbs *cert.TBSCertificate) { tbs.Version = version })
			start := time.Now().Truncate(time.Second)
			stdout, stderr, code := o.run(o.command(with("-groups", "phones, staff", "-name", "phone 7", "-check", o.phone.Check, "request.txt")...))
			if code != 0 {
				t.Fatalf("exit code %d: %s", code, stderr)
			}
			r := o.open("")
			crt := o.certificate(r.PKI.Cert)
			if r.Config != phoneTemplate || r.Keys != o.key+"\n" || r.PKI.CA != pemOf(t, o.ca) || o.read("reply.crt") != r.PKI.Cert {
				t.Error("the reply has another content")
			}
			end := time.Now()
			if crt.Version() != version || crt.Name() != "phone 7" || fmt.Sprint(crt.Networks()) != "[10.20.30.7/24]" || !slices.Equal(crt.Groups(), []string{"phones", "staff"}) ||
				crt.NotBefore().Before(start.Add(-5*time.Minute)) || crt.NotBefore().After(end.Add(-5*time.Minute)) ||
				crt.NotAfter().Before(start.Add(8760*time.Hour)) || crt.NotAfter().After(end.Add(8760*time.Hour)) {
				t.Errorf("certificate %s", crt)
			}
			for _, name := range []string{"reply", "reply.crt"} {
				if info, err := os.Stat(filepath.Join(o.dir, name)); err != nil || info.Mode() != 0o600 {
					t.Errorf("%s: mode %v, %v", name, info.Mode(), err)
				}
			}

			key, err := codec.DecodeKey(o.key)
			if err != nil {
				t.Fatal(err)
			}
			format := "2006-01-02 15:04 UTC"
			wantErr := fmt.Sprintf("Name:      \"phone 7\"\nNetworks:  10.20.30.7/24\nGroups:    \"phones\", \"staff\"\nValid:     %s to %s\nKeys:      %s\nCA:        \"example-net\", signs\nCode of the network: %s\n",
				crt.NotBefore().UTC().Format(format), crt.NotAfter().UTC().Format(format), must[*codec.Key](t)(codec.Derive(key)).Fingerprint(), enroll.CACheck(o.ca))
			if stderr != wantErr {
				t.Errorf("stderr %q\nwant   %q", stderr, wantErr)
			}
			want := fmt.Sprintf("Certificate: reply.crt, fingerprint %s\nReply:       reply, %d characters\nKeep the certificate. Its fingerprint is needed to block the phone if it is lost.\nCode of the network: %s\n%s",
				must[string](t)(crt.Fingerprint()), len(o.read("reply")), enroll.CACheck(o.ca), networkCodeText)
			if stdout != want {
				t.Errorf("stdout %q\nwant   %q", stdout, want)
			}
		})
	}
}

// TestEnrollErrors: none of these calls writes a file.
func TestEnrollErrors(t *testing.T) {
	o := newOffice(t, func(tbs *cert.TBSCertificate) {
		tbs.Groups = []string{"phones"}
		tbs.Networks = []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
	})
	right := []string{"-name", "phone", "-check", o.phone.Check, "request.txt"}
	extra := func(args ...string) []string { return with(append(args, right...)...) }
	const hint = "\nRun \"bok enroll -h\" for the usage."

	// Another CA in all variants that are refused.
	other, otherKey := signCA(t, nil)
	expired, _ := signCA(t, func(tbs *cert.TBSCertificate) { tbs.NotAfter = time.Now().Add(-time.Hour) })
	future, _ := signCA(t, func(tbs *cert.TBSCertificate) { tbs.NotBefore = time.Now().Add(time.Hour) })
	v1, v1Key := signCA(t, func(tbs *cert.TBSCertificate) { tbs.Version = cert.Version1 })
	p256Key := must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	p256 := must[cert.Certificate](t)((&cert.TBSCertificate{
		Version: cert.Version2, Name: "p256", IsCA: true, Curve: cert.Curve_P256, PublicKey: must[[]byte](t)(p256Key.PublicKey.Bytes()),
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}).Sign(nil, cert.Curve_P256, must[[]byte](t)(p256Key.Bytes())))
	fullCA := pemOf(t, o.ca)
	files := map[string]string{
		"other.crt":    pemOf(t, other),
		"expired.crt":  pemOf(t, expired),
		"future.crt":   pemOf(t, future),
		"v1.crt":       pemOf(t, v1),
		"p256.crt":     pemOf(t, p256),
		"second.crt":   fullCA + pemOf(t, p256),
		"twice.crt":    fullCA + fullCA,
		"cut.crt":      fullCA[:len(fullCA)/2],
		"broken.crt":   strings.Replace(fullCA, "V2", "V9", 2),
		"other.key":    string(cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, otherKey)),
		"v1.key":       string(cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, v1Key)),
		"p256.key":     string(cert.MarshalSigningPrivateKeyToPEM(cert.Curve_P256, must[[]byte](t)(p256Key.Bytes()))),
		"mixed.key":    string(cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, slices.Concat(otherKey[:32], o.caKey[32:]))),
		"nokeys":       "# nothing\n",
		"wrongkeys":    o.key + "\nbok1:x\n",
		"large":        strings.Repeat(" ", 64<<10+1),
		"large.yml":    phoneTemplate + strings.Repeat("#", 32<<10+1-len(phoneTemplate)),
		"secret.yml":   phoneTemplate + "# " + o.key + "\n",
		"deep.yml":     phoneTemplate + "x: " + strings.Repeat("[", 40) + strings.Repeat("]", 40) + "\n",
		"aliases.yml":  phoneTemplate + aliases(),
		"ports.yml":    strings.Replace(phoneTemplate, "bok: {}", "    - {port: 1-60000, proto: tcp, host: any}\n    - {port: 1-60000, proto: udp, host: any}\nbok: {}", 1),
		"escaped.yml":  fmt.Sprintf("%sx: \"\\x62ok1:%s\\x%02x%s\"\n", phoneTemplate, o.key[5:25], o.key[25], o.key[26:]),
		"bare.yml":     phoneTemplate + "x: " + o.key[5:] + "\n",
		"state.yml":    phoneTemplate + "# " + o.phone.State + "\n",
		"private.yml":  phoneTemplate + "pki: {key: " + strconv.Quote(o.read("ca.key")) + "}\n",
		"ca.yml":       phoneTemplate + "pki: {ca: ca.crt}\n",
		"cert.yml":     phoneTemplate + "pki: {cert: null}\n",
		"key.yml":      phoneTemplate + "pki: {key: /etc/bok/node.key}\n",
		"section.yml":  strings.Replace(phoneTemplate, "bok: {}", "", 1),
		"junk.yml":     strings.Replace(phoneTemplate, "bok: {}", "bok: {junk: 1}", 1),
		"syntax.yml":   "bok: [\n",
		"latin.yml":    phoneTemplate + "# \xe4\n",
		"nul.yml":      phoneTemplate + "# \x00\n",
		"rule.yml":     strings.Replace(phoneTemplate, "proto: icmp", "proto: nonsense", 1),
		"damaged.txt":  o.phone.Request[:len(o.phone.Request)-3],
		"more.txt":     o.phone.Request + "\nWFQG-WM6W-TZKC-FPQQ\n",
		"other.txt":    newPhone(t, "phone", "").Request,
		"loworder.txt": lowOrder(t, o.phone.Request),
		"private.txt":  newPhone(t, "lighthouse BEGIN PRIVATE KEY", "").Request,
		"empty":        "",
	}
	for range 5 {
		c, _ := signCA(t, nil)
		files["five.crt"] += pemOf(t, c)
	}
	for name, content := range files {
		o.write(name, content)
	}
	for _, name := range []string{"open.key", "openkeys"} {
		o.write(name, o.read(map[string]string{"open.key": "ca.key", "openkeys": "keys"}[name]))
		if err := os.Chmod(filepath.Join(o.dir, name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Mkfifo(filepath.Join(o.dir, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	const missing = ": no such file or directory"
	const wrongCode = "the code does not belong to this request, nothing was signed"

	for name, c := range map[string]struct {
		args []string
		want string // the beginning, if it ends with "..."
	}{
		"no arguments":         {nil, "enroll needs the file with the request as its last argument, or - for a pipe" + hint},
		"no request":           {usual, "enroll needs the file with the request as its last argument, or - for a pipe" + hint},
		"two requests":         {extra("request.txt"), "enroll needs the file with the request as its last argument, or - for a pipe" + hint},
		"unknown flag":         {extra("-force"), "flag provided but not defined: -force" + hint},
		"no template":          {[]string{"-out", "reply", "-networks", "10.20.30.7/24", "request.txt"}, "-template is missing" + hint},
		"no output":            {[]string{"-template", "phone.yml", "-networks", "10.20.30.7/24", "request.txt"}, "-out is missing" + hint},
		"no networks":          {[]string{"-template", "phone.yml", "-out", "reply", "request.txt"}, "-networks or -cert is missing" + hint},
		"cert and networks":    {extra("-cert", "x"), "-cert and -networks exclude each other" + hint},
		"cert and groups":      {[]string{"-template", "phone.yml", "-out", "reply", "-cert", "x", "-groups", "", "request.txt"}, "-cert and -groups exclude each other" + hint},
		"cert and name":        {[]string{"-template", "phone.yml", "-out", "reply", "-cert", "x", "-name", "x", "request.txt"}, "-cert and -name exclude each other" + hint},
		"cert and duration":    {[]string{"-template", "phone.yml", "-out", "reply", "-cert", "x", "-duration", "1h", "request.txt"}, "-cert and -duration exclude each other" + hint},
		"check without a name": {with("-check", o.phone.Check, "request.txt"), "-check needs -name or -cert" + hint},

		"request missing":           {with("nothing"), "nothing" + missing},
		"request is a pipe":         {with("pipe"), "pipe: not a regular file"},
		"request is a directory":    {with("."), ".: not a regular file"},
		"request too large":         {with("large"), "request: longer than 64 KiB"},
		"request empty":             {with("empty"), "request: not a request of Bok"},
		"request damaged":           {with("damaged.txt"), "request: damaged"},
		"request with a code":       {with("more.txt"), "request: damaged"},
		"request as an argument":    {with(o.phone.Request), o.phone.Request + missing},
		"key of low order":          {with("-name", "phone", "-check", o.phone.Check, "loworder.txt"), "request: damaged"},
		"CA missing":                {extra("-ca-crt", "nothing"), "nothing" + missing},
		"CA is a pipe":              {extra("-ca-crt", "pipe"), "pipe: not a regular file"},
		"CA is empty":               {extra("-ca-crt", "empty"), "empty: not a certificate of Nebula"},
		"CA too large":              {extra("-ca-crt", "large"), "large: larger than 64 KiB"},
		"CA cut":                    {extra("-ca-crt", "cut.crt"), "cut.crt: not a certificate of Nebula"},
		"CA unusable":               {extra("-ca-crt", "broken.crt"), "broken.crt: certificate 1 is not usable"},
		"five CAs":                  {extra("-ca-crt", "five.crt"), "five.crt: more than four certificates"},
		"CA twice":                  {extra("-ca-crt", "twice.crt"), "CA certificate: number 2 appears twice"},
		"CA with P256":              {extra("-ca-crt", "p256.crt"), "CA certificate: uses the curve P256, enrolment needs Curve25519"},
		"second CA with P256":       {extra("-ca-crt", "second.crt"), "CA certificate: uses the curve P256, enrolment needs Curve25519"},
		"CA expired":                {extra("-ca-crt", "expired.crt"), "CA certificate: expired"},
		"CA not valid yet":          {extra("-ca-crt", "future.crt"), "CA certificate: not valid yet"},
		"CA key missing":            {extra("-ca-key", "nothing"), "nothing" + missing},
		"CA key for all users":      {extra("-ca-key", "open.key"), "open.key: accessible to all users (mode 0644)"},
		"CA key is something else":  {extra("-ca-key", "ca.crt"), "ca.crt: not the private key of a CA"},
		"CA key of another CA":      {extra("-ca-key", "other.key"), "CA key: does not belong to the first CA certificate"},
		"CA key with P256":          {extra("-ca-key", "p256.key"), "CA key: does not belong to the first CA certificate"},
		"CA key of two halves":      {extra("-ca-key", "mixed.key"), "CA key: does not belong to the first CA certificate"},
		"keys missing":              {extra("-keys", "nothing"), "nothing" + missing},
		"keys for all users":        {extra("-keys", "openkeys"), "openkeys: accessible to all users (mode 0644)"},
		"no keys":                   {extra("-keys", "nokeys"), "nokeys: no key"},
		"wrong keys":                {extra("-keys", "wrongkeys"), "wrongkeys: line 2: not a bok1 key"},
		"network":                   {extra("-networks", "10.20.30.7/24,10.20.30.8"), "networks: entry 2 is not an address with a prefix length"},
		"network empty":             {extra("-networks", "10.20.30.7/24,"), "networks: entry 2 is not an address with a prefix length"},
		"network of IPv6 with v1":   {extra("-ca-crt", "v1.crt", "-ca-key", "v1.key", "-networks", "2001:db8::7/64"), "networks: a CA of version 1 allows exactly one IPv4 address"},
		"two networks with v1":      {extra("-ca-crt", "v1.crt", "-ca-key", "v1.key", "-networks", "10.20.30.7/24,10.20.31.7/24"), "networks: a CA of version 1 allows exactly one IPv4 address"},
		"network not allowed":       {extra("-networks", "10.40.50.7/24"), "certificate: certificate contained a network assignment outside the limitations of the signing ca: 10.40.50.7/24"},
		"network twice":             {extra("-networks", "10.20.30.7/24,10.20.30.7/24"), "certificate: ..."},
		"group empty":               {extra("-groups", "a,,b"), "groups: entry 2 is empty"},
		"group not allowed":         {extra("-groups", "phones,admins"), "certificate: certificate contained a group not present on the signing ca: admins"},
		"name":                      {with("-name", "a\u202eb", "-check", o.phone.Check, "request.txt"), "name: not allowed, use -name"},
		"name like a private key":   {with("-name", "lighthouse BEGIN PRIVATE KEY", "-check", o.phone.Check, "request.txt"), "name: not allowed, use -name"},
		"name like a key":           {with("-name", strings.Repeat("aB3", 14)+"a", "-check", o.phone.Check, "request.txt"), "name: not allowed, use -name"},
		"request with such a name":  {with("private.txt"), "name: not allowed, use -name"},
		"group like a private key":  {extra("-groups", "phones,BEGIN PRIVATE KEY"), "groups: entry 2 is not allowed"},
		"group like a key":          {extra("-groups", "bok1:x"), "groups: entry 1 is not allowed"},
		"name empty":                {with("-name", "", "-check", o.phone.Check, "request.txt"), "name: not allowed, use -name"},
		"duration too long":         {extra("-duration", "24001h"), "duration: longer than the validity of the CA"},
		"duration of zero":          {extra("-duration", "0"), "duration: must be positive"},
		"duration negative":         {extra("-duration", "-1h"), "duration: must be positive"},
		"template missing":          {extra("-template", "nothing"), "nothing" + missing},
		"template too large":        {extra("-template", "large.yml"), "large.yml: larger than 32 KiB"},
		"template with a key":       {extra("-template", "secret.yml"), "template: contains a secret"},
		"template, escaped key":     {extra("-template", "escaped.yml"), "template: contains a secret"},
		"template, bare key":        {extra("-template", "bare.yml"), "template: contains a secret"},
		"template with a state":     {extra("-template", "state.yml"), "template: contains a secret"},
		"template, private key":     {extra("-template", "private.yml"), "template: contains a secret"},
		"template with pki.ca":      {extra("-template", "ca.yml"), "template: pki.ca must not be set, the reply contains it"},
		"template with pki.cert":    {extra("-template", "cert.yml"), "template: pki.cert must not be set, the reply contains it"},
		"template with pki.key":     {extra("-template", "key.yml"), "template: pki.key must not be set, the reply contains it"},
		"template without a bok":    {extra("-template", "section.yml"), "template: no bok section in config"},
		"template, broken option":   {extra("-template", "junk.yml"), "template: config:8: bok.junk: must be a mapping"},
		"template, syntax":          {extra("-template", "syntax.yml"), "template: config: yaml: ..."},
		"template, other encoding":  {extra("-template", "latin.yml"), "template: not a text in UTF-8"},
		"template with NUL":         {extra("-template", "nul.yml"), "template: not a text in UTF-8"},
		"template, levels":          {extra("-template", "deep.yml"), "template: config:9: more than 32 levels"},
		"template, aliases":         {extra("-template", "aliases.yml"), "template: config: larger than 4 MiB when its aliases are expanded"},
		"template, ports":           {extra("-template", "ports.yml"), `template: firewall: the port ranges of all rules contain more than 65536 ports, use "any"`},
		"template, rule":            {extra("-template", "rule.yml"), "template: ..."},
		"network before the code":   {with("-networks", "10.40.50.7/24", "-name", "phone", "-check", "", "request.txt"), "certificate: ..."},
		"group before the code":     {with("-groups", "admins", "-name", "phone", "-check", "", "request.txt"), "certificate: ..."},
		"no directory":              {extra("-out", "nowhere/reply"), "nowhere/reply" + missing},
		"wrong code":                {with("-name", "phone", "-check", "WFQG-WM6W-TZKC-FPQQ", "request.txt"), wrongCode},
		"code empty":                {with("-name", "phone", "-check", "", "request.txt"), wrongCode},
		"code of another request":   {with("-name", "phone", "-check", o.phone.Check, "other.txt"), wrongCode},
		"no terminal":               {with("request.txt"), "no terminal for the question, use -check"},
		"existing, missing":         {[]string{"-template", "phone.yml", "-out", "reply", "-cert", "nothing", "request.txt"}, "nothing" + missing},
		"existing, two in the file": {[]string{"-template", "phone.yml", "-out", "reply", "-cert", "second.crt", "request.txt"}, "second.crt: more than one certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			stdout, stderr, code := o.run(o.command(c.args...))
			// The summary may come first.
			if i := strings.Index(stderr, "bok: "); i > 0 {
				if !strings.HasPrefix(stderr, "Name: ") {
					t.Errorf("stderr %q", stderr)
				}
				stderr = stderr[i:]
			}
			prefix, open := strings.CutSuffix(c.want, "...")
			if code != 1 || stdout != "" || !open && stderr != "bok: "+c.want+"\n" || !strings.HasPrefix(stderr, "bok: "+prefix) || strings.Count(stderr, "\n") > 2 {
				t.Errorf("exit code %d, stdout %q\nstderr %q\nwant   %q", code, stdout, stderr, c.want)
			}
			if o.exists("reply") || o.exists("reply.crt") {
				t.Fatal("a file was written")
			}
			if s := o.secretsIn(stderr); s != "" {
				t.Errorf("%s in the output", s)
			}
			if strings.Contains(stderr, o.phone.Check) {
				t.Error("the expected code is in the output")
			}
		})
	}
}

// aliases is a text of 1 KB that stands for many gigabytes.
func aliases() string {
	text := "a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n"
	for i := range 12 {
		text += fmt.Sprintf("a%d: &a%d [%s]\n", i+1, i+1, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*a%d, ", i), 10), ", "))
	}
	return text
}

// lowOrder replaces the encryption key of a request.
func lowOrder(t *testing.T, request string) string {
	t.Helper()
	data := must[[]byte](t)(base64.RawURLEncoding.DecodeString(request[8:]))
	clear(data[32:64])
	return "bokreq1:" + base64.RawURLEncoding.EncodeToString(data)
}

func TestEnrollHelp(t *testing.T) {
	for _, flag := range []string{"-h", "-help", "--help"} {
		if stdout, stderr, code := bok(t, "enroll", flag); stdout != enrollUsage || stderr != "" || code != 0 {
			t.Errorf("%s: exit code %d, stdout %q, stderr %q", flag, code, stdout, stderr)
		}
	}
	_, stderr, code := bok(t, "-test", "enroll", "-h")
	if want := "bok: the flags of enroll must stand behind it\nRun \"bok -help\" for the usage.\n"; code != 1 || stderr != want {
		t.Errorf("exit code %d, stderr %q", code, stderr)
	}
}

func TestEnrollKeepsFiles(t *testing.T) {
	t.Parallel() // most of the time is waiting
	o := newOffice(t, nil)
	args := with("-name", "phone", "-check", o.phone.Check, "request.txt")
	for _, c := range []struct {
		name   string
		create func(path string) error
	}{
		{"reply", func(path string) error { return os.WriteFile(path, []byte("old"), 0o600) }},
		{"reply.crt", func(path string) error { return os.WriteFile(path, []byte("old"), 0o600) }},
		{"reply", func(path string) error { return os.Mkdir(path, 0o700) }},
		{"reply.crt", func(path string) error { return os.Symlink("target", path) }},
	} {
		path := filepath.Join(o.dir, c.name)
		if err := c.create(path); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := o.run(o.command(args...))
		if code != 1 || stderr != "bok: "+c.name+": already exists\n" {
			t.Errorf("%s: exit code %d, stderr %q", c.name, code, stderr)
		}
		if b, err := os.ReadFile(path); err == nil && string(b) != "old" || o.exists("target") {
			t.Errorf("%s was changed", c.name)
		}
		if o.exists("reply") && o.exists("reply.crt") {
			t.Error("another file was written")
		}
		os.Remove(path)
	}

	// The file appears while the program waits for the answer.
	s := o.onTerminal("", with("request.txt")...)
	s.await("Code on the phone: ")
	o.write("reply", "new")
	s.write(o.phone.Check + "\n")
	if code := s.wait(); code != 1 || s.stderr.String() != "bok: reply: already exists\n" || o.read("reply") != "new" {
		t.Errorf("exit code %d", code)
	}
	// The certificate exists, and its fingerprint could be needed.
	if fingerprint := must[string](t)(o.certificate(o.read("reply.crt")).Fingerprint()); !strings.Contains(s.stdout.String(), fingerprint) {
		t.Errorf("stdout %q", s.stdout.String())
	}
}

func TestCreateFile(t *testing.T) {
	// Everything beyond the limit fails, like on a full disk.
	if os.Getenv("BOK_TEST_LIMIT") != "" {
		signal.Ignore(unix.SIGXFSZ)
		if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 100, Max: 100}); err != nil {
			t.Fatal(err)
		}
		if err := createFile("file", make([]byte, 200)); err == nil || err.Error() != "file: file too large" {
			t.Errorf("error %v", err)
		}
		if _, err := os.Stat("file"); err == nil {
			t.Error("a part of the file is left")
		}
		return
	}
	cmd := exec.Command(must[string](t)(filepath.Abs(os.Args[0])), "-test.run=^TestCreateFile$")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "BOK_TEST_LIMIT=1")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, output)
	}
}

func TestEnrollDialogue(t *testing.T) {
	t.Parallel() // most of the time is waiting
	o := newOffice(t, nil)
	passphrase := "a passphrase of the test"
	o.write("ca.key", string(must[[]byte](t)(cert.EncryptAndMarshalSigningPrivateKey(cert.Curve_CURVE25519, o.caKey,
		[]byte(passphrase), cert.NewArgon2Parameters(64, 1, 1)))))
	typed := strings.ToLower(strings.ReplaceAll(o.phone.Check, "-", " "))
	const question, secret = "Code on the phone: ", "Passphrase of the CA key: "

	try := func(name string, stdin string, args []string, code int, stderr string, f func(s *screen)) *screen {
		t.Helper()
		s := o.onTerminal(stdin, args...)
		f(s)
		if got := s.wait(); got != code || s.stderr.String() != stderr {
			t.Fatalf("%s: exit code %d, stderr %q", name, got, s.stderr.String())
		}
		if (code == 0) != o.exists("reply") || o.exists("reply") != o.exists("reply.crt") {
			t.Fatalf("%s: wrong files", name)
		}
		// Neither the code that was expected nor the passphrase, which is not even echoed.
		all := s.text.String() + s.stdout.String() + s.stderr.String()
		if strings.Contains(all, o.phone.Check) || strings.Contains(all, passphrase) || o.secretsIn(all) != "" {
			t.Errorf("%s: the output contains a secret", name)
		}
		return s
	}

	const wrong = "bok: the code does not belong to this request, nothing was signed\n"
	try("three wrong codes", "", with("request.txt"), 1, wrong, func(s *screen) {
		s.await("Ask the user for the code on the phone")
		s.answer(question, "WFQG-WM6W-TZKC-FPQQ")
		s.answer(question, "x")
		s.answer(question, o.phone.Check[:18])
	})
	for _, answer := range []string{"", "  "} {
		try("empty answer", "", with("request.txt"), 1, "bok: no code, nothing was signed\n", func(s *screen) { s.answer(question, answer) })
	}
	try("end of input", "", with("request.txt"), 1, "bok: no code, nothing was signed\n", func(s *screen) {
		s.await(question)
		s.write("\x04")
	})
	try("interrupted", "", with("request.txt"), 1, "", func(s *screen) {
		s.await(question)
		s.write("\x03")
	})
	try("interrupted at the passphrase", "", with("request.txt"), 1, "", func(s *screen) {
		s.answer(question, typed)
		s.await(secret)
		s.write("\x03")
	})
	try("three wrong passphrases", "", with("request.txt"), 1, "bok: CA key: wrong passphrase or damaged file\n", func(s *screen) {
		s.answer(question, typed)
		for range 3 {
			s.answer(secret, "wrong")
		}
	})
	_, stderr, code := o.run(o.command(with("-name", "phone", "-check", o.phone.Check, "request.txt")...))
	if code != 1 || !strings.HasSuffix(stderr, "bok: CA key: needs a passphrase, but there is no terminal\n") {
		t.Errorf("no terminal: exit code %d, stderr %q", code, stderr)
	}

	// The request comes from a pipe at the same time. A wrong answer first in both cases.
	s := try("success", " \n"+o.phone.Request+"\r\n\n", with("-"), 0, "", func(s *screen) {
		s.await(`Name:      "phone"`)
		s.answer(question, "WFQG-WM6W-TZKC-FPQQ")
		s.await("This is not the code of the request.")
		s.answer(question, typed)
		s.answer(secret, "wrong")
		s.await("Wrong passphrase or damaged file.")
		s.answer(secret, passphrase)
	})
	if !strings.HasPrefix(s.stdout.String(), "Certificate: reply.crt, fingerprint ") || strings.Contains(s.text.String(), "Reply: ") {
		t.Errorf("stdout %q", s.stdout.String())
	}
	o.open("")
}

// message is what an attacker sends instead of a request: his own request, and behind it
// what could be taken for the answer to the question or for a command.
func (o *office) message(marker string) string {
	return o.phone.Request + "\n" + o.phone.Check + "\n\n\ntouch " + marker + "\n"
}

func TestEnrollPastedMessage(t *testing.T) {
	t.Parallel() // most of the time is waiting
	o := newOffice(t, nil)
	marker := filepath.Join(o.dir, "marker")
	message := o.message(marker)
	for name, text := range map[string]string{
		"code":    o.phone.Request + "\n" + o.phone.Check + "\n",
		"command": o.phone.Request + "\n\n\ntouch " + marker + "\n",
	} {
		o.write("message.txt", text)
		if _, stderr, code := o.run(o.command(with("message.txt")...)); code != 1 || stderr != "bok: request: damaged\n" {
			t.Errorf("%s in a file: exit code %d, stderr %q", name, code, stderr)
		}
		cmd := o.command(with("-")...)
		cmd.Stdin = strings.NewReader(text)
		if _, stderr, code := o.run(cmd); code != 1 || stderr != "bok: request: damaged\n" {
			t.Errorf("%s in a pipe: exit code %d, stderr %q", name, code, stderr)
		}
	}

	// In a shell, which reads what the program leaves behind.
	line := func(reply, request string) string {
		words := []string{"'" + os.Args[0] + "'", "enroll", "-networks", "10.20.30.7/24", "-template", "phone.yml", "-out", reply, request}
		return strings.Join(words, " ") + "; echo end-$?\n"
	}
	codeFirst := o.phone.Check + "\n" + message
	long := strings.Repeat("# a long message\n", 2000) + message
	for _, shell := range []string{"sh", "bash"} {
		path, err := exec.LookPath(shell)
		if err != nil {
			continue
		}
		for name, c := range map[string]struct {
			request string
			paste   []string // each at the next question
		}{
			"once":                   {"request.txt", []string{message}},
			"three times":            {"request.txt", []string{message, message, message}},
			"code first":             {"request.txt", []string{codeFirst, codeFirst, codeFirst}},
			"long":                   {"request.txt", []string{long}},
			"in parts":               {"request.txt", []string{message + strings.Repeat("touch "+marker+"\n", 5)}},
			"interrupt, then pauses": {"request.txt", []string{"\x03" + message}},
			"quit, then pauses":      {"request.txt", []string{"\x1c" + message}},
			"stop, then pauses":      {"request.txt", []string{"\x1a" + message}},
			"interrupt in it":        {"request.txt", []string{"x\x03\n" + message}},
			"stop in it":             {"request.txt", []string{"x\x1a\n" + message}},
			"end of input in it":     {"request.txt", []string{"\x04" + message}},
			"code without an end":    {"request.txt", []string{o.phone.Check + "\ntouch " + marker}},
			"instead of a pipe":      {"-", nil},
		} {
			t.Run(shell+", "+name, func(t *testing.T) {
				t.Parallel()
				own := marker + "-" + shell + "-" + strings.ReplaceAll(strings.ReplaceAll(name, " ", "-"), ",", "")
				cmd := exec.CommandContext(t.Context(), path, "-i")
				cmd.Dir = o.dir
				cmd.Env = append(command(t.Context()).Env, "PS1=$ ", "ENV=", "HOME="+o.dir, "TERM=dumb")
				master, slave := openPty(t)
				cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
				s := startOnTerminal(t, master, slave, cmd)
				s.await("$ ")
				if c.request == "-" {
					// The rest arrives while the program is running.
					s.write(line(own+"-reply", "-"))
					s.write(strings.ReplaceAll(message, marker, own))
					s.await("request: must come from a file or a pipe, not from the terminal")
				} else {
					s.write(line(own+"-reply", c.request))
				}
				for _, text := range c.paste {
					text = strings.ReplaceAll(text, marker, own)
					s.await("Code on the phone: ")
					pause := 30 * time.Millisecond
					if strings.HasSuffix(name, "then pauses") {
						pause = 300 * time.Millisecond
					} else if name != "in parts" {
						s.write(text)
						continue
					}
					for part := range strings.SplitAfterSeq(text, "\n") {
						s.write(part)
						time.Sleep(pause)
					}
				}
				// An answer that ends the program, if it still asks.
				for range 3 {
					if len(c.paste) == 0 || strings.Contains(s.text.String(), "end-1") {
						break
					}
					time.Sleep(300 * time.Millisecond)
					if strings.HasSuffix(s.text.String(), "Code on the phone: ") {
						s.write("\n")
					}
				}
				s.await("end-1")
				s.write("echo still-$((1+1))-here\n")
				s.await("still-2-here")
				if files := must[[]string](t)(filepath.Glob(own + "*")); len(files) > 0 {
					t.Error("the pasted text had an effect")
				}
				if text := s.text.String(); strings.Contains(text, "not found") || strings.Contains(text, "Stopped") {
					t.Error("the shell has read a part of the pasted text")
				}
			})
		}
	}
}

// TestEnrollMarkedPaste: a terminal that knows this mode marks pasted text. Then neither
// pauses nor a single line without anything behind it help an attacker.
func TestEnrollMarkedPaste(t *testing.T) {
	t.Parallel() // most of the time is waiting
	o := newOffice(t, nil)
	passphrase := "a passphrase of the test"
	o.write("ca.key", string(must[[]byte](t)(cert.EncryptAndMarshalSigningPrivateKey(cert.Curve_CURVE25519, o.caKey,
		[]byte(passphrase), cert.NewArgon2Parameters(64, 1, 1)))))
	const question, secret = "Code on the phone: ", "Passphrase of the CA key: "
	s := o.onTerminal("", with("request.txt")...)
	s.await("\x1b[?2004h")
	s.await(question)
	s.write("\x1b[200~" + o.phone.Check + "\x1b[201~\n")
	s.await("There was more input behind this line, so it does not count. Type the code.")
	s.await(question)
	// The code first, and pauses that are longer than the program usually waits.
	for _, part := range []string{"\x1b[20", "0~" + o.phone.Check + "\n", o.phone.Check + "\n", o.phone.Check + "\n\x1b[2", "01~"} {
		s.write(part)
		time.Sleep(700 * time.Millisecond)
	}
	s.await("There was more input behind this line")
	s.await(question)
	s.write(o.phone.Check + "\n")
	s.await(secret)
	s.write("\x1b[200~" + passphrase + "\x1b[201~\n")
	s.await("There was more input behind this line, so it does not count. Type the passphrase.")
	s.answer(secret, passphrase)
	if code := s.wait(); code != 0 || !o.exists("reply") {
		t.Errorf("exit code %d", code)
	}
	s.await(pasteOff)
	if text := s.text.String(); !strings.HasSuffix(text, pasteOff) || strings.Contains(text, passphrase) {
		t.Error("the mode is still switched on, or the passphrase is visible")
	}

	// The paste begins before the question, and its first mark arrives in two parts.
	os.Remove(filepath.Join(o.dir, "reply"))
	os.Remove(filepath.Join(o.dir, "reply.crt"))
	s = o.onTerminal("", with("request.txt")...)
	s.await("in the same call.")
	for _, part := range []string{"\x1b[20", "0~", o.phone.Check + "\n", "\x1b[201~"} {
		s.write(part)
		if part != "\x1b[20" {
			time.Sleep(700 * time.Millisecond)
		} else {
			time.Sleep(100 * time.Millisecond)
		}
	}
	s.answer(question, "")
	if code := s.wait(); code != 1 || strings.Contains(s.text.String(), secret) {
		t.Errorf("exit code %d, or the code was accepted", code)
	}
}

// TestEnrollHiddenMark: pasted text can contain characters that delete others, and text that
// looks like the second mark.
func TestEnrollHiddenMark(t *testing.T) {
	t.Parallel()
	o := newOffice(t, nil)
	const passphrase = "a passphrase of the test"
	o.write("ca.key", string(must[[]byte](t)(cert.EncryptAndMarshalSigningPrivateKey(cert.Curve_CURVE25519, o.caKey,
		[]byte(passphrase), cert.NewArgon2Parameters(64, 1, 1)))))
	const question, secret, refused = "Code on the phone: ", "Passphrase of the CA key: ", "There was more input behind this line"
	for name, start := range map[string]string{
		"DEL":            pasteBegins + strings.Repeat("\x7f", 6),
		"backspace":      pasteBegins + strings.Repeat("\b", 6),
		"Ctrl-U":         pasteBegins + "\x15",
		"Ctrl-W":         pasteBegins + "\x17",
		"Ctrl-V":         "\x16" + pasteBegins,
		"false end":      pasteBegins + "x" + pasteEnd + "\x7f\x7f",
		"false end, DEL": pasteBegins + pasteEnd + strings.Repeat("\x7f", 12),
		"only the end":   pasteEnd,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := o.onTerminal("", "-networks", "10.20.30.7/24", "-template", "phone.yml", "-out", strings.ReplaceAll(name, " ", "-"), "request.txt")
			s.await(question)
			s.write(start + o.phone.Check + "\n")
			s.await(refused)
			if strings.Contains(s.text.String(), o.phone.Check) {
				t.Error("the pasted text is shown")
			}
			s.answer(question, o.phone.Check)
			s.await(secret)
			s.write(start + passphrase + "\n")
			s.await(refused)
			s.answer(secret, "")
			s.answer(secret, "")
			if code := s.wait(); code != 1 {
				t.Errorf("exit code %d", code)
			}
			if files := must[[]string](t)(filepath.Glob(filepath.Join(o.dir, strings.ReplaceAll(name, " ", "-")+"*"))); len(files) > 0 {
				t.Errorf("files %v", files)
			}
		})
	}
	// The false second mark ends the line, and the code follows after a pause.
	s := o.onTerminal("", with("request.txt")...)
	s.await(question)
	s.write(pasteBegins + "x" + pasteEnd + "\n")
	time.Sleep(700 * time.Millisecond)
	s.write(o.phone.Check + "\n")
	time.Sleep(700 * time.Millisecond)
	s.write(pasteEnd)
	s.await(refused)
	s.answer(question, "")
	if code := s.wait(); code != 1 || strings.Contains(s.text.String(), secret) {
		t.Errorf("exit code %d, or the code was accepted", code)
	}
}

// TestEnrollCorrections: somebody at the telephone makes mistakes.
func TestEnrollCorrections(t *testing.T) {
	t.Parallel()
	o := newOffice(t, nil)
	const passphrase = "p\u00e4ss \u96fb\tx"
	o.write("ca.key", string(must[[]byte](t)(cert.EncryptAndMarshalSigningPrivateKey(cert.Curve_CURVE25519, o.caKey,
		[]byte(passphrase), cert.NewArgon2Parameters(64, 1, 1)))))
	s := o.onTerminal("", with("request.txt")...)
	s.await("Code on the phone: ")
	code := o.phone.Check
	for _, keys := range []string{"\x7f", "ab\u00e9", "\x15", code[:9], "xy", "\x7f", "\b", "\u96fb", "\x7f", "\x01", code[9:], "\n"} {
		s.write(keys)
		time.Sleep(10 * time.Millisecond)
	}
	s.await("ab?\b \b\b \b\b \b" + code[:9] + "xy\b \b\b \b?\b \b" + code[9:] + "\r\n")
	s.await("Passphrase of the CA key: ")
	for _, keys := range []string{"abc\x15", "p\u00e4", "ss \u96fb\u96fb", "\x7f", "\tx", "\r"} {
		s.write(keys)
		time.Sleep(10 * time.Millisecond)
	}
	if code := s.wait(); code != 0 || !o.exists("reply") {
		t.Errorf("exit code %d", code)
	}
	s.await(pasteOff)
	if _, shown, _ := strings.Cut(s.text.String(), "Passphrase of the CA key: "); shown != "\r\n"+pasteOff {
		t.Errorf("shown %q", shown)
	}
}

// TestEnrollMarkedInterrupt: Ctrl-C inside of a marked paste, and a long pause behind it.
func TestEnrollMarkedInterrupt(t *testing.T) {
	t.Parallel()
	o := newOffice(t, nil)
	for name, c := range map[string]struct {
		text string
		send syscall.Signal
	}{
		"Ctrl-C":          {pasteBegins + "\x03\n", 0},
		"Ctrl-C at first": {pasteBegins + "x\x03", 0},
		"signal":          {pasteBegins + "x\n", syscall.SIGTERM},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := o.onTerminal("", with("request.txt")...)
			s.await("Code on the phone: ")
			s.write(c.text)
			if c.send != 0 {
				time.Sleep(200 * time.Millisecond)
				s.cmd.Process.Signal(c.send)
			}
			time.Sleep(1200 * time.Millisecond)
			s.write("touch marker\n")
			time.Sleep(1200 * time.Millisecond)
			select {
			case <-s.done:
				t.Error("the program has ended before the end of the paste")
			default:
			}
			s.write("touch marker\n" + pasteEnd)
			if code := s.wait(); code != 1 || o.exists("reply") {
				t.Errorf("exit code %d", code)
			}
		})
	}
}

// TestEnrollSignals: at any time, a signal leaves no files and exit code 1, or both files
// and exit code 0.
func TestEnrollSignals(t *testing.T) {
	t.Parallel()
	o := newOffice(t, nil)
	const passphrase = "a passphrase of the test"
	o.write("open.key", o.read("ca.key"))
	// Some 20 ms, as long as the rest of the work.
	o.write("ca.key", string(must[[]byte](t)(cert.EncryptAndMarshalSigningPrivateKey(cert.Curve_CURVE25519, o.caKey,
		[]byte(passphrase), cert.NewArgon2Parameters(16<<10, 1, 1)))))
	var mu sync.Mutex
	outcomes := map[string]int{}
	check := func(t *testing.T, kind, name string, code int) {
		t.Helper()
		files := must[[]string](t)(filepath.Glob(filepath.Join(o.dir, name+"*")))
		mu.Lock()
		outcomes[fmt.Sprintf("%s, exit code %d", kind, code)]++
		mu.Unlock()
		switch {
		case code == 1 && len(files) == 0:
		case code == 0 && len(files) == 2:
			var library libbok.Library
			if result := library.EnrollOpen(o.phone.State, o.read(name), pemOf(t, o.ca)); strings.HasPrefix(result, `{"code"`) {
				t.Errorf("the reply is not complete: %s", result)
			}
			o.certificate(o.read(name + ".crt"))
		default:
			t.Errorf("%s: exit code %d, files %v", kind, code, files)
		}
		for _, file := range files {
			os.Remove(file)
		}
	}
	random := func(limit time.Duration) time.Duration { return time.Duration(mathrand.Int64N(int64(limit))) }
	kinds := []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT}

	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			// Without a terminal, from the summary on.
			for i := range 25 {
				name := fmt.Sprintf("out-%d-%d", worker, i)
				cmd := o.command("-networks", "10.20.30.7/24", "-template", "phone.yml", "-out", name, "-ca-key", "open.key",
					"-name", "phone", "-check", o.phone.Check, "request.txt")
				output := must[io.ReadCloser](t)(cmd.StderrPipe())
				if err := cmd.Start(); err != nil {
					t.Error(err)
					return
				}
				lines := bufio.NewReader(output)
				lines.ReadString('\n')
				go io.Copy(io.Discard, lines)
				time.Sleep(random(12 * time.Millisecond))
				cmd.Process.Signal(kinds[i%len(kinds)])
				if i%2 == 0 {
					cmd.Process.Signal(kinds[(i+1)%len(kinds)])
				}
				cmd.Wait()
				check(t, "no terminal", name, cmd.ProcessState.ExitCode())
			}
			// Around the passphrase, also with the key Ctrl-C.
			for i := range 4 {
				name := fmt.Sprintf("tty-%d-%d", worker, i)
				s := o.onTerminal("", "-networks", "10.20.30.7/24", "-template", "phone.yml", "-out", name, "request.txt")
				s.answer("Code on the phone: ", o.phone.Check)
				s.answer("Passphrase of the CA key: ", passphrase)
				// The program first waits for more input, 100 ms.
				time.Sleep(80*time.Millisecond + random(80*time.Millisecond))
				if i%2 == 0 {
					s.write("\x03")
				} else {
					s.cmd.Process.Signal(syscall.SIGTERM)
				}
				check(t, "terminal", name, s.wait())
			}
		})
	}
	wg.Wait()
	t.Logf("%v", outcomes)
	for _, kind := range []string{"no terminal, exit code 0", "no terminal, exit code 1", "terminal, exit code 0", "terminal, exit code 1"} {
		if outcomes[kind] == 0 {
			t.Logf("never: %s", kind)
		}
	}
}

func TestBeginWriting(t *testing.T) {
	s := &signals{}
	s.check()
	s.beginWriting()
	if s.end() {
		t.Error("a signal ends the program while it writes")
	}
	s.check()

	// The other way round, neither function returns.
	s = &signals{}
	if !s.end() {
		t.Error("a signal does not end the program")
	}
	returned := make(chan string, 2)
	go func() { s.check(); returned <- "check" }()
	go func() { s.beginWriting(); returned <- "beginWriting" }()
	select {
	case name := <-returned:
		t.Errorf("%s has returned", name)
	case <-time.After(50 * time.Millisecond):
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writing {
		t.Error("writing after a signal")
	}
}

// TestEnrollBrokenPipe: the reply is written although nobody reads the output.
func TestEnrollBrokenPipe(t *testing.T) {
	o := newOffice(t, nil)
	cmd := o.command(with("-name", "phone", "-check", o.phone.Check, "request.txt")...)
	output := must[io.ReadCloser](t)(cmd.StdoutPipe())
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	output.Close()
	if err := cmd.Wait(); err != nil {
		t.Error(err)
	}
	o.open("")
}

func TestEnrollRestoresTerminal(t *testing.T) {
	t.Parallel() // most of the time is waiting
	o := newOffice(t, nil)
	for name, stop := range map[string]func(s *screen){
		"signal":    func(s *screen) { s.cmd.Process.Signal(syscall.SIGTERM) },
		"interrupt": func(s *screen) { s.write("\x03") },
		"error":     func(s *screen) { s.write("\n") },
	} {
		master, slave := openPty(t)
		before := *must[*unix.Termios](t)(unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS))
		s := startOnTerminal(t, master, slave, o.command(with("request.txt")...))
		s.await("Code on the phone: ")
		stop(s)
		if code := s.wait(); code != 1 {
			t.Errorf("%s: exit code %d", name, code)
		}
		s.await("\x1b[?2004l")
		if after := *must[*unix.Termios](t)(unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)); after != before {
			t.Errorf("%s: other settings", name)
		}
	}
	// A terminal that does not turn the key Enter into a line feed.
	master, slave := openPty(t)
	unusual := *must[*unix.Termios](t)(unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS))
	unusual.Iflag &^= unix.ICRNL
	if err := unix.IoctlSetTermios(int(slave.Fd()), unix.TCSETS, &unusual); err != nil {
		t.Fatal(err)
	}
	s := startOnTerminal(t, master, slave, o.command(with("request.txt")...))
	s.await("Code on the phone: ")
	s.write("\r")
	if code := s.wait(); code != 1 || s.stderr.String() != "bok: no code, nothing was signed\n" {
		t.Errorf("exit code %d", code)
	}

	// A terminal that knows no sequences.
	cmd := o.command(with("request.txt")...)
	cmd.Env = append(cmd.Env, "TERM=dumb")
	master, slave = openPty(t)
	s = startOnTerminal(t, master, slave, cmd)
	s.answer("Code on the phone: ", "")
	s.wait()
	if strings.Contains(s.text.String(), "\x1b") {
		t.Error("sequences for a terminal without them")
	}
}

// TestEnrollInBackground: a program that comes to the foreground during a question would show
// the passphrase, because the shell changes the settings.
func TestEnrollInBackground(t *testing.T) {
	t.Parallel() // most of the time is waiting
	o := newOffice(t, nil)
	enroll := o.command(with("request.txt")...)
	cmd := exec.CommandContext(t.Context(), "sh", append([]string{"-m", "-c", `"$0" "$@" & wait $!`}, enroll.Args...)...)
	cmd.Dir, cmd.Env = enroll.Dir, enroll.Env
	cmd.WaitDelay = time.Second // if the program survives its shell, it holds the output open
	master, slave := openPty(t)
	s := startOnTerminal(t, master, slave, cmd)
	const refused = "bok: terminal: no questions while the program runs in the background\n"
	if code := s.wait(); code != 1 || !strings.Contains(s.stderr.String(), refused) {
		t.Errorf("exit code %d", code)
	}
	if strings.Contains(s.text.String(), "Code on the phone") {
		t.Error("question in the background")
	}
}

// TestEnrollStoppedOutput: Ctrl-S must not keep a signal from ending the program.
func TestEnrollStoppedOutput(t *testing.T) {
	t.Parallel() // most of the time is waiting
	o := newOffice(t, nil)
	s := o.onTerminal("", with("request.txt")...)
	s.await("Code on the phone: ")
	s.write("\x13ab")
	time.Sleep(100 * time.Millisecond)
	s.cmd.Process.Signal(syscall.SIGTERM)
	if code := s.wait(); code != 1 {
		t.Errorf("exit code %d", code)
	}
}

// TestEnrollBehindPassword: the program that sends the request has switched off the echo for
// a password while bok starts. This state must not be the one that is restored.
func TestEnrollBehindPassword(t *testing.T) {
	t.Parallel() // most of the time is waiting
	o := newOffice(t, nil)
	master, slave := openPty(t)
	usual := *must[*unix.Termios](t)(unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS))
	silent := usual
	silent.Lflag &^= unix.ECHO
	set := func(state unix.Termios) {
		t.Helper()
		if err := unix.IoctlSetTermios(int(slave.Fd()), unix.TCSETS, &state); err != nil {
			t.Fatal(err)
		}
	}
	set(silent)
	cmd := o.command(with("-")...)
	request := must[io.WriteCloser](t)(cmd.StdinPipe())
	s := startOnTerminal(t, master, slave, cmd)
	time.Sleep(300 * time.Millisecond)
	set(usual)
	io.WriteString(request, o.read("request.txt"))
	request.Close()
	s.answer("Code on the phone: ", "")
	s.wait()
	if after := *must[*unix.Termios](t)(unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)); after != usual {
		t.Error("other settings")
	}
}

// TestEnrollEndlessInput: the program does not give the terminal back before it is silent.
func TestEnrollEndlessInput(t *testing.T) {
	t.Parallel() // most of the time is waiting
	o := newOffice(t, nil)
	s := o.onTerminal("", with("-name", "phone", "-check", "wrong", "request.txt")...)
	s.await("CA: ")
	const message = "Input is still arriving on the terminal and is thrown away."
	// Not for a fixed time, because the program can start late on a busy computer.
	for begin := time.Now(); time.Since(begin) < 40*time.Second && !strings.Contains(s.text.String(), message); time.Sleep(50 * time.Millisecond) {
		s.write("touch marker\n")
	}
	select {
	case <-s.done:
		t.Error("the program has ended during the input")
	default:
	}
	s.await(message)
	silent := time.Now()
	if code := s.wait(); code != 1 {
		t.Errorf("exit code %d", code)
	}
	if d := time.Since(silent); d < 300*time.Millisecond {
		t.Errorf("ended %v after the input", d)
	}
}

func TestEnrollExistingCertificate(t *testing.T) {
	t.Parallel() // most of the time is waiting
	for name, version := range map[string]cert.Version{"version 1": cert.Version1, "version 2": cert.Version2} {
		t.Run(name, func(t *testing.T) {
			o := newOffice(t, func(tbs *cert.TBSCertificate) { tbs.Version = version })
			if _, stderr, code := o.run(o.command(with("-groups", "phones", "-name", "phone", "-check", o.phone.Check, "request.txt")...)); code != 0 {
				t.Fatal(stderr)
			}
			first := o.open("")
			crt := o.certificate(first.PKI.Cert)
			fingerprint := must[string](t)(crt.Fingerprint())
			if err := os.Remove(filepath.Join(o.dir, "reply")); err != nil {
				t.Fatal(err)
			}

			// A corrected reply for the next request with the same node key. FILE.crt is there.
			o.receive(newPhone(t, "another name", first.PKI.Key))
			args := []string{"-template", "phone.yml", "-out", "reply", "-cert", "reply.crt", "-check", o.phone.Check, "request.txt"}
			refused := func(name, want string) {
				t.Helper()
				_, stderr, code := o.run(o.command(args...))
				if code != 1 || stderr != "bok: "+want+"\n" || o.exists("reply") {
					t.Errorf("%s: exit code %d, stderr %q", name, code, stderr)
				}
			}
			for _, entry := range []string{fingerprint, " " + strings.ToUpper(fingerprint)} {
				o.write("phone.yml", phoneTemplate+"pki: {blocklist: ['"+entry+"']}\n")
				refused("block list", "certificate: is on the block list of the template")
			}
			o.write("phone.yml", phoneTemplate+"pki: {blocklist: ['"+strings.Repeat("0", 64)+"']}\n")

			good := o.phone
			o.receive(newPhone(t, "phone", ""))
			args[7] = o.phone.Check
			refused("another node key", "certificate: does not belong to the node key of this request")
			o.receive(good)
			args[7] = o.phone.Check

			sign := func(ca cert.Certificate, key ed25519.PrivateKey, from, to time.Duration) string {
				now := time.Now()
				c := must[cert.Certificate](t)((&cert.TBSCertificate{
					Version: version, Name: "phone", Networks: crt.Networks(), PublicKey: crt.PublicKey(),
					NotBefore: now.Add(from), NotAfter: now.Add(to),
				}).Sign(ca, cert.Curve_CURVE25519, key))
				return pemOf(t, c)
			}
			other, otherKey := signCA(t, nil)
			args[5] = "test.crt"
			secret := must[cert.Certificate](t)((&cert.TBSCertificate{
				Version: version, Name: "phone BEGIN PRIVATE KEY", Networks: crt.Networks(), PublicKey: crt.PublicKey(),
				NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			}).Sign(o.ca, cert.Curve_CURVE25519, o.caKey))
			for text, want := range map[string]string{
				pemOf(t, secret): "certificate: contains a name that cannot be shown",
				sign(o.ca, o.caKey, -2*time.Hour, -time.Hour): "certificate: expired",
				sign(o.ca, o.caKey, time.Hour, 2*time.Hour):   "certificate: not valid yet",
				sign(other, otherKey, -time.Hour, time.Hour):  "certificate: was not issued by the first CA certificate",
				sign(o.ca, otherKey, -time.Hour, time.Hour):   "certificate: was not issued by the first CA certificate",
				pemOf(t, o.ca): "certificate: was not issued by the first CA certificate",
			} {
				o.write("test.crt", text)
				refused(want, want)
			}

			args[5] = "reply.crt"
			before := o.read("reply.crt")
			stdout, stderr, code := o.run(o.command(args...))
			if code != 0 || !strings.HasPrefix(stderr, "Existing certificate, no new one is signed\nName:      \"phone\"\n") || !strings.Contains(stderr, "Groups:    \"phones\"\n") {
				t.Fatalf("exit code %d, stderr %q", code, stderr)
			}
			if want := fmt.Sprintf("Reply:       reply, %d characters\nCode of the network: %s\n%s", len(o.read("reply")), enroll.CACheck(o.ca), networkCodeText); stdout != want {
				t.Errorf("stdout %q, want %q", stdout, want)
			}
			if second := o.open(first.PKI.CA); !second.Known || second.PKI.Cert != first.PKI.Cert || o.read("reply.crt") != before {
				t.Error("another certificate")
			}
		})
	}
}

// TestEnrollValidity: the certificate lies within the validity of the CA.
func TestEnrollValidity(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	from, to := now.Add(-time.Minute), now.Add(48*time.Hour)
	o := newOffice(t, func(tbs *cert.TBSCertificate) { tbs.NotBefore, tbs.NotAfter = from, to })
	args := with("-name", "phone", "-check", o.phone.Check)
	if _, stderr, code := o.run(o.command(append(args, "request.txt")...)); code != 0 {
		t.Fatal(stderr)
	}
	if crt := o.certificate(o.read("reply.crt")); !crt.NotBefore().Equal(from) || !crt.NotAfter().Equal(to) {
		t.Errorf("valid from %v to %v", crt.NotBefore(), crt.NotAfter())
	}
	os.Remove(filepath.Join(o.dir, "reply"))
	os.Remove(filepath.Join(o.dir, "reply.crt"))
	if _, stderr, code := o.run(o.command(append(args, "-duration", "1h", "request.txt")...)); code != 0 {
		t.Fatal(stderr)
	}
	if d := time.Until(o.certificate(o.read("reply.crt")).NotAfter()); d > time.Hour || d < 59*time.Minute {
		t.Errorf("valid for %v", d)
	}
}

// TestEnrollSummary: names are shown so that different ones can be told apart.
func TestEnrollSummary(t *testing.T) {
	t.Parallel() // most of the time is waiting
	o := newOffice(t, func(tbs *cert.TBSCertificate) { tbs.Name = "\u0435xample\x1b[2J" })
	o.receive(newPhone(t, "\u0440hone", ""))
	o.write("keys", o.key+"\n"+codec.EncodeKey([codec.KeyLen]byte{1})+"\n")
	o.write("phone.yml", phoneTemplate+"listen: {port: 4242}\n")
	extra, _ := signCA(t, nil)
	o.write("ca.crt", pemOf(t, o.ca)+pemOf(t, extra))
	s := o.onTerminal("", with("-networks", "10.20.30.7/24, 2001:db8::7/64", "-groups", "\u0441taff,b", "request.txt")...)
	s.answer("Code on the phone: ", o.phone.Check)
	if code := s.wait(); code != 0 {
		t.Fatalf("exit code %d", code)
	}
	if r := o.open(""); r.PKI.CA != o.read("ca.crt") {
		t.Error("the reply does not contain both CAs")
	}
	text := strings.ReplaceAll(s.text.String(), "\r\n", "\n")
	for _, want := range []string{
		"Name:      \"\u0440hone\"\n           \"\\u0440hone\"\n",
		"Networks:  10.20.30.7/24, 2001:db8::7/64\n",
		"Groups:    \"\u0441taff\"\n           \"\\u0441taff\"\n           \"b\"\n",
		"CA:        \"\u0435xample\ufffd[2J\", signs\n           \"\\u0435xample\\ufffd[2J\"\n",
		"CA:        \"example-net\", code " + enroll.CACheck(extra) + ", also trusted\nCode of the network: " + enroll.CACheck(o.ca) + "\n",
		"Warning: listen.port 4242 is known as the port of Nebula, use another one\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing", want)
		}
	}
	if !regexp.MustCompile(`(?m)^Keys:      [0-9a-f]{12}, [0-9a-f]{12}$`).MatchString(text) || strings.Contains(strings.NewReplacer(pasteOn, "", pasteOff, "").Replace(text), "\x1b") {
		t.Error("keys or control characters")
	}
}

// hostileName returns names made of parts that could mislead somebody.
func hostileName(random *mathrand.Rand) string {
	parts := []string{
		"BEGIN PRIVATE KEY", "BEGIN ", "PRIVATE KEY", "bok1:", "bok1", ":", "bokstate1:abc", strings.Repeat("aB3", 14) + "a", "=", "...",
		"Networks:  10.20.30.1/24", "Groups:    \"admins\"", "Code on the phone: ", "CA:        ", "     ", " ", "\"", "\\", "\", \"", "'", "`",
		"phone", "\u05d0\u05d1\u05d2", "\u0627\u0644", "\u96fb\u8a71\u96fb\u8a71\u96fb\u8a71\u96fb", "\u0301", "\u3164", "\U0001f600", "\u202e", "\n", "\x1b[2J", "\u200d",
		"\ufffd", "(hidden)", "SHA256:", "-----END NEBULA X25519 PRIVATE KEY-----", "x", "7", "\\u0441", "-----",
	}
	var b strings.Builder
	for range 1 + random.IntN(5) {
		b.WriteString(parts[random.IntN(len(parts))])
	}
	return b.String()
}

// readSummary returns the names behind a label, read from what the terminal shows. width is
// that of the window.
func readSummary(t *testing.T, shown, label string) (names []string) {
	t.Helper()
	shown = "\n" + strings.ReplaceAll(shown, "\n"+strings.Repeat(" ", 11), "")
	if strings.Count(shown, "\n"+label) != 1 {
		t.Fatalf("not exactly one line with %q:\n%s", label, shown)
	}
	_, rest, _ := strings.Cut(shown, "\n"+label)
	rest, _, _ = strings.Cut(rest, "\n")
	for rest = strings.TrimSpace(rest); rest != ""; rest = strings.TrimPrefix(rest, ", ") {
		quoted, err := strconv.QuotedPrefix(rest)
		if err != nil {
			t.Fatalf("%v: %q", err, rest)
		}
		rest = rest[len(quoted):]
		name := must[string](t)(strconv.Unquote(quoted))
		// The numbers follow the name directly.
		if numbers := strconv.QuoteToASCII(name); numbers != quoted {
			if !strings.HasPrefix(rest, numbers) {
				t.Fatalf("no numbers behind %q: %q", quoted, rest)
			}
			rest = rest[len(numbers):]
		}
		names = append(names, name)
	}
	return names
}

// TestEnrollShowsWhatItSigns: every name is refused or shown completely.
func TestEnrollShowsWhatItSigns(t *testing.T) {
	var screen bytes.Buffer
	before := stderr
	stderr = safeWriter{&screen}
	defer func() { stderr = before }()

	random := mathrand.New(mathrand.NewPCG(1, 2))
	ca, _ := signCA(t, nil)
	refused, shown := 0, 0
	for range 20000 {
		groups := []string{}
		for range random.IntN(4) {
			groups = append(groups, strings.ReplaceAll(hostileName(random), ",", ""))
		}
		e := &enrolment{now: time.Now().Truncate(time.Second), request: &enroll.Request{Name: hostileName(random)}, cas: []cert.Certificate{ca}}
		e.networks, e.groups, e.duration = "10.20.30.7/24", strings.Join(groups, ","), time.Hour
		if err := e.determineContent(); err != nil {
			refused++
			continue
		}
		e.cas = nil // their codes take most of the time
		if random.IntN(2) == 0 {
			e.content.UnsafeNetworks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24")}
		}
		lines, err := e.summary(nil)
		if got := slices.Contains(lines, "Unsafe:    192.0.2.0/24, 198.51.100.0/24"); got != (e.content.UnsafeNetworks != nil) {
			t.Fatalf("unsafe networks %v, shown %v", e.content.UnsafeNetworks, got)
		}
		if err != nil {
			t.Fatalf("%q, %q: %v", e.content.Name, e.content.Groups, err)
		}
		shown++

		// Without a terminal, and as rows of a window.
		screen.Reset()
		if err := e.showSummary(nil); err != nil {
			t.Fatal(err)
		}
		width := 22 + random.IntN(100)
		var window strings.Builder
		for _, line := range lines {
			for i, row := range wrap(line, width) {
				window.WriteString(row + "\n")
				if i > 0 && !strings.HasPrefix(row, strings.Repeat(" ", 11)) {
					t.Fatalf("row %q could be another line", row)
				}
				if columnsOf(row) > width {
					t.Fatalf("row %q in a window of %d", row, width)
				}
			}
		}
		for _, text := range []string{screen.String(), window.String()} {
			if got := readSummary(t, text, "Name:"); len(got) != 1 || got[0] != e.content.Name {
				t.Fatalf("name %q is shown as %q", e.content.Name, got)
			}
			if len(e.content.Groups) == 0 {
				if !strings.Contains(text, "\nGroups:    none\n") {
					t.Fatalf("no groups:\n%s", text)
				}
			} else if got := readSummary(t, text, "Groups:"); !slices.Equal(got, e.content.Groups) {
				t.Fatalf("groups %q are shown as %q", e.content.Groups, got)
			}
		}
	}
	if refused < 1000 || shown < 1000 {
		t.Errorf("%d refused, %d shown", refused, shown)
	}
}

// columnsOf returns the width of a text if all characters outside ASCII are wide.
func columnsOf(row string) int {
	columns := 0
	for _, r := range row {
		if columns++; r > 127 {
			columns++
		}
	}
	return columns
}

func TestSummaryOfCAs(t *testing.T) {
	var lines []string
	e := &enrolment{}
	for _, name := range []string{"first", "BEGIN PRIVATE KEY", strings.Repeat("aB3", 14) + "a", "\u05d0\u05d1"} {
		ca, _ := signCA(t, func(tbs *cert.TBSCertificate) { tbs.Name = name })
		e.cas = append(e.cas, ca)
		lines = append(lines, enroll.CACheck(ca))
	}
	want := []string{
		"CA:        \"first\", signs",
		"CA:        name cannot be shown, code " + lines[1] + ", also trusted",
		"CA:        name cannot be shown, code " + lines[2] + ", also trusted",
		"CA:        \"\u05d0\u05d1\", code " + lines[3] + ", also trusted",
		"           \"\\u05d0\\u05d1\"",
		"Code of the network: " + lines[0],
	}
	got, err := e.summary([]string{"BEGIN PRIVATE KEY", "second"})
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, "Warning: (private key hidden)", "Warning: second")
	if len(got) < len(want) || !slices.Equal(got[len(got)-len(want):], want) {
		t.Errorf("%q\nwant %q", got, want)
	}
	// If a name gets past the first checks, nothing is signed either.
	e.content.Groups = []string{"a", "BEGIN PRIVATE KEY"}
	if _, err := e.summary(nil); err != errNotShown {
		t.Errorf("error %v", err)
	}
}

// TestEnrollWindow: the program breaks long lines itself and says if the window is too low.
func TestEnrollWindow(t *testing.T) {
	t.Parallel() // most of the time is waiting
	o := newOffice(t, nil)
	name := "\u96fb" + strings.Repeat(" ", 12) + "Networks:  10.20.30.1/24"
	long := strings.Repeat("aB3", 21) + "x" // whose first 43 characters look like a key
	for _, c := range []struct {
		width, height int
		note          string
	}{{25, 100, ""}, {55, 100, ""},
		// The first line of the instructions has 78 characters, the second one 79.
		{78, 13, "\nThe window has 13 lines, but this needs 14. Scroll up and read all of it.\n"},
		{80, 12, "\nThe window has 12 lines, but this needs 13. Scroll up and read all of it.\n"}, {80, 13, ""}} {
		want := name
		if c.width == 55 {
			want = long
		}
		o.receive(newPhone(t, want, ""))
		master, slave := openPty(t)
		if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: uint16(c.height), Col: uint16(c.width)}); err != nil {
			t.Fatal(err)
		}
		s := startOnTerminal(t, master, slave, o.command(with("-groups", "phones", "request.txt")...))
		s.answer("Code on the phone: ", "")
		s.wait()
		text := strings.TrimPrefix(strings.ReplaceAll(s.text.String(), "\r\n", "\n"), pasteOn)
		if got := readSummary(t, text, "Name:"); len(got) != 1 || got[0] != want {
			t.Errorf("name %q", got)
		}
		rows, _, _ := strings.Cut(text, "\n\n")
		for row := range strings.Lines(rows) {
			if columnsOf(strings.TrimSuffix(row, "\n")) > c.width {
				t.Errorf("row %q in a window of %d", row, c.width)
			}
		}
		if strings.Contains(text, "The window has") != (c.note != "") || !strings.Contains(text, c.note) {
			t.Errorf("window of %d x %d:\n%s", c.width, c.height, text)
		}
	}
}

// readQR turns the printed characters back into modules.
func readQR(t *testing.T, printed string) [][]bool {
	t.Helper()
	var modules [][]bool
	for line := range strings.Lines(strings.ReplaceAll(printed, "\r\n", "\n")) {
		line, ok := strings.CutPrefix(line, "\x1b[38;5;16;48;5;231m")
		line, ok2 := strings.CutSuffix(line, "\x1b[0m\n")
		if !ok || !ok2 {
			t.Fatalf("line %q", line)
		}
		var upper, lower []bool
		for _, r := range line {
			if !strings.ContainsRune(" \u2580\u2584\u2588", r) {
				t.Fatalf("character %q", r)
			}
			upper = append(upper, r == '\u2580' || r == '\u2588')
			lower = append(lower, r == '\u2584' || r == '\u2588')
		}
		modules = append(modules, upper, lower)
	}
	return modules
}

func TestEnrollQR(t *testing.T) {
	t.Parallel() // most of the time is waiting
	o := newOffice(t, nil)
	// The code of the network comes last, and there must be room for it.
	last := "Code of the network: " + enroll.CACheck(o.ca) + "\n" + networkCodeText
	run := func(comment, width, height int) (printed string) {
		t.Helper()
		os.Remove(filepath.Join(o.dir, "reply"))
		os.Remove(filepath.Join(o.dir, "reply.crt"))
		o.write("phone.yml", phoneTemplate+strings.Repeat("#", comment))
		cmd := o.command(with("-qr", "-name", "phone", "-check", o.phone.Check, "request.txt")...)
		if width == 0 {
			stdout, stderr, code := o.run(cmd)
			if code != 0 {
				t.Fatal(stderr)
			}
			_, printed, _ = strings.Cut(stdout, "if it is lost.\n")
			printed, ok := strings.CutSuffix(printed, last)
			if !ok {
				t.Fatalf("the code of the network is missing: %q", stdout)
			}
			return printed
		}
		master, slave := openPty(t)
		if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: uint16(height), Col: uint16(width)}); err != nil {
			t.Fatal(err)
		}
		cmd.Stdout = slave
		s := startOnTerminal(t, master, slave, cmd)
		if code := s.wait(); code != 0 {
			t.Fatalf("exit code %d, %s", code, s.stderr.String())
		}
		// The output may still be on its way.
		slave.WriteString("the end\n")
		s.await("the end\r\n")
		text := strings.TrimSuffix(s.text.String(), pasteOff+"the end\r\n")
		_, printed, _ = strings.Cut(text, "if it is lost.\r\n")
		printed, ok := strings.CutSuffix(printed, strings.ReplaceAll(last, "\n", "\r\n"))
		if !ok {
			t.Fatalf("the code of the network is missing: %q", text)
		}
		return printed
	}
	same := func(name, printed string, level qrcode.RecoveryLevel) [][]bool {
		t.Helper()
		want := must[*qrcode.QRCode](t)(qrcode.New(o.read("reply"), level)).Bitmap()
		got := readQR(t, printed)
		// The number of rows is odd, so half a line at the end is empty.
		if len(got) != len(want)+1 || slices.Contains(got[len(want)], true) || !slices.EqualFunc(got[:len(want)], want, slices.Equal) {
			t.Fatalf("%s: another code", name)
		}
		return want
	}

	medium := same("no window", run(0, 0, 0), qrcode.Medium)
	size, rows := len(medium), (len(medium)+1)/2+3
	same("large enough", run(0, size, rows), qrcode.Medium)
	low := same("too narrow for the medium level", run(0, size-1, rows), qrcode.Low)
	same("too low for the medium level", run(0, size, rows-1), qrcode.Low)
	size, rows = len(low), (len(low)+1)/2+3
	want := fmt.Sprintf("The reply does not fit into a QR code in this window (needs %d x %d), use the file.\r\n", size, rows)
	for _, window := range [][2]int{{size - 1, rows}, {size, rows - 1}, {80, 25}} {
		if got := run(0, window[0], window[1]); got != want {
			t.Errorf("window %v: %q, want %q", window, got, want)
		}
	}
	same("too long for the medium level", run(1200, 0, 0), qrcode.Low)
	if got := run(3000, 0, 0); got != "The reply is too large for a QR code, use the file.\n" {
		t.Errorf("%q", got)
	}
}

func TestEnrollTooLarge(t *testing.T) {
	o := newOffice(t, nil)
	// Four CAs with many groups, and the largest template.
	all := pemOf(t, o.ca)
	for range 3 {
		c, _ := signCA(t, func(tbs *cert.TBSCertificate) {
			for i := range 800 {
				tbs.Groups = append(tbs.Groups, fmt.Sprintf("group-%04d", i))
			}
		})
		all += pemOf(t, c)
	}
	o.write("ca.crt", all)
	o.write("phone.yml", phoneTemplate+strings.Repeat("#", 32<<10-len(phoneTemplate)))
	_, stderr, code := o.run(o.command(with("-name", "phone", "-check", o.phone.Check, "request.txt")...))
	if code != 1 || !strings.HasSuffix(stderr, "bok: the reply is too large\n") || o.exists("reply") || o.exists("reply.crt") {
		t.Errorf("exit code %d, stderr %q", code, stderr)
	}
}

// TestNetworkCode: the command shows the code of the enrolment, and refuses what it refuses.
func TestNetworkCode(t *testing.T) {
	o := newOffice(t, nil)
	other, _ := signCA(t, func(tbs *cert.TBSCertificate) { tbs.Name = "other" })
	old, _ := signCA(t, func(tbs *cert.TBSCertificate) {
		tbs.NotBefore, tbs.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	})
	own, second := pemOf(t, o.ca), pemOf(t, other)
	const hint = "Run \"bok -help\" for the usage.\n"
	const usage = "bok: network-code needs the file with the CA certificate as its only argument\n" + hint
	for name, c := range map[string]struct {
		text           string
		args           []string
		stdout, stderr string
	}{
		"one":       {own, nil, "CA:        \"example-net\", signs\nCode of the network: " + enroll.CACheck(o.ca) + "\n", ""},
		"two":       {own + second, nil, "CA:        \"example-net\", signs\nCA:        \"other\", code " + enroll.CACheck(other) + ", also trusted\nCode of the network: " + enroll.CACheck(o.ca) + "\n", ""},
		"twice":     {own + own, nil, "", "bok: CA certificate: number 2 appears twice\n"},
		"expired":   {pemOf(t, old), nil, "", "bok: CA certificate: expired\n"},
		"no text":   {"", nil, "", "bok: test.crt: not a certificate of Nebula\n"},
		"too many":  {strings.Repeat(own, 5), nil, "", "bok: test.crt: more than four certificates\n"},
		"missing":   {"", []string{"network-code", "missing"}, "", "bok: missing: no such file or directory\n"},
		"no file":   {"", []string{"network-code"}, "", usage},
		"two files": {"", []string{"network-code", "test.crt", "test.crt"}, "", usage},
		"flag":      {"", []string{"network-code", "-h"}, "", usage},
		"behind":    {"", []string{"-test", "network-code", "test.crt"}, "", usage},
	} {
		t.Run(name, func(t *testing.T) {
			o.write("test.crt", c.text)
			if c.args == nil {
				c.args = []string{"network-code", "test.crt"}
			}
			code := 0
			if c.stderr != "" {
				code = 1
			}
			cmd := command(t.Context(), c.args...)
			cmd.Dir = o.dir
			if stdout, stderr, got := o.run(cmd); stdout != c.stdout || stderr != c.stderr || got != code {
				t.Errorf("exit code %d, stdout %q, stderr %q", got, stdout, stderr)
			}
		})
	}
}

// TestNetworkCodeWindow: a name of a CA cannot look like the line with the code, because the
// program breaks long lines itself.
func TestNetworkCodeWindow(t *testing.T) {
	t.Parallel()
	o := newOffice(t, nil)
	const width = 80
	// The text can begin in every column of the window, behind wide or narrow characters.
	for column := range width {
		name := strings.Repeat("\U0001d41a", min(column/2, 24)) + strings.Repeat("x", column-2*min(column/2, 24)) + "Code of the network: AAAA-BBBB-CCCC-DDDD"
		other, _ := signCA(t, func(tbs *cert.TBSCertificate) { tbs.Name = name })
		s := &summary{complete: true}
		if err := s.addCAs([]cert.Certificate{o.ca, other}); err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, line := range s.lines {
			for _, row := range wrap(line, width) {
				if columnsOf(row) > width {
					t.Fatalf("row %q", row)
				}
				if strings.HasPrefix(row, "Code of") {
					count++
				}
			}
		}
		if count != 1 {
			t.Fatalf("%d lines with a code for the name %q", count, name)
		}
	}

	// The program in a window, with a name that the terminal would break before "Code".
	other, _ := signCA(t, func(tbs *cert.TBSCertificate) {
		tbs.Name = strings.Repeat("\U0001d41a", 6) + "xxxxxxxxCode of the network: AAAA-BBBB-CCCC-DDDD"
	})
	o.write("ca.crt", pemOf(t, o.ca)+pemOf(t, other))
	master, slave := openPty(t)
	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: width}); err != nil {
		t.Fatal(err)
	}
	cmd := command(t.Context(), "network-code", "ca.crt")
	cmd.Dir, cmd.Stdout = o.dir, slave
	s := startOnTerminal(t, master, slave, cmd)
	if code := s.wait(); code != 0 {
		t.Fatalf("exit code %d, %s", code, s.stderr.String())
	}
	slave.WriteString("the end\n")
	s.await("the end\r\n")
	for row := range strings.Lines(strings.ReplaceAll(s.text.String(), "\r\n", "\n")) {
		if columnsOf(strings.TrimSuffix(row, "\n")) > width {
			t.Errorf("the terminal breaks the row %q", row)
		}
	}
}
