//go:build unix

package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tigrino/bok/internal/codec"
	"golang.org/x/crypto/ssh"
)

func must[T any](t *testing.T) func(value T, err error) T {
	return func(value T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
}

// misplaced returns keys in options whose values Nebula splits or changes to lower case
// before it quotes them, and the parts to search for in lower case.
func misplaced(t *testing.T) (options map[string]string, parts []string) {
	secret := [codec.KeyLen]byte{28: 0xff, 0xff, 0xff, 0xff} // ends with slashes
	rand.Read(secret[:28])
	key := codec.EncodeKey(secret)
	private := make([]byte, 64)
	rand.Read(private)
	block := string(pem.EncodeToMemory(&pem.Block{Type: "NEBULA ED25519 PRIVATE KEY", Bytes: private}))
	return map[string]string{
		"preferred_ranges": "preferred_ranges: ['" + key + "', '" + strings.TrimPrefix(key, "bok1:") + "']\n",
		"logging":          "logging: {level: " + strconv.Quote(block) + "}\n",
	}, []string{
		strings.ToLower(key[5:25]),
		strings.ToLower(strings.Split(block, "\n")[1][:20]),
	}
}

func TestMisplacedKeys(t *testing.T) {
	n := newTestNode(t)
	n.writeKeys(1)
	options, parts := misplaced(t)
	search := func(where, output string) {
		t.Helper()
		for _, part := range parts {
			if strings.Contains(strings.ToLower(output), part) {
				t.Errorf("%s: a part of the key is visible", where)
			}
		}
	}
	good := n.section("") + n.base("port: 0", n.ownSocket())
	for name, quoted := range map[string]string{"preferred_ranges": "Failed to parse preferred ranges", "logging": "not a valid logging level"} {
		n.write("config.yml", good+options[name])
		stdout, stderr, _ := bok(t, "-test", "-config", n.config)
		search("-test, "+name, stdout+stderr)
		if !strings.Contains(stdout+stderr, quoted) {
			t.Errorf("-test, %s: Nebula quotes nothing, so this case tests nothing", name)
		}
	}
	// Only this one prevents the start. For the other one, Nebula has a warning.
	n.write("config.yml", good+options["logging"])
	if _, stderr, code := bok(t, "-config", n.config); code == 0 {
		t.Error("started")
	} else {
		search("start", stderr)
	}

	n.write("config.yml", good+options["preferred_ranges"])
	p := n.start()
	n.write("config.yml", good+options["logging"]+strings.Replace(options["preferred_ranges"], "['", "['x', '", 1))
	p.signal(t, syscall.SIGHUP)
	p.await(t, "Failed to reconfigure logger on reload")
	p.await(t, "Failed to parse preferred ranges")
	p.await(t, "Config reload completed with errors")
	p.stop(t, syscall.SIGTERM)
	search("log", p.log.String())
}

// TestComputerCalledBok1: an address like bok1:4000 looks like the beginning of a key.
func TestComputerCalledBok1(t *testing.T) {
	n := newTestNode(t)
	n.writeKeys(1)
	config := n.section("") + n.base("port: 0", n.ownSocket()) + "static_host_map: {10.20.30.1: ['bok1:4000', 'vpn-bok1:4000']}\n"
	n.write("config.yml", config+"stats: {type: prometheus, listen: 'bok1:9090', path: /metrics, interval: 10s}\n")
	stdout, stderr, code := bok(t, "-test", "-config", n.config)
	if code != 0 || stderr != "" {
		t.Errorf("-test: exit code %d, stderr %q\n%s", code, stderr, stdout)
	}
	for _, address := range []string{"- bok1:4000", "- vpn-bok1:4000", "listen: bok1:9090"} {
		if !strings.Contains(stdout, address) {
			t.Errorf("%q is not in the configuration:\n%s", address, stdout)
		}
	}
	// Without the statistics, which would need a computer with this name.
	n.write("config.yml", config)
	n.start().stop(t, syscall.SIGTERM)
}

// sshKey is a key pair of a user.
type sshKey struct {
	name   string
	signer ssh.Signer
}

func newSSHKeys(t *testing.T) []sshKey {
	t.Helper()
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	keys := map[string]crypto.Signer{"ed25519": must[ed25519.PrivateKey](t)(ed, err)}
	for name, curve := range map[string]elliptic.Curve{"p256": elliptic.P256(), "p384": elliptic.P384(), "p521": elliptic.P521()} {
		keys[name] = must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(curve, rand.Reader))
	}
	for _, bits := range []int{2048, 3072, 4096} {
		keys[fmt.Sprint("rsa", bits)] = must[*rsa.PrivateKey](t)(rsa.GenerateKey(rand.Reader, bits))
	}
	var result []sshKey
	for name, key := range keys {
		result = append(result, sshKey{name, must[ssh.Signer](t)(ssh.NewSignerFromSigner(key))})
	}
	return result
}

func authorized(key ssh.PublicKey) string {
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n")
}

// login runs a command over SSH and checks the key of the node.
func login(address, user string, signer ssh.Signer, host ssh.PublicKey) error {
	client, err := ssh.Dial("tcp", address, &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.FixedHostKey(host), Timeout: 10 * time.Second,
	})
	if err != nil {
		return err
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	output, err := session.Output("bok-status")
	if err == nil && !strings.Contains(string(output), "public_addr: none") {
		err = fmt.Errorf("output %q", output)
	}
	return err
}

// TestNeededKeysStay: hiding keys must not break a configuration that contains all of its
// keys and certificates.
func TestNeededKeysStay(t *testing.T) {
	n := newTestNode(t)
	n.writeKeys(1)
	inline := n.base("port: 0", n.ownSocket())
	for _, name := range []string{"ca.crt", "node.crt", "node.key"} {
		content := must[[]byte](t)(os.ReadFile(filepath.Join(n.dir, name)))
		inline = strings.Replace(inline, n.dir+"/"+name, strconv.Quote(string(content)), 1)
	}

	users := newSSHKeys(t)
	list := make([]string, len(users))
	for i, u := range users {
		list[i] = strconv.Quote(authorized(u.signer.PublicKey()) + " " + u.name + "@example.com")
	}
	point := must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)).PublicKey
	// Keys in hardware. Without the hardware, there is only a test whether Nebula loads them.
	for _, blob := range [][]byte{
		ssh.Marshal(struct {
			Name        string
			Key         []byte
			Application string
		}{"sk-ssh-ed25519@openssh.com", make([]byte, 32), "ssh:"}),
		ssh.Marshal(struct {
			Name, Curve string
			Key         []byte
			Application string
		}{"sk-ecdsa-sha2-nistp256@openssh.com", "nistp256", must[[]byte](t)(point.Bytes()), "ssh:"}),
	} {
		list = append(list, strconv.Quote(authorized(must[ssh.PublicKey](t)(ssh.ParsePublicKey(blob)))))
	}
	ca, holder := users[0].signer, newSSHKeys(t)[0].signer
	certificate := &ssh.Certificate{Key: holder.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"guest"}, ValidBefore: ssh.CertTimeInfinity}
	if err := certificate.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	guest := must[ssh.Signer](t)(ssh.NewCertSigner(certificate, holder))

	listener := must[net.Listener](t)(net.Listen("tcp4", "127.0.0.1:0"))
	address := listener.Addr().String()
	listener.Close()

	// The host key in each of the usual forms.
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	ec := must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	rs := must[*rsa.PrivateKey](t)(rsa.GenerateKey(rand.Reader, 3072))
	hosts := []struct {
		block  *pem.Block
		public crypto.PublicKey
	}{
		{must[*pem.Block](t)(ssh.MarshalPrivateKey(ed, "")), ed.Public()},
		{&pem.Block{Type: "EC PRIVATE KEY", Bytes: must[[]byte](t)(x509.MarshalECPrivateKey(ec))}, ec.Public()},
		{&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rs)}, rs.Public()},
		{&pem.Block{Type: "PRIVATE KEY", Bytes: must[[]byte](t)(x509.MarshalPKCS8PrivateKey(rs))}, rs.Public()},
	}
	var p *process
	for _, host := range hosts {
		text := string(pem.EncodeToMemory(host.block))
		n.write("config.yml", n.section("")+inline+fmt.Sprintf(
			"sshd: {enabled: true, listen: '%s', host_key: %q, trusted_cas: [%q], authorized_users: [{user: all, keys: [%s]}, {user: one, keys: %s}]}\n",
			address, text, authorized(ca.PublicKey()), strings.Join(list, ", "), list[0]))
		if p == nil {
			p = n.start()
		} else {
			p.signal(t, syscall.SIGHUP)
			p.await(t, `msg="Config reload complete"`)
		}
		public := must[ssh.PublicKey](t)(ssh.NewPublicKey(host.public))
		// The server starts in the background.
		var err error
		for range 200 {
			if err = login(address, "one", users[0].signer, public); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err != nil {
			t.Fatalf("%s: %v", host.block.Type, err)
		}
		for _, u := range users {
			if err := login(address, "all", u.signer, public); err != nil {
				t.Errorf("%s, user with %s: %v", host.block.Type, u.name, err)
			}
		}
		if err := login(address, "guest", guest, public); err != nil {
			t.Errorf("%s, user with a certificate: %v", host.block.Type, err)
		}

		// The test prints the configuration, and this must still be without private keys.
		stdout, stderr, code := bok(t, "-test", "-config", n.config)
		if code != 0 || stderr != "" || strings.Count(stdout, "(private key hidden)") != 2 {
			t.Errorf("-test: exit code %d, stderr %q, or not both private keys are hidden", code, stderr)
		}
		if strings.Contains(stdout, strings.Split(text, "\n")[1]) || !strings.Contains(stdout, "BEGIN NEBULA CERTIFICATE V2") {
			t.Error("-test: the host key is visible, or a certificate is not")
		}
	}
	p.stop(t, syscall.SIGTERM)
	if log := p.log.String(); strings.Contains(log, "an error, ignoring") || strings.Contains(log, "Failed to authorize key") {
		t.Errorf("a key was not accepted:\n%s", log)
	}
}
