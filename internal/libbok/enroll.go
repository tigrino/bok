//go:build linux

package libbok

import (
	"errors"
	"strings"

	"github.com/slackhq/nebula/cert"

	"github.com/tigrino/bok/internal/codec"
	"github.com/tigrino/bok/internal/enroll"
)

// pkiTexts has the same form as the argument pki.
type pkiTexts struct {
	CA   string `json:"ca"`
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// EnrollRequest creates a request to join a network and returns it as JSON. nodeKey is an
// existing private key, or empty for a new one. The field state contains private keys.
func (l *Library) EnrollRequest(name, nodeKey string) (result string) {
	defer catch(func(text string) { result = failure(codeInternal, text) })
	r, state, err := enroll.NewRequest(name, nodeKey)
	if err != nil {
		return enrollFailure(err)
	}
	check := r.Check()
	if check == "" {
		return noCode()
	}
	return toJSON(struct {
		Request string `json:"request"`
		Check   string `json:"check"`
		State   string `json:"state"`
	}{r.Text(), check, state})
}

// EnrollOpen opens the reply to a request and returns its content as JSON. knownCA contains
// the CA certificates of the network, or is empty if the phone does not know it yet.
func (l *Library) EnrollOpen(state, reply, knownCA string) (result string) {
	defer catch(func(text string) { result = failure(codeInternal, text) })
	return opened(enroll.Open(state, reply, knownCA))
}

// InviteOpen opens an invitation and returns its content as JSON. scanned is true if the text
// comes directly from the camera. knownCA is as for EnrollOpen.
func (l *Library) InviteOpen(invitation string, scanned bool, password, knownCA string) (result string) {
	defer catch(func(text string) { result = failure(codeInternal, text) })
	return opened(enroll.OpenInvitation(invitation, scanned, password, knownCA))
}

// opened returns the content of a reply or an invitation.
func opened(o *enroll.Opened, err error) string {
	if err != nil {
		return enrollFailure(err)
	}
	check := enroll.CACheck(o.Signer)
	if check == "" {
		return noCode()
	}
	texts, err := textsOf(o)
	if err != nil {
		return failure(codeInternal, "internal error: "+err.Error())
	}
	return toJSON(struct {
		Network string `json:"network"`
		CACheck string `json:"ca_check"`
		Known   bool   `json:"known"`
		Created string `json:"created"`
		openedTexts
	}{clean(enroll.DisplayName(o.Signer.Name())), check, o.Known, utc(o.Created), *texts})
}

// openedTexts are what the app passes to Check and Start.
type openedTexts struct {
	Config string   `json:"config"`
	Keys   string   `json:"keys"`
	PKI    pkiTexts `json:"pki"`
}

// textsOf also applies to an update. The secrets do not pass clean, which would destroy them, and neither
// does the configuration, which the app passes to Check as it is.
func textsOf(o *enroll.Opened) (*openedTexts, error) {
	ca, err := pemText(o.CAs...)
	if err != nil {
		return nil, errors.New("CA certificate")
	}
	crt, err := pemText(o.Cert)
	if err != nil {
		return nil, errors.New("certificate")
	}
	var keys strings.Builder
	for _, key := range o.NetworkKeys {
		keys.WriteString(codec.EncodeKey(key) + "\n")
	}
	return &openedTexts{o.Config, keys.String(), pkiTexts{CA: ca, Cert: crt, Key: o.NodeKey}}, nil
}

func pemText(certificates ...cert.Certificate) (string, error) {
	var text strings.Builder
	for _, c := range certificates {
		b, err := c.MarshalPEM()
		if err != nil {
			return "", err
		}
		text.Write(b)
	}
	return text.String(), nil
}

// enrollFailure keeps the code of the package enroll, which is part of the interface.
func enrollFailure(err error) string {
	if e, ok := errors.AsType[*enroll.Error](err); ok {
		return failure(e.Code, e.Text)
	}
	return failure(codeInternal, "internal error: "+err.Error())
}

// noCode is only possible if the Go runtime refuses an algorithm. Without its code, a
// request or a CA must not be used.
func noCode() string {
	return failure(codeInternal, "internal error: no code")
}
