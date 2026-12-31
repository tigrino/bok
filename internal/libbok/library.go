//go:build linux

// Package libbok is the library for apps without its C interface.
//
// It runs in the process of somebody else, with configurations that may have been imported
// from anywhere. For this reason no configuration can make it open a file or a listener,
// no text that it returns or logs contains a secret, except new keys, and the log can never
// block the node.
//
// It exists for Linux and Android only, because it works with tun descriptors.
package libbok

import (
	"fmt"
	"sync"

	"github.com/slackhq/nebula/overlay"

	"github.com/tigrino/bok/internal/enroll"
	"github.com/tigrino/bok/internal/node"
)

// interfaceVersion is BOK_INTERFACE in cmd/libbok/bok.h.
const interfaceVersion = 1

// namesVersion tells the app that the library has names, with fetching and lookups.
const namesVersion = 1

// Library runs at most one node at a time. All methods may be called concurrently. A
// Library must not be copied, and a process must use only one, because Nebula has global
// variables.
type Library struct {
	BokVersion string // set before the first call

	mu      sync.Mutex // protects the fields below and is never held while Nebula works
	current *run       // nil in the state stopped
	reason  string     // why the last run ended
	log     *logWriter // of the current or the last run, nil without a log

	lastNames *knownNames // of the last run, nil if it had none

	// newDevice replaces the tun device in tests.
	newDevice func(fd *int) overlay.DeviceFactory
}

// catch is to be deferred. It passes the text of a panic to handle, because a panic that
// leaves a method would end the process of the app.
func catch(handle func(text string)) {
	if p := recover(); p != nil {
		handle(clean(fmt.Sprintf("internal error: %v", p)))
	}
}

// Version returns the versions of Bok, Nebula and the interface as JSON.
func (l *Library) Version() (result string) {
	defer catch(func(text string) { result = failure(codeInternal, text) })
	return toJSON(struct {
		Bok       string `json:"bok"`
		Nebula    string `json:"nebula"`
		Interface int    `json:"interface"`
		Enroll    int    `json:"enroll"`
		Invite    int    `json:"invite"`
		Names     int    `json:"names"`
		Update    int    `json:"update"`
	}{l.BokVersion, node.NebulaVersion(), interfaceVersion, enroll.FormatVersion, enroll.FormatVersion, namesVersion, updateVersion})
}
