//go:build linux

// Command libbok is the C interface of the library. It is built as a shared library, and
// bok.h describes the functions. This file only converts arguments and results.
package main

/*
#include <stdlib.h>
#include "bok.h"

// Go has no const, so exported functions need a name for the type of their arguments. The C
// compiler compares them with the declarations in bok.h.
typedef const char bok_text;
*/
import "C"

import (
	"unsafe"

	"github.com/tigrino/bok/internal/libbok"
)

// version is set by the makefile.
var version = "unknown"

// Nebula has global variables, so there is one library for the whole process.
var library = libbok.Library{BokVersion: version}

func main() {}

// text copies an argument. NULL becomes an empty text.
func text(s *C.bok_text) string {
	return C.GoString((*C.char)(s))
}

// result copies a text for the caller, who releases it with bok_free. An empty one becomes
// NULL.
func result(s string) *C.char {
	if s == "" {
		return nil
	}
	return C.CString(s)
}

//export bok_version
func bok_version() *C.char {
	return result(library.Version())
}

//export bok_check
func bok_check(config, keys, pki *C.bok_text) *C.char {
	return result(library.Check(text(config), text(keys), text(pki)))
}

//export bok_start
func bok_start(config, keys, pki *C.bok_text, tun_fd, log_fd C.int) *C.char {
	return result(library.Start(text(config), text(keys), text(pki), int(tun_fd), int(log_fd)))
}

//export bok_start_names
func bok_start_names(config, keys, pki, names *C.bok_text, tun_fd, log_fd, names_fd C.int) *C.char {
	return result(library.StartNames(text(config), text(keys), text(pki), text(names), int(tun_fd), int(log_fd), int(names_fd)))
}

//export bok_wait
func bok_wait() *C.char {
	return result(library.Wait())
}

//export bok_stop
func bok_stop() {
	library.Stop()
}

//export bok_rebind
func bok_rebind() {
	library.Rebind()
}

//export bok_reload
func bok_reload(config, keys, pki *C.bok_text) *C.char {
	return result(library.Reload(text(config), text(keys), text(pki)))
}

//export bok_status
func bok_status() *C.char {
	return result(library.Status())
}

//export bok_names
func bok_names(config, pki, names *C.bok_text) *C.char {
	return result(library.Names(text(config), text(pki), text(names)))
}

//export bok_update_begin
func bok_update_begin(used, seen *C.bok_text, ask C.int, problem, problem_with *C.bok_text) *C.char {
	return result(library.UpdateBegin(text(used), text(seen), ask != 0, text(problem), text(problem_with)))
}

//export bok_update_wait
func bok_update_wait() *C.char {
	return result(library.UpdateWait())
}

//export bok_generate_network_key
func bok_generate_network_key() *C.char {
	return result(library.GenerateNetworkKey())
}

//export bok_generate_node_keys
func bok_generate_node_keys() *C.char {
	return result(library.GenerateNodeKeys())
}

//export bok_enroll_request
func bok_enroll_request(name, node_key *C.bok_text) *C.char {
	return result(library.EnrollRequest(text(name), text(node_key)))
}

//export bok_enroll_open
func bok_enroll_open(state, reply, known_ca *C.bok_text) *C.char {
	return result(library.EnrollOpen(text(state), text(reply), text(known_ca)))
}

//export bok_invite_open
func bok_invite_open(invitation *C.bok_text, scanned C.int, password, known_ca *C.bok_text) *C.char {
	return result(library.InviteOpen(text(invitation), scanned != 0, text(password), text(known_ca)))
}

//export bok_free
func bok_free(s *C.char) {
	C.free(unsafe.Pointer(s))
}
