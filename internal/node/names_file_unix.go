//go:build unix

package node

import (
	"errors"
	"syscall"
)

// openAtOnce lets the opening of a named pipe return at once.
const openAtOnce = syscall.O_NONBLOCK

// openFlags also let the opening of a link fail.
const openFlags = syscall.O_NOFOLLOW | openAtOnce

// isLink recognises the error for a link. FreeBSD has one of its own.
func isLink(err error) bool {
	return errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK)
}
