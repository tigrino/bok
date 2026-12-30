//go:build unix

package node

import (
	"errors"
	"syscall"
)

// openFlags let the opening of a link fail, and that of a named pipe return at once.
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// isLink recognises the error for a link. FreeBSD has one of its own.
func isLink(err error) bool {
	return errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK)
}
