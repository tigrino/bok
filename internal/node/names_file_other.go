//go:build !unix

package node

// The service stores names only under systemd.
const openFlags = 0

// There are no named pipes in the file system.
const openAtOnce = 0

func isLink(error) bool { return false }
