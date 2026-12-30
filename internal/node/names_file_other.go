//go:build !unix

package node

// The service stores names only under systemd.
const openFlags = 0

func isLink(error) bool { return false }
