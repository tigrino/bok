//go:build freebsd || netbsd || openbsd

package main

const (
	defaultConfigName = "/usr/local/etc/bok/config.yml"
	defaultSocketPath = "/var/run/bok/ctl.sock"
)
