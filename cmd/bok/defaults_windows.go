package main

import "github.com/slackhq/nebula/config"

const (
	defaultConfigName = "config.yaml or config.yml next to the program"
	// Only administrators can create pipes in this namespace.
	defaultSocketPath = `\\.\pipe\ProtectedPrefix\Administrators\bok-ctl`
)

func defaultConfigPath() (string, error) {
	return config.DefaultPath()
}
