//go:build !windows

package main

func defaultConfigPath() (string, error) {
	return defaultConfigName, nil
}
