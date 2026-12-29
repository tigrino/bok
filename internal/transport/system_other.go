//go:build !linux

package transport

func newUptime() uptimer { return newGoUptime() }
