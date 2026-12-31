//go:build !linux

package main

import "errors"

// enrollPhone needs the library for the check of the configuration, which exists for Linux
// only.
func enrollPhone([]string) int {
	return fail(errors.New("enroll works on Linux only"))
}

func invitePhone([]string) int {
	return fail(errors.New("invite works on Linux only"))
}

func updatePhone([]string) int {
	return fail(errors.New("update works on Linux only"))
}

func networkCode(string) int {
	return fail(errors.New("network-code works on Linux only"))
}
