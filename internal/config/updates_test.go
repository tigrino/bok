package config

import (
	"path/filepath"
	"testing"
)

func TestUpdates(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "updates")
	for text, want := range map[string]Updates{
		"":                                     {},
		"bok: {}":                              {},
		"bok_updates: {}":                      {},
		"bok_updates: {fetch: true}":           {Fetch: true, IsFetchSet: true},
		"bok_updates: {fetch: false}":          {IsFetchSet: true},
		"x: &x true\nbok_updates: {fetch: *x}": {Fetch: true, IsFetchSet: true},
		"bok_updates: {directory: '" + directory + "'}": {Directory: directory},
	} {
		if got, err := ParseUpdates([]byte(text)); err != nil || *got != want {
			t.Errorf("%s: %+v, %v", text, got, err)
		}
	}
	for text, want := range map[string]string{
		"bok_updates:":                                "config:1: bok_updates: must be a mapping",
		"bok_updates: 1":                              "config:1: bok_updates: must be a mapping",
		"bok_updates: {x: 1}":                         "config:1: bok_updates.x: unknown option",
		"a: 1\nbok_updates:\n  fetch: 1":              "config:3: bok_updates.fetch: must be true or false",
		"bok_updates: {fetch: 'true'}":                "config:1: bok_updates.fetch: must be true or false",
		"bok_updates: {fetch: }":                      "config:1: bok_updates.fetch: must be true or false",
		"bok_updates: {directory: updates}":           "config:1: bok_updates.directory: must be an absolute path",
		"bok_updates: {directory: ''}":                "config:1: bok_updates.directory: must be an absolute path",
		"bok_updates: {directory: 1}":                 "config:1: bok_updates.directory: must be an absolute path",
		"bok_updates: {directory: [/a]}":              "config:1: bok_updates.directory: must be an absolute path",
		"bok_updates: {fetch: x, directory: x, a: 1}": "config:1: bok_updates.a: unknown option",
	} {
		if _, err := ParseUpdates([]byte(text)); err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %s", text, err, want)
		}
	}
}
