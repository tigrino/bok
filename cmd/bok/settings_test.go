package main

import (
	"log/slog"
	"testing"

	"github.com/slackhq/nebula/config"
)

func TestValidStatsPath(t *testing.T) {
	for _, c := range []struct {
		text  string
		valid bool
	}{
		{"a: 1", true},
		{"stats: {type: prometheus}", true}, // Nebula refuses it
		{"stats: {type: prometheus, path: /}", true},
		{"stats: {type: prometheus, path: /metrics}", true},
		{"stats: {type: prometheus, path: GET /metrics}", true},
		{"stats: {type: prometheus, path: node.example.com/metrics}", true},
		{"stats: {type: graphite, path: metrics}", true},
		{"stats: {type: none, path: metrics}", true},
		{"stats: {path: metrics}", true},
		{"stats: {type: prometheus, path: metrics}", false},
		{"stats: {type: prometheus, path: '/{x'}", false},
		{"stats: {type: prometheus, path: '/{x}/{x}'}", false},
		{"stats: {type: prometheus, path: 5}", false},
	} {
		n := config.NewC(slog.New(slog.DiscardHandler))
		if err := n.LoadString(c.text); err != nil {
			t.Fatal(err)
		}
		if got := validStatsPath(n); got != c.valid {
			t.Errorf("%s: %v, want %v", c.text, got, c.valid)
		}
	}
}
