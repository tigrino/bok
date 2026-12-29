package main

import (
	"errors"
	"flag"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/localapi"
)

func TestSplitLine(t *testing.T) {
	for _, c := range []struct{ args, config, socket, line string }{
		{"", "", "", ""},
		{"help", "", "", "help"},
		{"-config x help", "x", "", "help"},
		{"help -config x", "x", "", "help"},
		{"help --config=x -json", "x", "", "help -json"},
		{"-config x help -config y", "y", "", "help"},
		{"-socket s print-tunnel 10.99.0.2 -config x -json", "x", "s", "print-tunnel 10.99.0.2 -json"},
		{"change-remote -address 192.0.2.1:5 -socket s 10.99.0.2", "", "s", "change-remote -address 192.0.2.1:5 10.99.0.2"},
		{"help -h", "", "", "help -h"},
		{"help config -", "", "", "help config -"},
		{"-- help -config x", "x", "", "help"},
		{"help -- -config x", "", "", "help -- -config x"},
		{"help -config -json", "-json", "", "help"},
	} {
		fs := flag.NewFlagSet("", flag.ContinueOnError)
		configPath, socket := fs.String("config", "", ""), fs.String("socket", "", "")
		line, err := splitLine(fs, strings.Fields(c.args))
		if err != nil {
			t.Errorf("%s: %v", c.args, err)
		} else if *configPath != c.config || *socket != c.socket || !slices.Equal(line, strings.Fields(c.line)) {
			t.Errorf("%s: config %q, socket %q, line %q", c.args, *configPath, *socket, line)
		}
	}

	for args, help := range map[string]bool{"-h": true, "-config x -help": true, "-x help": false, "help -config": false} {
		fs := flag.NewFlagSet("", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.String("config", "", "")
		if _, err := splitLine(fs, strings.Fields(args)); err == nil || errors.Is(err, flag.ErrHelp) != help {
			t.Errorf("%s: error %v", args, err)
		}
	}
}

func TestSetDefaultSocket(t *testing.T) {
	for name, c := range map[string]struct {
		settings map[string]any
		want     map[string]any // nil if nothing changes
	}{
		"empty file": {nil, map[string]any{
			"local_api": map[string]any{"control": map[string]any{"socket": defaultSocketPath}}}},
		"missing": {map[string]any{"a": 1}, map[string]any{"a": 1,
			"local_api": map[string]any{"control": map[string]any{"socket": defaultSocketPath}}}},
		"null section": {map[string]any{"local_api": nil}, map[string]any{
			"local_api": map[string]any{"control": map[string]any{"socket": defaultSocketPath}}}},
		"not mappings": {map[string]any{"local_api": map[string]any{"control": "x", "info": 1}}, map[string]any{
			"local_api": map[string]any{"info": 1, "control": map[string]any{"socket": defaultSocketPath}}}},
		"null": {map[string]any{"local_api": map[string]any{"control": map[string]any{"socket": nil, "group": "g"}}}, map[string]any{
			"local_api": map[string]any{"control": map[string]any{"socket": defaultSocketPath, "group": "g"}}}},
		"empty text": {map[string]any{"local_api": map[string]any{"control": map[string]any{"socket": ""}}}, map[string]any{
			"local_api": map[string]any{"control": map[string]any{"socket": defaultSocketPath}}}},
		"set": {map[string]any{"local_api": map[string]any{"control": map[string]any{"socket": "/x"}}}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			c2 := config.NewC(slog.New(slog.DiscardHandler))
			c2.Settings = c.settings
			top := maps.Clone(c.settings)
			control := c2.GetMap("local_api.control", nil)
			inner := maps.Clone(control)

			setDefaultSocket(c2)
			want := c.want
			if want == nil {
				want = c.settings
			}
			if !reflect.DeepEqual(c2.Settings, want) {
				t.Errorf("settings %v, want %v", c2.Settings, want)
			}
			if !reflect.DeepEqual(c.settings, top) || !reflect.DeepEqual(control, inner) {
				t.Error("the original maps were changed")
			}
			if _, err := localapi.SocketPathFromConfig(c2); err != nil && c.want != nil {
				t.Error(err)
			}
		})
	}
}

func TestConfiguredSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	for _, c := range []struct{ content, socket, err string }{
		{"a: 1", defaultSocketPath, ""},
		{"", defaultSocketPath, ""},
		{"local_api: {control: {socket: " + path + "}}", path, ""},
		{"local_api: {control: {enabled: false}}", "", "the control socket is disabled in " + path + " by local_api.control.enabled"},
		{"local_api: {control: {socket: relative}}", "", "local_api.control.socket"},
		{"a: [", "", path + ": yaml: "},
	} {
		if err := os.WriteFile(path, []byte(c.content), 0o600); err != nil {
			t.Fatal(err)
		}
		socket, err := configuredSocket(path)
		if socket != c.socket || (err == nil) != (c.err == "") || err != nil && !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: socket %q, error %v", c.content, socket, err)
		}
	}
}
