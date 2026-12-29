package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"strings"

	"github.com/slackhq/nebula/commands"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/localapi"
)

const ctlUsage = `Usage: bok ctl [-config PATH] [-socket PATH] COMMAND [ARGUMENTS]

Controls a node that is running on this computer. Run it as the user of the node, as
root, or as a member of the group in ` + localapi.CtlGroupKey + `.
"bok ctl help" lists the commands of the node, "bok ctl COMMAND -h" explains one.

Flags, before or after the command:
  -config PATH   configuration of the node, which names its control socket
                 (default ` + defaultConfigName + `)
  -socket PATH   control socket, instead of the one from the configuration
`

// ctl sends a command to a running node. configPath is the value of a -config in front
// of the word ctl, which another one behind it replaces.
func ctl(configPath string, args []string) int {
	fs := flag.NewFlagSet("bok ctl", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&configPath, commands.FlagConfig, configPath, "")
	socket := fs.String(commands.FlagSocket, "", "")
	line, err := splitLine(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, ctlUsage)
		return 0
	}
	if err != nil {
		code := fail(err)
		fmt.Fprintln(stderr, `Run "bok ctl -h" for the usage.`)
		return code
	}
	if len(line) == 0 {
		line = []string{string(commands.Help)}
	}

	if *socket == "" {
		if *socket, err = configuredSocket(configPath); err != nil {
			return fail(err)
		}
	}
	client := &localapi.Client{Path: *socket}
	out, err := client.InvokeLine(line, "bok ctl", stdout)
	if out != "" {
		fmt.Fprintln(stdout, strings.TrimSuffix(out, "\n"))
	}
	if err == nil {
		return 0
	}
	var refused *localapi.DaemonError
	switch {
	case out != "":
		// The output is the refusal in JSON.
	case errors.As(err, &refused):
		fmt.Fprintln(stderr, strings.TrimSuffix(refused.Msg, "\n"))
	default:
		return fail(err)
	}
	return 1
}

// splitLine parses the flags of "bok ctl" and returns the command line for the node.
// Behind the command, only flags defined in fs are taken out. No command of a node can
// have flags with these names. A "--" behind the command ends this and is passed on.
func splitLine(fs *flag.FlagSet, args []string) ([]string, error) {
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	rest := fs.Args()
	var line []string
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		if arg == "--" {
			return append(line, rest[i:]...), nil
		}
		own, hasValue := commands.LookupArg(fs, arg)
		if own == nil || !strings.HasPrefix(arg, "-") {
			line = append(line, arg)
			continue
		}
		words := rest[i : i+1]
		if !hasValue && i+1 < len(rest) {
			words = rest[i : i+2]
			i++
		}
		if err := fs.Parse(words); err != nil {
			return nil, err
		}
	}
	return line, nil
}

// configuredSocket returns the control socket that a node with this configuration uses.
func configuredSocket(path string) (string, error) {
	if path != "" {
		return socketFrom(path, true)
	}
	path, err := defaultConfigPath()
	if err != nil {
		return defaultSocketPath, nil
	}
	return socketFrom(path, false)
}

// socketFrom reads the control socket from a configuration. named is true if the user
// asked for this one.
func socketFrom(path string, named bool) (string, error) {
	// Loading writes log lines that belong to the node and not into the output of ctl.
	c := config.NewC(slog.New(slog.DiscardHandler))
	if err := c.Load(path); err != nil {
		// Members of the socket's group may not be allowed to read the configuration.
		if !named {
			return defaultSocketPath, nil
		}
		return "", err
	}
	if !localapi.ControlEnabled(c) {
		return "", fmt.Errorf("the control socket is disabled in %s by %s", path, localapi.CtlEnabledKey)
	}
	setDefaultSocket(c)
	return localapi.SocketPathFromConfig(c)
}

// setDefaultSocket replaces Nebula's default, so that "bok ctl" cannot reach a Nebula on
// the same computer. Nebula replaces the settings in every reload, so it has to be
// repeated there. The maps are copied, because other goroutines may be reading them.
func setDefaultSocket(c *config.C) {
	if c.GetString(localapi.CtlSocketKey, "") != "" {
		return
	}
	extend := func(m map[string]any, key string, value any) map[string]any {
		copied := maps.Clone(m)
		if copied == nil {
			copied = make(map[string]any)
		}
		copied[key] = value
		return copied
	}
	control := extend(c.GetMap("local_api.control", nil), "socket", defaultSocketPath)
	localAPI := extend(c.GetMap("local_api", nil), "control", control)
	c.Settings = extend(c.Settings, "local_api", localAPI)
}
