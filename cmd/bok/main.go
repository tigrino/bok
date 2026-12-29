// Command bok runs a Nebula node whose packets look like random data.
package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime/debug"
	"strings"
	"unicode"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/localapi"
	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/udp"
	"github.com/slackhq/nebula/util"
	"github.com/tigrino/bok/internal/codec"
	bokconfig "github.com/tigrino/bok/internal/config"
	"github.com/tigrino/bok/internal/transport"
)

// version is set by the makefile.
var version = "unknown"

const usage = `Usage:
  bok [-config PATH] [-test]     run a node, or only check the configuration
  bok keygen                     print a new network key
  bok ctl [-config PATH] [-socket PATH] COMMAND [ARGUMENTS]
                                 control a running node, "bok ctl help" lists the commands
  bok -version                   print the versions of Bok and Nebula
  bok -help                      print this text

Flags:
  -config PATH   configuration file, or directory with .yml and .yaml files
                 (default ` + defaultConfigName + `)
  -test          check the configuration, print it and exit
`

func main() {
	os.Exit(run(os.Args[1:]))
}

// All output except that of keygen goes through these two.
var (
	stdout io.Writer = safeWriter{os.Stdout}
	stderr io.Writer = safeWriter{os.Stderr}
)

// safeWriter hides keys that somebody put into the wrong place of the configuration,
// because Nebula and the YAML decoder can quote it in their messages. It also replaces
// control characters, with which a compromised node could attack the terminal of the
// administrator who runs "bok ctl". It expects whole lines or messages in each call.
type safeWriter struct{ w io.Writer }

func (s safeWriter) Write(p []byte) (int, error) {
	printable := bytes.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return unicode.ReplacementChar
		}
		return r // the replacement character also for bytes that are not UTF-8
	}, p)
	if _, err := s.w.Write(bokconfig.HideKeys(printable)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func run(args []string) int {
	fs := flag.NewFlagSet("bok", flag.ContinueOnError)
	// Errors are printed by usageError, help by the case for ErrHelp.
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "", "")
	test := fs.Bool("test", false, "")
	printVersion := fs.Bool("version", false, "")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usage)
		return 0
	} else if err != nil {
		return usageError("%s", err)
	}

	if *printVersion {
		fmt.Fprintln(stdout, "bok "+fullVersion())
		return 0
	}
	// Ignoring an unknown word would start a node, for example after "bok clt".
	switch fs.Arg(0) {
	case "ctl":
		return ctl(*configPath, fs.Args()[1:])
	case "keygen":
		if len(args) > 1 {
			return usageError("keygen accepts no arguments")
		}
		return keygen()
	}
	if fs.NArg() > 0 {
		return usageError("unknown command %q", fs.Arg(0))
	}
	return node(*configPath, *test)
}

// fail reports an error on stderr and returns the exit code for it.
func fail(err error) int {
	fmt.Fprintf(stderr, "bok: %s\n", err)
	return 1
}

func usageError(format string, args ...any) int {
	code := fail(fmt.Errorf(format, args...))
	fmt.Fprintln(stderr, `Run "bok -help" for the usage.`)
	return code
}

func keygen() int {
	var secret [codec.KeyLen]byte
	rand.Read(secret[:]) // never returns an error
	if _, err := fmt.Fprintln(os.Stdout, codec.EncodeKey(secret)); err != nil {
		return fail(err)
	}
	return 0
}

func fullVersion() string {
	nebulaVersion := "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == "github.com/slackhq/nebula" {
				nebulaVersion = strings.TrimPrefix(dep.Version, "v")
			}
		}
	}
	return fmt.Sprintf("%s (nebula %s)", version, nebulaVersion)
}

// node runs a node until it is stopped and returns the exit code.
func node(path string, test bool) int {
	if path == "" {
		var err error
		if path, err = defaultConfigPath(); err != nil {
			return fail(err)
		}
	}
	if err := bokconfig.CheckPath(path); err != nil {
		return fail(err)
	}
	l := logging.NewLogger(stdout)
	c := config.NewC(l)
	if err := c.Load(path); err != nil {
		return fail(err)
	}
	if err := logging.ApplyConfig(l, c); err != nil {
		return fail(err)
	}
	// Before nebula.Main, which prints the configuration in test mode.
	settings, err := bokconfig.Load(path, listenPort(c))
	if err != nil {
		return fail(err)
	}
	if !validStatsPath(c) {
		return fail(errors.New("stats.path: not a valid path"))
	}
	setDefaultSocket(c)

	t := transport.New(settings, transport.Deps{
		Log:     l,
		Metrics: metrics.DefaultRegistry,
		Clock:   transport.SystemClock(),
		Random:  transport.SystemRandom(),
	})
	udp.WrapListener = t.Wrap

	c.RegisterReloadCallback(func(c *config.C, r *config.Reload) {
		if err := logging.ApplyConfig(l, c); err != nil {
			l.Error("Failed to reconfigure logger on reload", "error", err)
			r.Failed()
		}
	})
	bokLog := l.With("subsystem", "bok")
	previous := statsPath(c)
	c.RegisterReloadCallback(func(c *config.C, r *config.Reload) {
		previous = keepStatsPath(bokLog, previous, c, r)
		reload(bokLog, path, t, c, r)
	})
	logWarnings(bokLog, c, settings)
	logSettings(bokLog, "Disguise is active", c, t)

	ctrl, err := nebula.Main(c, test, fullVersion(), l, nil)
	if err != nil {
		util.LogWithContextIfNeeded("Failed to start", err, l)
		return 1
	}
	if test {
		return 0
	}
	ctrl.Commands().Register(statusCommand(t))
	if err := ctrl.Start(); err != nil {
		util.LogWithContextIfNeeded("Error while running", err, l)
		return 1
	}
	local := localapi.Wire(ctrl.Context(), l, c, ctrl.Commands(), ctrl.InfoHandler())
	go ctrl.ShutdownBlock()
	notifyReady(l)
	return finish(l, ctrl.Wait, local)
}

// finish waits for the end of the node and returns the exit code. Nebula also removes the
// sockets when it stops, but only in the background, and the process could end first.
func finish(l *slog.Logger, wait func() error, local *localapi.Endpoints) int {
	err := wait()
	local.Stop()
	if err != nil {
		l.Error("Stopped because of a fatal error", "error", err)
		return 2
	}
	l.Info("Goodbye")
	return 0
}

// reload applies the new configuration, or keeps the old settings if it is not valid.
// It runs before the callbacks of Nebula, which see the default control socket.
func reload(l *slog.Logger, path string, t *transport.Transport, c *config.C, r *config.Reload) {
	setDefaultSocket(c)
	settings, err := bokconfig.Load(path, listenPort(c))
	if err != nil {
		l.Error("The bok section cannot be used, the previous settings stay active", "error", err)
		r.Failed()
		return
	}
	t.Apply(settings)
	logSettings(l, "Disguise settings reloaded", c, t)
	logWarnings(l, c, settings)
}

// listenPort returns the port that Nebula opens. Nebula cuts off the upper bits.
func listenPort(c *config.C) int {
	return int(uint16(c.GetInt("listen.port", 0)))
}
