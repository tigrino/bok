// Command bok runs a Nebula node whose packets look like random data.
package main

import (
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/localapi"
	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/util"
	"github.com/tigrino/bok/internal/codec"
	bokconfig "github.com/tigrino/bok/internal/config"
	"github.com/tigrino/bok/internal/names"
	"github.com/tigrino/bok/internal/node"
	"github.com/tigrino/bok/internal/transport"
)

// version is set by the makefile.
var version = "unknown"

const usage = `Usage:
  bok [-config PATH] [-test]     run a node, or only check the configuration
  bok keygen                     print a new network key
  bok ctl [-config PATH] [-socket PATH] COMMAND [ARGUMENTS]
                                 control a running node, "bok ctl help" lists the commands
  bok enroll [FLAGS] REQUEST     answer the request of a phone, "bok enroll -h" lists the flags
  bok network-code FILE          print the code that a phone asks for when it joins the
                                 network, FILE contains the CA certificate
  bok invite [FLAGS] NAME        invite a phone with QR codes, "bok invite -h" lists the flags
  bok update [FLAGS]             make an update for a phone, "bok update -h" lists the flags
  bok -version                   print the versions of Bok and Nebula
  bok -help                      print this text

Flags:
  -config PATH   configuration file, or directory with .yml and .yaml files
                 (default ` + defaultConfigName + `)
  -test          check the configuration, print it and exit
`

// exitUsage is for a wrong call of "bok update". Other commands use 1.
const exitUsage = 2

func main() {
	os.Exit(run(os.Args[1:]))
}

// All output except that of keygen goes through these two.
var (
	stdout io.Writer = safeWriter{os.Stdout}
	stderr io.Writer = safeWriter{os.Stderr}
)

// safeWriter hides secrets, because Nebula and the YAML decoder can quote the configuration
// in their messages, and makes text from a node safe for the terminal. It expects whole
// lines or messages in each call.
type safeWriter struct{ w io.Writer }

func (s safeWriter) Write(p []byte) (int, error) {
	if _, err := s.w.Write(bokconfig.Clean(p)); err != nil {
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
		fmt.Fprintln(stdout, "bok "+node.Version(version))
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
	case "enroll":
		if args[0] != "enroll" {
			return usageError("the flags of enroll must stand behind it")
		}
		return enrollPhone(fs.Args()[1:])
	case "update":
		if args[0] != "update" {
			usageError("the flags of update must stand behind it")
			return exitUsage
		}
		return updatePhone(fs.Args()[1:])
	case "invite":
		if args[0] != "invite" {
			return usageError("the flags of invite must stand behind it")
		}
		return invitePhone(fs.Args()[1:])
	case "network-code":
		if len(args) != 2 || args[0] != "network-code" || strings.HasPrefix(args[1], "-") {
			return usageError("network-code needs the file with the CA certificate as its only argument")
		}
		return networkCode(args[1])
	}
	if fs.NArg() > 0 {
		return usageError("unknown command %q", fs.Arg(0))
	}
	return runNode(*configPath, *test)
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

// runNode runs a node until it is stopped and returns the exit code.
func runNode(path string, test bool) int {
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
	prepare(c) // before anything can quote a value in an error
	n, err := node.New(node.Options{
		Config:  c,
		Log:     l,
		Metrics: metrics.DefaultRegistry,
		Version: node.Version(version),
		Load: func(c *config.C) (*transport.Settings, error) {
			return bokconfig.Load(path, node.ListenPort(c))
		},
		Prepare: prepare,
		LoadNames: func(*config.C) (*names.Settings, error) {
			return bokconfig.LoadNames(path)
		},
		LoadUpdates: func(*config.C) (*bokconfig.Updates, error) {
			return bokconfig.LoadUpdates(path)
		},
		StateDir: stateDirectory(),
	})
	if err != nil {
		return fail(err)
	}

	if err := n.Create(test); err != nil {
		util.LogWithContextIfNeeded("Failed to start", err, l)
		return 1
	}
	if test {
		return 0
	}
	if err := n.Start(); err != nil {
		util.LogWithContextIfNeeded("Error while running", err, l)
		return 1
	}
	control := n.Control()
	// Before anything exists that has to be removed at the end, and before systemd is told
	// that the node is running. Control.ShutdownBlock would register them in the
	// background, and a signal before that would end the process at once.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	local := localapi.Wire(control.Context(), l, c, control.Commands(), control.InfoHandler())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		stopOn(signals, l, control.Stop)
		awaitStopped(control.State)
	}()
	notifyReady(l)
	return finish(l, func() error { return awaitEnd(control.Wait, stopped) }, local, n.Finish)
}

// prepare changes the configuration as it comes from the files, after each time that Nebula
// has read them.
func prepare(c *config.C) {
	c.Settings = bokconfig.HideSecrets(c.Settings)
	setDefaultSocket(c)
}

// stateDirectory returns the directory that systemd has created for the service, or "". The
// variable can contain several, separated by colons.
func stateDirectory() string {
	first, _, _ := strings.Cut(os.Getenv("STATE_DIRECTORY"), ":")
	if !filepath.IsAbs(first) {
		return ""
	}
	return first
}

// stopOn does the same as Control.ShutdownBlock of Nebula, but with signals that the caller
// has registered.
func stopOn(signals <-chan os.Signal, l *slog.Logger, stop func()) {
	l.Info("Caught signal, shutting down", "signal", (<-signals).String())
	stop()
}

// awaitStopped waits until Nebula has released everything. Stop returns at once if Nebula was
// already stopping because of an error, and the program would end too early and without it.
func awaitStopped(state func() nebula.RunState) {
	for state() != nebula.StateStopped {
		time.Sleep(20 * time.Millisecond)
	}
}

// awaitEnd returns the result of wait, but does not wait forever after stopped is closed.
// Nebula has released everything then. With tun.disabled, a reader that begins only after
// Nebula has closed the device never ends, and with it wait.
func awaitEnd(wait func() error, stopped <-chan struct{}) error {
	result := make(chan error, 1)
	go func() { result <- wait() }()
	select {
	case err := <-result:
		return err
	case <-stopped:
	}
	select {
	case err := <-result:
		return err
	case <-time.After(time.Second):
		return nil
	}
}

// finish waits for the end of the node and returns the exit code. Nebula also removes the
// sockets when it stops, but only in the background, and the process could end first.
// names stores what a lighthouse has collected last.
func finish(l *slog.Logger, wait func() error, local *localapi.Endpoints, names func()) int {
	err := wait()
	local.Stop()
	names()
	if err != nil {
		l.Error("Stopped because of a fatal error", "error", err)
		return 2
	}
	l.Info("Goodbye")
	return 0
}
