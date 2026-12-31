//go:build linux

package libbok

import (
	"errors"
	"slices"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/overlay"

	"github.com/tigrino/bok/internal/node"
	"github.com/tigrino/bok/internal/transport"
)

// Start starts a node and returns an empty text when it runs. tunFD belongs to the library
// from the call on, also after an error. logFD is duplicated, a negative number means no log.
func (l *Library) Start(config, keys, pki string, tunFD, logFD int) string {
	return l.start(arguments{config, keys, pki}, nil, tunFD, logFD, -1)
}

// StartNames starts a node like Start, which also fetches the names of hosts. stored is the text
// from the last result of Names for this network. namesFD is one end of a pair of sockets, over
// which the app gets the DNS queries that the library cannot answer. It belongs to the library
// from the call on. -1 means that the node answers no lookups.
func (l *Library) StartNames(config, keys, pki, stored string, tunFD, logFD, namesFD int) string {
	return l.start(arguments{config, keys, pki}, &nameRun{stored: stored}, tunFD, logFD, namesFD)
}

func (l *Library) start(a arguments, hosts *nameRun, tunFD, logFD, namesFD int) (result string) {
	defer catch(func(text string) { result = text })
	tun := takeDescriptor(tunFD)
	app := takeNames(namesFD, tun)
	defer app.close() // does nothing once the resolver has it
	r := l.begin(hosts)
	if r == nil {
		tun.close()
		return "a node is already running"
	}
	if err := l.launch(r, a, tun, app, logFD); err != nil {
		l.finish(r, "")
		return clean(describe(err))
	}

	l.mu.Lock()
	abandoned := r.abandoned
	r.state = running
	if abandoned {
		r.state = stopping
	}
	l.mu.Unlock()
	go l.watch(r)
	if abandoned {
		l.shut(r)
		<-r.done
		return "stopped during the start"
	}
	return ""
}

// launch does everything between the states starting and running. After an error, also
// after a panic, only the log is still open.
func (l *Library) launch(r *run, a arguments, tun, app *descriptor, logFD int) (err error) {
	defer func() {
		if err != nil {
			r.logger.Error("Failed to start", "error", clean(describe(err)))
		}
	}()
	defer catch(func(text string) {
		// The node has closed what was open if it did not get as far as this.
		if r.control != nil {
			stopBroken(r)
		}
		err = errors.New(text)
	})
	defer tun.close() // does nothing once Nebula has it

	logErr := l.openLog(r, logFD)
	if tun.err != nil {
		return tun.err
	}
	if logErr != nil {
		return logErr
	}
	if app.err != nil {
		return app.err
	}
	n, err := check(a)
	if err != nil {
		return err
	}
	clearNebulaMetrics()

	identity, err := identityOf(n)
	if err != nil {
		return err
	}
	r.next, r.device = n, n.device
	r.config = config.NewC(r.logger)
	r.config.Settings = n.settings
	newDevice := l.newDevice
	if newDevice == nil {
		newDevice = overlay.NewFdDeviceFromConfig
	}
	options := node.Options{
		Config:  r.config,
		Log:     r.logger,
		Metrics: metrics.NewRegistry(), // so that the counters begin at 0
		Version: node.Version(l.BokVersion),
		Device:  tun.factory(newDevice),
		Load:    func(*config.C) (*transport.Settings, error) { return r.next.bok, nil },
		Prepare: func(c *config.C) { c.Settings = r.next.settings },
	}
	if r.hosts != nil {
		if err := r.hosts.prepare(r, &options, app); err != nil {
			return err
		}
		options.Updates = r.updates.options(l, r)
	}
	if r.node, err = node.New(options); err != nil {
		return err
	}
	r.logWarnings()
	if err := r.node.Create(false); err != nil {
		return err
	}
	r.control = r.node.Control()

	l.mu.Lock()
	r.lighthouses = n.lighthouses
	r.names = n.names
	r.identity = identity
	l.mu.Unlock()
	if r.updates != nil {
		r.updates.apply(r.node, func() { r.updates.fetch = n.updates.Fetch })
	}
	return r.node.Start()
}

// openLog leaves the logger without output if there is no log.
func (l *Library) openLog(r *run, fd int) error {
	if fd < 0 {
		return nil
	}
	w, err := openLog(fd)
	if err != nil {
		return err
	}
	r.log, r.logger = w, logging.NewLogger(w)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.log = w
	return nil
}

// logWarnings logs the warnings of the library. Those of the program come from node.
func (r *run) logWarnings() {
	warnings := r.next.warnings
	if r.hosts != nil {
		warnings = slices.Concat(warnings, r.next.names.warnings(r.next.device))
	}
	for _, w := range warnings {
		r.logger.Warn(w, "subsystem", "bok")
	}
}

// stopBroken closes a node whose start has panicked.
func stopBroken(r *run) {
	defer catch(func(string) { closeDevice(r.control) })
	r.control.Stop()
}
