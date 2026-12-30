// Package node starts, reloads and stops a node. The program bok and the library use it.
package node

import (
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sync/atomic"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/udp"
	"github.com/tigrino/bok/internal/names"
	"github.com/tigrino/bok/internal/transport"
)

// Options describe a node. Only Device, Prepare and LoadNames may be nil.
type Options struct {
	Config  *config.C // loaded, belongs to the node from now on
	Log     *slog.Logger
	Metrics metrics.Registry      // for the counters of Bok
	Version string                // result of the function Version
	Device  overlay.DeviceFactory // nil means the device of the platform

	// Load returns the settings of Bok for the configuration. It is called by New and in
	// every reload.
	Load func(c *config.C) (*transport.Settings, error)

	// Prepare changes the configuration before Nebula sees it. It is called by New, and in
	// every reload before everything else. It must not change maps in place, because other
	// goroutines may be reading them, see SetOption.
	Prepare func(c *config.C)

	// LoadNames returns the settings of the section bok_names. It is called after Load. nil means
	// that the node does not hand out names, also if it is a lighthouse.
	LoadNames func(c *config.C) (*names.Settings, error)
	// StateDir is the directory in which a lighthouse stores the certificates of all nodes. If
	// it is empty, they are only in memory.
	StateDir string
}

// Node is a node of the VPN. Its methods must not be called concurrently, except for
// Status after New has returned.
type Node struct {
	options   Options
	log       *slog.Logger // for the messages of Bok
	transport *transport.Transport
	control   *nebula.Control
	accepted  map[string]any // the last configuration without refused values

	names    atomic.Pointer[names.Settings] // nil without LoadNames
	networks []netip.Prefix                 // of the certificate, set by Create
	service  *nameService                   // nil unless the node is a lighthouse
}

// New checks the configuration and prepares a node. It opens nothing.
func New(o Options) (*Node, error) {
	c := o.Config
	if err := logging.ApplyConfig(o.Log, c); err != nil {
		return nil, err
	}
	settings, err := o.Load(c)
	if err != nil {
		return nil, err
	}
	n := &Node{options: o}
	if err := n.loadNames(c); err != nil {
		return nil, err
	}
	if err := CheckValues(c); err != nil {
		return nil, err
	}
	if o.Prepare != nil {
		o.Prepare(c)
	}
	n.log = o.Log.With("subsystem", "bok")
	n.transport = transport.New(settings, transport.Deps{
		Log:     o.Log,
		Metrics: o.Metrics,
		Clock:   transport.SystemClock(),
		Random:  transport.SystemRandom(),
	})
	n.accepted = c.Settings
	// Nebula registers its callbacks later, so they see the result of this one.
	c.RegisterReloadCallback(n.reload)
	n.logWarnings(settings)
	n.logNamesWarnings()
	n.logSettings("Disguise is active")
	return n, nil
}

// Create lets Nebula create the node, or only check the configuration if test is true. It
// uses a global variable of Nebula, so only one call may run at a time in a process.
func (n *Node) Create(test bool) error {
	// Nebula closes the device and the sockets if it returns an error, but not if it panics.
	var opened []io.Closer
	returned := false
	defer func() {
		udp.WrapListener = nil
		if !returned {
			for _, o := range slices.Backward(opened) {
				o.Close()
			}
		}
	}()
	udp.WrapListener = func(u udp.Conn) udp.Conn {
		opened = append(opened, u)
		return n.transport.Wrap(u)
	}
	newDevice := n.options.Device
	if newDevice == nil {
		newDevice = overlay.NewDeviceFromConfig
	}
	device := func(c *config.C, l *slog.Logger, networks []netip.Prefix, routines int) (overlay.Device, error) {
		n.networks = slices.Clone(networks)
		d, err := newDevice(c, l, networks, routines)
		if err == nil {
			opened = append(opened, d)
		}
		return d, err
	}

	control, err := nebula.Main(n.options.Config, test, n.options.Version, n.options.Log, device)
	returned = true
	if err != nil || test {
		return err
	}
	control.Commands().Register(n.statusCommand())
	n.control = control
	if n.options.LoadNames != nil {
		control.Commands().Register(n.namesCommand())
		if n.options.Config.GetBool("lighthouse.am_lighthouse", false) {
			n.service = n.newNameService()
			control.SetBokHandler(n.service.handle)
			// Behind the callbacks of Nebula, so that it sees the new CAs and block list.
			n.options.Config.RegisterReloadCallback(func(*config.C, *config.Reload) { n.service.guard(n.service.update) })
		}
	}
	return nil
}

// Start starts the node after Create. If it panics, Control().Stop() closes everything.
func (n *Node) Start() error {
	if n.service == nil {
		return n.control.Start()
	}
	// The list is there before the first request.
	works := n.service.guard(func() {
		n.service.load()
		n.service.update()
	})
	if err := n.control.Start(); err != nil {
		return err
	}
	if works {
		go n.service.run(n.control.Context())
	}
	return nil
}

// Control returns nil before Create and after a test.
func (n *Node) Control() *nebula.Control {
	return n.control
}

// reload applies a new configuration. A part that cannot be used keeps its old state.
func (n *Node) reload(c *config.C, r *config.Reload) {
	if n.options.Prepare != nil {
		n.options.Prepare(c)
	}
	if err := logging.ApplyConfig(n.options.Log, c); err != nil {
		n.options.Log.Error("Failed to reconfigure logger on reload", "error", err)
		r.Failed()
	}
	if !n.keepValues(c) {
		r.Failed()
	}
	n.accepted = c.Settings

	if settings, err := n.options.Load(c); err != nil {
		n.log.Error("The bok section cannot be used, the previous settings stay active", "error", err)
		r.Failed()
	} else {
		n.transport.Apply(settings)
		n.logSettings("Disguise settings reloaded")
		n.logWarnings(settings)
	}
	if err := n.loadNames(c); err != nil {
		n.log.Error("The bok_names section cannot be used, the previous settings stay active", "error", err)
		r.Failed()
	} else {
		n.logNamesWarnings()
	}
}
