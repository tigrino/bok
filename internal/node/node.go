// Package node starts, reloads and stops a node. The program bok and the library use it.
package node

import (
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/udp"
	bokconfig "github.com/tigrino/bok/internal/config"
	"github.com/tigrino/bok/internal/names"
	"github.com/tigrino/bok/internal/transport"
)

// Options describe a node. Only the first four and Load are needed.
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

	// Fetch makes the node a phone, which gets the lists of names from the lighthouses. It needs
	// LoadNames.
	Fetch bool
	// Lists are those that the phone has stored. May be nil.
	Lists names.Lists
	// Search returns the search domains of the phone without the zone. It is called after
	// LoadNames. May be nil.
	Search func() []string
	// OnLists is called when there is a new list. It must not block. May be nil.
	OnLists func()

	// LoadUpdates returns the settings of the section bok_updates. It is called after LoadNames. nil
	// means that the node hands out no updates, also if it is a lighthouse.
	LoadUpdates func(c *config.C) (*bokconfig.Updates, error)
	// Updates makes the node ask its lighthouses for updates of its settings. nil unless it is a phone.
	Updates *UpdateOptions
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
	fetcher  *nameFetcher                   // nil unless the node is a phone, set by Start
	broken   sync.Once                      // reports a message that could not be handled

	updates       atomic.Pointer[bokconfig.Updates] // nil without LoadUpdates
	updateService *updateService                    // nil unless the node is a lighthouse
	updater       *updater                          // nil without Options.Updates, set by Start
	renewer       *renewer                          // set by Create
	watcher       *networkWatcher                   // the same, nil if the node does not watch the network itself

	maxDatagram  atomic.Int64
	watchNetwork bool // as New has read it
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
	if err := n.loadUpdates(c); err != nil {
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
	n.maxDatagram.Store(int64(settings.MaxDatagram))
	n.watchNetwork = settings.WatchNetwork
	// Nebula registers its callbacks later, so they see the result of this one.
	c.RegisterReloadCallback(n.reload)
	n.logWarnings(settings)
	n.logNamesWarnings()
	n.logUpdatesWarnings(c)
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
	n.renewer = newRenewer(n.log, control, n.transport)
	if n.watcher = n.newNetworkWatcher(control); n.watcher != nil {
		n.watcher.set(n.watchNetwork)
	}
	if n.options.LoadNames != nil {
		control.Commands().Register(n.namesCommand())
		if n.options.Config.GetBool("lighthouse.am_lighthouse", false) {
			n.service = n.newNameService()
		}
		// Behind the callbacks of Nebula, so that it sees the new CAs and block list.
		n.options.Config.RegisterReloadCallback(n.reloadNames)
	}
	if n.options.LoadUpdates != nil {
		control.Commands().Register(n.updatesCommand())
		if n.options.Config.GetBool("lighthouse.am_lighthouse", false) {
			n.updateService = n.newUpdateService()
		}
		n.options.Config.RegisterReloadCallback(n.reloadUpdates)
	}
	return nil
}

// reloadNames makes the lists and tables again at the end of a reload.
func (n *Node) reloadNames(c *config.C, _ *config.Reload) {
	if n.service != nil {
		n.service.guard(n.service.update)
	}
	if n.fetcher != nil {
		n.fetcher.configure(AskedLighthouses(c, n.networks))
	}
}

// reloadUpdates reads the packages again at the end of a reload. A file that cannot be used makes the
// reload fail, so that the administrator notices it. Everything else of the reload stays in force.
func (n *Node) reloadUpdates(c *config.C, r *config.Reload) {
	if n.updateService != nil && !n.updateService.load(n.updates.Load().Directory) {
		r.Failed()
	}
	if n.updater != nil {
		n.updater.configure(AskedLighthouses(c, n.networks))
	}
}

// handle gets the messages of Bok from other nodes. It runs in the goroutine that reads the
// socket. The services and what a phone fetches do not depend on each other.
func (n *Node) handle(peer *cert.CachedCertificate, from []netip.Addr, message []byte) (reply []byte) {
	if _, ok := names.ReadQuestion(message); ok || names.IsUpdateAnswer(message) {
		return n.handleUpdate(peer, from, message)
	}
	return n.handleNames(from, message)
}

func (n *Node) handleUpdate(peer *cert.CachedCertificate, from []netip.Addr, message []byte) (reply []byte) {
	defer func() {
		if p := recover(); p != nil {
			reply = nil
			n.broken.Do(func() { n.log.Error("A message about updates cannot be handled", "error", fmt.Sprint(p)) })
		}
	}()
	if names.IsUpdateAnswer(message) {
		if n.updater != nil {
			n.updater.handle(from, message)
		}
		return nil
	}
	if n.updateService == nil {
		return nil
	}
	return n.updateService.answer(peer, message)
}

func (n *Node) handleNames(from []netip.Addr, message []byte) (reply []byte) {
	defer func() {
		if p := recover(); p != nil {
			reply = nil
			n.broken.Do(func() { n.log.Error("A message about names cannot be handled", "error", fmt.Sprint(p)) })
		}
	}()
	if names.IsReply(message) {
		if n.fetcher != nil {
			n.fetcher.handle(from, message)
		}
		return nil
	}
	if n.service == nil {
		return nil
	}
	return n.service.answer(message)
}

// Start starts the node after Create. If it panics, Control().Stop() closes everything.
func (n *Node) Start() error {
	// Lists and tables are there before the first request and the first lookup.
	collects := n.service != nil && n.service.guard(func() {
		n.service.load()
		n.service.update()
	})
	if n.updateService != nil {
		n.updateService.load(n.updates.Load().Directory)
	}
	if n.options.Updates != nil {
		n.updater = n.newUpdater()
		n.updater.configure(AskedLighthouses(n.options.Config, n.networks))
	}
	if n.options.Fetch {
		n.startFetching()
	}
	if n.service != nil || n.fetcher != nil || n.updateService != nil || n.updater != nil {
		n.control.SetBokHandler(n.handle)
	}
	if err := n.control.Start(); err != nil {
		return err
	}
	if collects {
		go n.service.run(n.control.Context())
	} else if n.service != nil {
		close(n.service.ended)
	}
	if n.fetcher != nil {
		go n.fetcher.run(n.control.Context())
	}
	if n.updater != nil {
		go n.updater.run(n.control.Context())
	}
	if n.watcher != nil {
		n.watcher.start(n.control.Context())
	}
	return nil
}

// storeTime is how long the end of a node may wait for the storage.
const storeTime = 5 * time.Second

// Finish waits until the names are stored that a lighthouse has collected last. It is to be called
// after the end of a node that Start has started.
func (n *Node) Finish() {
	if n.service == nil {
		return
	}
	select {
	case <-n.service.ended:
	case <-time.After(storeTime):
	}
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
		n.maxDatagram.Store(int64(settings.MaxDatagram))
		if n.watcher != nil {
			n.watcher.set(settings.WatchNetwork)
		}
		n.logSettings("Disguise settings reloaded")
		n.logWarnings(settings)
	}
	if err := n.loadNames(c); err != nil {
		n.log.Error("The bok_names section cannot be used, the previous settings stay active", "error", err)
		r.Failed()
	} else {
		n.logNamesWarnings()
	}
	if err := n.loadUpdates(c); err != nil {
		n.log.Error("The bok_updates section cannot be used, the previous settings stay active", "error", err)
		r.Failed()
	} else {
		n.logUpdatesWarnings(c)
	}
}
