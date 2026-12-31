//go:build linux

package libbok

// Reload replaces the configuration of the running node. The result is empty on success. A
// refused configuration changes nothing.
func (l *Library) Reload(config, keys, pki string) (result string) {
	defer catch(func(text string) { result = text })
	const notRunning = "no node is running"
	r := l.running()
	if r == nil {
		return notRunning
	}
	r.reloading.Lock()
	defer r.reloading.Unlock()
	if l.running() != r {
		return notRunning
	}

	n, err := check(arguments{config, keys, pki})
	if err == nil {
		err = n.test(false)
	}
	var identity identityOfRun
	if err == nil {
		identity, err = identityOf(n)
	}
	if err != nil {
		text := clean(describe(err))
		r.logger.Error("The new configuration was refused, the previous one stays active", "error", text)
		return text
	}

	// Nebula offers no way to pass settings. Its loader gets an empty configuration, and
	// the first callback replaces it by the checked settings before anybody else sees it.
	r.next = n
	applied := r.config.ReloadConfigString("{}")
	applied.Log(r.logger)
	r.logWarnings()
	changed := !n.device.equal(r.device)
	// Lookups follow the tun device, which the app only replaces with the next start.
	if r.hosts != nil && !r.hosts.started.sameDevice(n.names.result()) {
		changed = true
	}

	l.mu.Lock()
	r.restart = applied.RestartRequired
	r.changed = changed
	r.lighthouses = n.lighthouses
	r.names = n.names
	r.identity = identity
	l.mu.Unlock()
	if r.updates != nil {
		r.updates.apply(r.node, func() { r.updates.fetch = n.updates.Fetch })
	}
	if applied.Failed || applied.Err != nil {
		return "the configuration was only partly applied, see the log"
	}
	return ""
}
