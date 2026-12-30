"""Changes to a running node: what is applied, what is refused, and that it keeps running."""
import json
import os
import signal
import time
import urllib.request

import wire
from harness import test
from lab import Lab, gap
from library import put
from test_config import BAD_STATS_PATHS, awkward_key, hidden, in_every_option, misplaced
from test_inject import Target, data, unknown_tunnel
from values import CADENCE, ROUTINES, ROWS, SHARED_ROWS, conntrack


def yaml_head(config):
    """Block style on the top level, so that a section in YAML can follow."""
    return "".join(f"{k}: {json.dumps(v)}\n" for k, v in config.items())


def unchanged(x, what):
    """The old key and the old settings are in force."""
    x.expect(f"{what}: the old key works", [x.seal(), x.key.mask(data())], opened=1, unmasked=1)
    x.t.equal([k["fingerprint"] for k in x.node.status()["keys"]], [x.key.fingerprint], f"{what}: loaded keys")


@test(secs=20)
def refused(t):
    """A broken section or key file is a failed reload, and the old settings stay"""
    x = Target(t)
    n, good = x.node, json.dumps(x.node.config)
    other = t.add_key(wire.Key())

    def attempt(what, config=None, keys=None, mode=0o640, remove=False):
        t.write("L.yml", config if config is not None else good)
        t.write("L.keys", keys if keys is not None else x.key.text + "\n", mode)
        if remove:
            os.unlink(n.key_path)
        for way in ("ctl", "SIGHUP"):
            since = len(n.log())
            if way == "ctl":
                r = n.ctl("reload")
                t.equal(r.returncode, 1, f"{what}: exit code of bok ctl reload")
            else:
                n.send_signal(signal.SIGHUP)
                time.sleep(0.4)
            lines = n.grep("The bok section cannot be used, the previous settings stay active", since)
            t.check(len(lines) == 1 and "level=ERROR" in lines[0] and "error=" in lines[0], f"{what}, {way}: log line {lines}")
            t.equal(n.grep("Disguise settings reloaded", since), [], f"{what}, {way}: no success is reported")
        unchanged(x, what)

    c = json.loads(good)
    bok = c.pop("bok")
    attempt("section removed", json.dumps(c))
    attempt("section empty", json.dumps({**c, "bok": None}))
    attempt("unknown option", json.dumps({**c, "bok": {**bok, "x": 1}}))
    attempt("wrong value", json.dumps({**c, "bok": {**bok, "max_datagram": 5}}))
    # Without a configured path, the control socket moves to its default (section 5.5).
    os.mkdir("/run/bok", 0o750)
    explicit, moved = n.socket, "/run/bok/ctl.sock"
    t.write("L.yml", "")
    since = len(n.log())
    n.send_signal(signal.SIGHUP)
    t.need(t.wait(lambda: os.path.exists(moved), 5, "default socket"), "the node runs on with an empty file")
    n.socket = moved
    t.check(n.grep("The bok section cannot be used", since), "empty file: log line")
    attempt("empty file", "")
    t.write("L.yml", good)
    t.equal(n.ctl("reload").returncode, 0, "the correct file again")
    n.socket = explicit
    t.wait(lambda: os.path.exists(explicit), 5, "the configured socket again")
    attempt("key file with garbage", keys=f"{other.text}\nnonsense\n")
    attempt("empty key file", keys="")
    attempt("key file open to all", keys=other.text + "\n", mode=0o644)
    attempt("key file removed", remove=True)
    # Nebula's loader refuses these before any callback runs.
    for what, text in (("YAML error", good[:-5]), ("not a mapping", "[1]")):
        t.write("L.yml", text)
        t.write("L.keys", other.text + "\n")
        t.equal(n.ctl("reload").returncode, 1, f"{what}: exit code")
        unchanged(x, what)
    t.write("L.yml", good)
    r = n.ctl("reload")
    t.equal(r.returncode, 0, "a correct reload works afterwards")
    x.expect("the new key", [x.seal(key=other), x.seal()], opened=1, foreign=1)


@test(secs=6)
def rest_applies(t):
    """With a broken section, changes to the rest of the configuration still apply"""
    x = Target(t)
    n = x.node
    n.config["logging"]["level"] = "debug"
    n.config["bok"]["padding_max"] = -1
    n.reload()
    t.check("debug" in n.ctl("log-level").out, "the new log level is active")
    unchanged(x, "after the reload")


@test(secs=8)
def settings(t):
    """public_addrs and keys change at once, state and counters stay"""
    x = Target(t, net="pub")
    n = x.node
    p = x.seal()
    x.expect("a packet", [p], opened=1)
    before = n.counters()
    n.config["bok"]["public_addrs"] = ["203.0.113.5"]
    log = n.reload()
    t.check("Disguise settings reloaded" in log and x.key.fingerprint in log and "203.0.113.5" in log, "the log shows the new settings")
    t.equal(n.counters(), before, "counters after the reload")
    x.expect("own address is not in the list", [unknown_tunnel(x)], destination=1)
    n.config["bok"]["public_addrs"] = [n.addr]
    n.reload()
    x.expect("own address is in the list", [unknown_tunnel(x)], opened=1, replies=1, held=0)
    x.expect("the replay cache was kept", [p], replayed=1)
    second = wire.Key()
    n.keys = [second, x.key]
    n.reload()
    x.expect("both keys", [x.seal(key=second), x.seal()], opened=2)
    got = x.expect("answer with the first key of the file", [unknown_tunnel(x)], opened=1, replies=1, held=0)
    t.equal(got, [], "the old key does not open the answer")
    old = n.counters()["key." + x.key.fingerprint]
    t.check(old >= 4, f"the counter of the old key was kept: {old}")
    n.keys = [second]
    n.reload()
    x.expect("the removed key", [x.seal()], foreign=1)
    n.keys = [second, x.key]
    n.reload()
    t.equal(n.counters()["key." + x.key.fingerprint], 0, "counter of a key that comes back")


@test(secs=6)
def port_change(t):
    """listen.port cannot change without a restart, entries without a port keep the old one"""
    x = Target(t)
    n = x.node
    n.config["bok"]["public_addrs"] = [n.addr]
    n.config["listen"]["port"] = 4000
    n.reload()
    x.expect("the old port", [x.seal()], opened=1)
    x.expect("the port from the file", [x.seal(dest=wire.dest_hash(n.addr, 4000))], destination=1)


@test(secs=14)
def under_traffic(t):
    """Many reloads while data flows, with four routines"""
    lab = Lab(t).configure({"routines": 4}).start()
    t.need(lab.connected(lab.A, lab.B), "the nodes reach each other")
    lab.B.serve()
    from lab import Background
    start = time.time()
    ping = lab.A.ping_background(lab.B, 9, 0.02)
    job = Background(lambda: lab.A.transfer(lab.B, 60_000_000))
    extra = wire.Key()
    for i in range(30):
        for n in (lab.A, lab.B):
            n.keys = [lab.key, extra] if i % 2 else [lab.key]
            n.reload(wait=False)
        time.sleep(0.1)
    t.equal(job.join(), "ok", "TCP transfer")
    t.check(gap(ping.join(), start, start + 8.5) < 0.6, "no pause")
    # Nebula may combine reloads that arrive while one is running.
    t.check(len(lab.B.grep("Disguise settings reloaded")) >= 10, "reloads took place")


@test(secs=5)
def warnings_repeat(t):
    """The warnings appear after each successful reload"""
    lab = Lab(t, "L").start()
    n = lab.L
    t.equal(len(n.grep("bok.public_addrs is not set on a lighthouse")), 1, "at the start")
    n.reload()
    t.equal(len(n.grep("bok.public_addrs is not set on a lighthouse")), 2, "after a reload")
    n.config["static_host_map"] = {"10.20.30.77": ["node.example.com:23817"]}
    n.reload()
    t.equal(len(n.grep("static_host_map contains host names")), 1, "a new cause")
    n.config["static_host_map"] = {}
    lab.public("L").L.reload()
    t.equal(len(n.grep("static_host_map contains host names")), 1, "host names are gone")
    t.equal(len(n.grep("bok.public_addrs is not set on a lighthouse")), 3, "no more after the cause is gone")


@test(secs=8)
def misplaced_keys(t):
    """A failed reload never shows a key, neither in the log nor in the answer to bok ctl"""
    x = Target(t)
    n, key = x.node, t.add_key(wire.Key())
    config = {k: v for k, v in n.config.items() if k != "bok"}
    good = json.dumps(n.config)
    for name, text, quoted in misplaced(key.text, f"bok:\n  key_file: {n.key_path}\n"):
        t.write("L.yml", yaml_head(config) + text)
        since = len(n.log())
        n.send_signal(signal.SIGHUP)
        t.wait(lambda: n.grep("level=ERROR", since), 5, f"{name}: the reload fails")
        r = n.ctl("reload")
        t.equal(r.returncode, 1, f"{name}: exit code of bok ctl reload")
        hidden(t, f"{name}, answer", r.out + r.err)
        hidden(t, f"{name}, log", n.log()[since:], quoted)
    unchanged(x, "after all failed reloads")
    t.write("L.yml", good)
    t.equal(n.ctl("reload").returncode, 0, "a correct reload works afterwards")


def fetch(lab, path):
    """The answer of the statistics server, or the error."""
    def get():
        try:
            return urllib.request.urlopen(f"http://127.0.0.1:9100{path}", timeout=3).read().decode()
        except OSError as e:
            return f"error: {e}"
    return lab.inside("L", get)


@test(secs=12)
def stats_path(t):
    """An invalid stats.path in a reload is refused, the old one stays, and the node runs on"""
    x = Target(t)
    n, lab = x.node, x.lab
    stats = {"type": "prometheus", "listen": "127.0.0.1:9100", "interval": "1s", "path": "/one"}
    message = "stats.path is not a valid path, the previous value stays active"
    # Without statistics before, there is no previous value to return to.
    n.config["stats"] = {**stats, "path": BAD_STATS_PATHS[0]}
    n.write()
    t.equal(n.ctl("reload").returncode, 1, "exit code without a previous path")
    time.sleep(1.5)
    t.need(n.proc.poll() is None, "the node runs on after an invalid path without a previous one")
    n.config["stats"] = stats
    n.write()
    t.equal(n.ctl("reload").returncode, 0, "a valid path")
    t.check(t.wait(lambda: "bok_nonces" in fetch(lab, "/one"), 5, "statistics at the first path"), "statistics at the first path")
    for bad in BAD_STATS_PATHS:
        since = len(n.log())
        n.config["stats"] = {**stats, "path": bad}
        n.config["logging"]["level"] = "debug" if bad == BAD_STATS_PATHS[0] else "info"
        n.write()
        t.equal(n.ctl("reload").returncode, 1, f"path {bad!r}: exit code of bok ctl reload")
        lines = n.grep(message, since)
        t.check(len(lines) == 1 and "level=ERROR" in lines[0], f"path {bad!r}: log line {lines}")
        time.sleep(1.2)
        t.need(n.proc.poll() is None, f"path {bad!r}: the node runs on")
        t.check("bok_nonces" in fetch(lab, "/one"), f"path {bad!r}: the old path still answers")
        t.check(("debug" if bad == BAD_STATS_PATHS[0] else "info") in n.ctl("log-level").out, f"path {bad!r}: the rest was applied")
    n.config["stats"] = {**stats, "path": "/two"}
    n.write()
    t.equal(n.ctl("reload").returncode, 0, "another valid path")
    t.check(t.wait(lambda: "bok_nonces" in fetch(lab, "/two"), 5, "statistics at the second path"), "statistics at the second path")
    unchanged(x, "at the end")


@test(secs=36)
def refused_values(t):
    """A reload with a value that would end the node: it survives, keeps the old value and applies the rest"""
    lab = Lab(t).start()
    n = lab.A
    t.need(lab.connected(n, lab.B), "the nodes reach each other")
    good = json.loads(json.dumps(n.config))
    message = "An option would stop the node, its previous value stays active"
    stop, start = n.ping_until_stopped(lab.B, 0.05), time.time()
    levels = ["debug", "info"]
    with_name = json.loads(json.dumps(good))
    with_name["static_host_map"]["10.20.30.77"] = ["node.example.com:23817"]
    for i, row in enumerate([*ROWS, *ROUTINES, CADENCE]):
        option, text, bad, valid = row
        # First without a previous value, then with one.
        for previous in (None, valid[0]):
            # Names in the map are looked up without a result, and do not harm the tunnels.
            start_config = with_name if row is CADENCE else good
            config = start_config if previous is None else put(start_config, option, previous)
            config = put(config, "logging.level", levels[i % 2])
            t.write("A.yml", json.dumps(config))
            r = n.ctl("reload")
            # A changed number of routines requires a restart, which counts as an answer of its own.
            if row not in ROUTINES:
                t.equal(r.returncode, 0, f"{option}: {previous} is accepted: {r.out}{r.err}")
            for value in bad:
                since = len(n.log())
                other = levels[(i + 1) % 2]
                t.write("A.yml", json.dumps(put(put(config, option, value), "logging.level", other)))
                t.equal(n.ctl("reload").returncode, 1, f"{option}: {value}: exit code of bok ctl reload")
                lines = [x for x in n.grep("level=ERROR.*subsystem=bok", since) if message in x]
                t.check(len(lines) == 1 and f"{option}: {text}" in lines[0], f"{option}: {value}: log line {lines}")
                t.need(n.proc.poll() is None, f"{option}: {value}: the node runs on")
                t.check(other in n.ctl("log-level").out, f"{option}: {value}: the rest was applied")
        t.write("A.yml", json.dumps(good))
        n.ctl("reload")
    # Several at once: one line for each.
    config, since = good, len(n.log())
    for option, _, bad, _ in ROWS:
        if option != "firewall.conntrack":
            config = put(config, option, bad[0])
    t.write("A.yml", json.dumps(config))
    t.equal(n.ctl("reload").returncode, 1, "many refused values: exit code")
    t.equal(sum(message in x for x in n.grep("level=ERROR", since)), len(ROWS) - 1 - SHARED_ROWS, "one log line for each row of the table")
    time.sleep(7)  # Nebula's timers and counters must have run with the kept values
    t.need(n.proc.poll() is None, "the node runs on")
    replies = stop()
    t.note(longest_gap=round(gap(replies, start), 2))
    t.check(gap(replies, start) < 1, "the tunnel was never interrupted")


@test(secs=12)
def activated_values(t):
    """A bad value that did no harm so far, and a reload that would activate it"""
    lab = Lab(t).configure(A={"static_map": {"cadence": "0s"}, "stats": {"listen": "127.0.0.1:9100", "path": "bad{", "interval": "1s"}})
    lab.start()
    n = lab.A
    t.need(lab.connected(n, lab.B), "such values are accepted while nothing uses them")
    good, stop = json.loads(json.dumps(n.config)), n.ping_until_stopped(lab.B, 0.05)
    names = json.loads(json.dumps(good))
    names["static_host_map"]["10.20.30.77"] = ["node.example.com:23817"]
    for what, config in (("the first host name", names), ("the type of the statistics", put(good, "stats.type", "prometheus")),
                         ("both", put(names, "stats.type", "prometheus"))):
        since = len(n.log())
        t.write("A.yml", json.dumps(config))
        t.equal(n.ctl("reload").returncode, 1, f"{what}: exit code of bok ctl reload")
        t.check(n.grep("previous value stays active", since), f"{what}: log line")
        time.sleep(2.5)
        t.need(n.proc.poll() is None, f"{what}: the node runs on")
        t.write("A.yml", json.dumps(good))
        t.equal(n.ctl("reload").returncode, 0, f"after {what}: the former configuration")
    t.check(gap(stop()) < 1, "the tunnel was never interrupted")


@test(secs=20)
def split_keys(t):
    """The same as config.split_keys in reloads of a running node: log and answer"""
    x = Target(t)
    n, key = x.node, awkward_key(t)
    good = json.loads(json.dumps(n.config))
    good["logging"]["level"] = "debug"
    for name, config in in_every_option(good, key.text):
        t.write("L.yml", json.dumps(config))
        since = len(n.log())
        r = n.ctl("reload")
        t.need(n.proc.poll() is None, f"{name}: the node runs on")
        hidden(t, name, r.out + r.err + n.log()[since:], False, key.text[5:])
    t.write("L.yml", json.dumps(good))
    n.ctl("reload")
    unchanged(x, "after all of them")


@test(secs=14)
def largest_values(t):
    """The largest accepted values work together, at the start and in a reload"""
    lab = Lab(t)
    config = lab.A.config
    for option, _, _, good in ROWS:
        value = next((v for v in reversed(good) if v != "text"), None)
        if option not in ("handshakes.try_interval", "lighthouse.interval", "timers.connection_alive_interval"):
            config = put(config, option, value)
    config = put(config, "firewall.conntrack", {**conntrack("1000000s", "1s", "1s"), "routine_cache_timeout": "1s"})
    lab.A.config = config
    lab.start()
    t.check(lab.connected(lab.A, lab.B), "the node works with them from the start")
    t.note(memory=round(lab.A.memory()))
    t.check(t.race or lab.A.memory() < 200, f"memory: {lab.A.memory():.0f} MiB")
    lab.B.config = {**put(put(lab.B.config, "firewall.conntrack", config["firewall"]["conntrack"]), "timers.pending_deletion_interval", 604800)}
    lab.B.write()
    t.equal(lab.B.ctl("reload").returncode, 0, "a reload with them")
    t.check(lab.connected(lab.A, lab.B), "the nodes still reach each other")
