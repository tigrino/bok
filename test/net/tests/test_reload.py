"""Changes to a running node: what is applied, what is refused, and that it keeps running."""
import json
import os
import signal
import time
import urllib.request

import wire
from harness import test
from lab import Lab
from test_config import BAD_STATS_PATHS, hidden, misplaced
from test_inject import Target, data, unknown_tunnel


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
    from lab import Background, gap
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
    n.config["static_host_map"] = {"10.99.0.77": ["node.example.com:23817"]}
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
