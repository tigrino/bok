"""libbok with running nodes: a foreign process, a real tun device, and normal Bok nodes as peers."""
import json
import os
import random
import re
import signal
import time

import wire
from harness import test
from lab import PORT, Lab, gap, sh
from library import pki_texts, put
from test_cli import controls
from test_config import hidden
from test_conform import judge, talk
from test_lib_check import expanding
from values import ROWS

NULL = type(None)


def lone(t, **options):
    """A lighthouse with the program and one library node, whose process is launched but idle."""
    lab = Lab(t, "LA", library="A", **options)
    lab.L.start()
    return lab, lab.A


def begin(n, config=None, keys=None, pki=None, log=-1, fd=None):
    """Calls bok_start without waiting. Returns the pending call and the descriptor of the device."""
    c, k, p = n.arguments()
    fd = n.tun() if fd is None else fd
    return n.host.begin_call("bok_start", c if config is None else config, k if keys is None else keys, p if pki is None else pki,
                             fd, log), fd


def closed_once(n, fd, since, what):
    """The library closed the descriptor exactly once, and never touches the number again."""
    t, host = n.t, n.host
    t.check(not host.do("valid", fd), f"{what}: the descriptor is closed")
    identity = host.do("occupy", fd, t.path("occupied"))
    time.sleep(0.3)
    t.equal(host.do("identity", fd), identity, f"{what}: the reused number was left alone")
    if host.traced:
        calls = [e for e in host.calls("close", since=since) if e["args"][0] == fd]
        t.equal(len(calls), 1, f"{what}: calls of close for the descriptor")
        ranges = [e for e in host.calls("close_range", since=since) if e["args"][0] <= fd]
        t.equal(ranges, [], f"{what}: calls of close_range")
    host.do("close", fd)


@test(secs=20)
def data(t):
    """Data in both directions with a program as peer, for a blocking and a non-blocking descriptor"""
    lab = Lab(t, library="AB")
    lab.A.blocking = True
    lab.start()
    t.need(lab.connected(lab.A, lab.L) and lab.connected(lab.A, lab.B), "the library nodes reach a program and each other")
    lab.L.serve()
    lab.B.serve()
    t.equal(lab.A.transfer(lab.L, 5_000_000), "ok", "TCP to the program")
    t.equal(lab.A.transfer(lab.B, 5_000_000), "ok", "TCP between two library nodes")
    t.check(len(lab.L.ping(lab.A, 2, 0.1)) > 15, "pings from the program")
    for n in (lab.A, lab.B):
        p = n.host.begin_call("bok_stop")
        p.get(5)
        t.check(p.seconds < 2, f"stop with a {'blocking' if n.blocking else 'non-blocking'} descriptor took {p.seconds:.1f} s")


@test(secs=22)
def conform(t):
    """The traffic of library nodes passes the same checks as that of the program"""
    lab = Lab(t, library="AB")
    judge(lab, talk(lab, lab.A, lab.B))


@test(secs=22)
def conform_relayed(t):
    """The same through a relay"""
    lab = Lab(t, "LARB", isolated="AB", library="AB")
    _, seen = judge(lab, talk(lab, lab.A, lab.B))
    t.check(seen["relayed"] > 200, "data went through the relay")


@test(secs=10)
def status(t):
    """bok_status in the states stopped and running: exact fields and types"""
    lab, n = lone(t)
    n.launch()
    kinds = {"state": str, "reason": NULL, "restart_required": bool, "log_dropped": int, "bok": NULL, "peers": list}
    s = n.host.status()
    if "names" in s:  # null, because bok_start fetches nothing (15.11)
        kinds["names"] = NULL
    t.equal({k: type(v) for k, v in s.items()}, kinds, "fields and types without a node")
    t.equal((s["state"], s["peers"], s["restart_required"], s["log_dropped"]), ("stopped", [], False, 0), "values without a node")
    n.config["bok"]["public_addrs"] = [n.addr]
    n.start()
    t.need(lab.connected(n, lab.L), "the nodes reach each other")
    s = n.host.status()
    t.equal({k: type(v) for k, v in s.items()}, {**kinds, "bok": dict}, "fields and types of a running node")
    t.equal((s["state"], s["restart_required"], s["log_dropped"]), ("running", False, 0), "values of a running node")
    # The same object as bok-status -json of the program.
    want = json.loads(lab.L.ctl("bok-status", "-json").out)
    t.equal(sorted(s["bok"]), sorted(want), "fields of bok")
    t.equal(sorted(s["bok"]["counters"]), sorted(want["counters"]), "counters")
    t.equal(s["bok"]["public_addrs"], [{"addr": f"{n.addr}:{PORT}", "routable": False}], "public_addrs")
    t.equal([(k["fingerprint"], k["sending"]) for k in s["bok"]["keys"]], [(lab.key.fingerprint, True)], "keys")
    t.check(s["bok"]["counters"]["bok.rx.opened"] > 0, "the counters count")
    t.check(re.fullmatch(r"\S+ \(nebula \S+\)", s["bok"]["version"]), f"version {s['bok']['version']}")
    n.host.call("bok_stop")
    log = n.open_log()
    p, _ = begin(n, log=log)
    t.equal(p.get(), None, "second start")
    t.equal([v for k, v in n.counters().items() if k.startswith("bok.rx") and v > 50], [], "counters begin at 0 with each start")


@test(secs=26)
def peers(t):
    """Peers in bok_status: lighthouse, relayed, pending, order, and a hostile name"""
    lab = Lab(t, "LARB", isolated="AB", library="A")
    hostile = "b\x1b[2J\u009b31m\x7f\"\\"
    r = t.run(t.bok_cert, "sign", "-ca-crt", f"{t.pki}/ca.crt", "-ca-key", f"{t.pki}/ca.key", "-name", hostile, "-networks", "10.20.30.2/24",
              "-out-crt", t.path("h.crt"), "-out-key", t.path("h.key"))
    t.need(r.returncode == 0, f"a certificate with a hostile name: {r.err}")
    lab.B.config["pki"].update(cert=t.path("h.crt"), key=t.path("h.key"))
    lab.start()
    t.need(lab.connected(lab.A, lab.B), "the nodes reach each other through the relay")
    # An address that no node has, so the handshake stays in progress.
    ping = lab.A.ping_background("10.20.30.77", 8, 0.3)
    found = t.wait(lambda: next((s for s in [lab.A.peers()] if any(p["pending"] for p in s)), None), 8, "a pending handshake is listed")
    t.need(found, "a pending handshake is listed")
    fields = {"name", "vpn_addrs", "remote", "relays", "pending", "lighthouse"}
    t.check(all(set(p) == fields for p in found), f"exact fields: {[sorted(p) for p in found]}")
    done = [p for p in found if not p["pending"]]
    t.equal([p["vpn_addrs"] for p in done], [["10.20.30.2"], ["10.20.30.3"], ["10.20.30.10"]], "tunnels, sorted by address")
    t.equal([p["pending"] for p in found], sorted(p["pending"] for p in found), "tunnels before pending handshakes")
    by = {p["vpn_addrs"][0]: p for p in found}
    t.equal(by["10.20.30.10"], {"name": "node-lighthouse", "vpn_addrs": ["10.20.30.10"], "remote": f"{lab.L.addr}:{PORT}", "relays": [],
                               "pending": False, "lighthouse": True}, "the lighthouse")
    t.equal({k: v for k, v in by["10.20.30.2"].items() if k != "name"}, {"vpn_addrs": ["10.20.30.2"], "remote": None, "relays": ["10.20.30.3"],
            "pending": False, "lighthouse": False}, "a relayed peer")
    name = by["10.20.30.2"]["name"]
    t.equal(controls(name.encode()), [], f"control characters in the name {name!r}")
    t.check("\ufffd" in name and name.endswith('"\\'), f"they are replaced, and nothing else: {name!r}")
    t.equal(by.get("10.20.30.77"), {"name": None, "vpn_addrs": ["10.20.30.77"], "remote": None, "relays": [], "pending": True,
                                   "lighthouse": False}, "a handshake in progress")
    ping.join()


@test(secs=14)
def states(t):
    """Every function in every state (DESIGN 12.4)"""
    lab, n = lone(t)
    n.trace = True
    host = n.launch()
    running, none = "a node is already running", "no node is running"

    def refused_start(what):
        since = time.time()
        fd = host.do("lift", host.do("open", "/dev/null", os.O_RDWR))
        t.equal(host.call("bok_start", *n.arguments(), fd, -1), running, f"bok_start {what}")
        closed_once(n, fd, since, f"refused start {what}")
    # No node.
    t.equal(host.call("bok_wait"), None, "bok_wait before any start")
    host.call("bok_stop")
    host.call("bok_rebind")
    t.equal(host.call("bok_reload", *n.arguments()), none, "bok_reload without a node")
    # Starting: the bind of the VPN socket takes a while.
    host.delay({"bind family 2": 1.5})
    since = time.time()
    start, fd = begin(n)
    time.sleep(0.5)
    s = host.status()
    t.equal((s["state"], s["bok"], s["peers"], s["reason"]), ("starting", None, [], None), "status while starting")
    refused_start("while starting")
    t.equal(host.call("bok_reload", *n.arguments()), none, "bok_reload while starting")
    host.call("bok_rebind")
    wait, stop = host.begin_call("bok_wait"), host.begin_call("bok_stop")
    time.sleep(0.2)
    t.check(not (wait.done() or stop.done() or start.done()), "bok_wait and bok_stop wait while the node starts")
    t.equal(start.get(10), "stopped during the start", "bok_start after bok_stop")
    stop.get(5)
    t.equal((wait.get(5), host.call("bok_wait")), (None, None), "bok_wait after a start that was stopped")
    t.equal((host.status()["state"], host.status()["reason"]), ("stopped", None), "state afterwards")
    closed_once(n, fd, since, "stop during the start")
    # Running.
    host.delay({})
    start, fd = begin(n)
    t.equal(start.get(), None, "bok_start")
    t.equal(host.status()["state"], "running", "state")
    refused_start("while running")
    t.equal(host.call("bok_reload", *n.arguments()), None, "bok_reload while running")
    host.call("bok_rebind")
    wait = host.begin_call("bok_wait")
    t.check(lab.connected(n, lab.L), "the node was not affected")
    t.check(not wait.done(), "bok_wait waits while the node runs")
    # Stopping: closing the device takes a while.
    host.delay({f"close {fd}": 1.5})
    since = time.time()
    stops = [host.begin_call("bok_stop") for _ in range(2)]
    time.sleep(0.5)
    s = host.status()
    t.equal((s["state"], s["bok"], s["peers"], s["reason"]), ("stopping", None, [], None), "status while stopping")
    refused_start("while stopping")
    t.equal(host.call("bok_reload", *n.arguments()), none, "bok_reload while stopping")
    host.call("bok_rebind")
    t.check(not (wait.done() or any(p.done() for p in stops)), "bok_wait and both calls of bok_stop wait for the end")
    for p in stops:
        p.get(5)
    t.equal(wait.get(5), None, "bok_wait after a normal stop")
    t.equal(host.status()["state"], "stopped", "state after both stops")
    closed_once(n, fd, since, "normal stop")
    # These depend on no state, and were only tried without a node so far.
    t.check(host.json("bok_version") and host.check(*n.arguments()).get("networks"), "bok_version and bok_check")


@test(secs=14)
def ends_itself(t):
    """A node whose device disappears: the reason stays available, everything is closed, a new start works"""
    lab, n = lone(t)
    n.trace = True
    host = n.launch()
    since = time.time()
    early = host.begin_call("bok_wait").get(5)
    t.equal(early, None, "bok_wait before the start")
    start, fd = begin(n)
    t.need(start.get() is None and lab.connected(n, lab.L), "the node runs")
    waiting = host.begin_call("bok_wait")
    lab.ip("A", ["link del tun0"])
    reason = waiting.get(10)
    t.check(reason and "\n" not in reason, f"reason: {reason!r}")
    t.equal([host.call("bok_wait") for _ in range(3)], [reason] * 3, "late and repeated calls")
    s = host.status()
    t.equal((s["state"], s["reason"], s["bok"]), ("stopped", reason, None), "status")
    closed_once(n, fd, since, "end by itself")
    host.call("bok_stop")
    t.equal(host.call("bok_wait"), reason, "bok_stop does not change the reason")
    # A refused start of another kind clears it, as every start that is not refused by the state.
    p, _ = begin(n, keys="nonsense")
    t.check(p.get().startswith("keys: "), "a start that fails")
    t.equal((host.call("bok_wait"), host.status()["reason"]), (None, None), "the reason after a failed start")
    p, _ = begin(n)
    t.equal(p.get(), None, "a new start")
    t.check(lab.connected(n, lab.L), "the new node works")
    host.call("bok_stop")
    t.equal(host.call("bok_wait"), None, "after a normal stop")


@test(secs=20)
def failed_starts(t):
    """A failure at every stage: an error text, the descriptor closed exactly once, and a clean state"""
    lab, n = lone(t)
    n.trace = True
    host = n.launch()
    config, keys, pki = n.arguments()
    c, p = json.loads(config), json.loads(pki)
    cases = [("invalid log descriptor", {"log": 987}, "log descriptor: bad file descriptor"),
             ("YAML", {"config": "a: ["}, "config: yaml: .*"), ("no section", {"config": "a: 1"}, "no bok section in config"),
             ("section", {"config": json.dumps(put(c, "bok.x", 1))}, r"config:\d+: bok\.x: unknown option"),
             ("keys", {"keys": "x"}, "keys: line 1: not a bok1 key"), ("pki", {"pki": "x"}, "pki: not a JSON object with the texts ca, cert and key"),
             ("path", {"pki": json.dumps({**p, "ca": "/etc/bok/ca.crt"})}, r"pki\.ca: must be a PEM text, not a file"),
             ("certificate", {"pki": json.dumps({**p, "cert": p["ca"]})}, ".+"),
             ("key", {"pki": json.dumps({**p, "key": pki_texts(t, "node-bravo")["key"]})}, ".+"),
             ("refused value", {"config": json.dumps(put(c, "listen.batch", 5000))}, r"listen\.batch: must not be above 1024"),
             ("route", {"config": json.dumps(put(c, "tun.unsafe_routes", [{"route": "x", "via": "y"}]))}, ".+"),
             ("firewall", {"config": json.dumps(put(c, "firewall.inbound", [{"port": "x"}]))}, ".+"),
             ("lighthouse", {"config": json.dumps(put(c, "lighthouse.hosts", ["nonsense"]))}, ".+")]
    for what, change, error in cases:
        since = time.time()
        start, fd = begin(n, **change)
        got = start.get()
        if got is None:
            host.call("bok_stop")
        t.check(got and re.fullmatch(f"(?s){error}", got), f"{what}: expected {error!r}, got {got!r}")
        t.equal((host.status()["state"], host.call("bok_wait")), ("stopped", None), f"{what}: state afterwards")
        closed_once(n, fd, since, what)
    # The address of the socket is in use, which Nebula notices after it has opened the device or before.
    lab.inside("A", lambda: lab.sink(PORT))
    since = time.time()
    start, fd = begin(n)
    if not t.check(start.get(), "port in use: an error"):
        host.call("bok_stop")
    closed_once(n, fd, since, "port in use")
    lab.sinks.pop().close()
    for number in (-1, -100, 999, 2**31 - 1):
        start, _ = begin(n, fd=number)
        t.equal(start.get(), "tun descriptor: bad file descriptor", f"descriptor {number}")
    # Descriptors that are no tun device: an error at once or a node that ends, and closed in any case.
    a, b = host.do("socketpair")
    r, w = host.do("pipe")
    t.write("file", "x")
    for what, fd in (("socket", a), ("pipe, reader", r), ("pipe, writer", w), ("file", host.do("open", t.path("file"), os.O_RDWR)),
                     ("/dev/null", host.do("open", "/dev/null", os.O_RDWR))):
        fd, since = host.do("lift", fd), time.time()
        start, _ = begin(n, fd=fd)
        if start.get() is None:
            time.sleep(0.3)
            host.call("bok_stop")
        t.equal(host.status()["state"], "stopped", f"{what} as device: state")
        closed_once(n, fd, since, f"{what} as device")
    host.do("close", b)
    start, _ = begin(n)
    t.equal(start.get(), None, "a correct start after all of them")
    t.check(lab.connected(n, lab.L), "and the node works")


@test(secs=30)
def repeated(t):
    """20 starts and stops leave no descriptors, threads or memory behind, and clocks agree"""
    lab, n = lone(t)
    host = n.launch()
    seen = []
    for i in range(20):
        log = n.open_log()
        start, fd = begin(n, log=log)
        t.need(start.get() is None, f"start {i + 1}")
        t.check(lab.connected(n, lab.L, 8), f"node {i + 1} works")
        host.call("bok_stop")
        t.check(not host.do("valid", fd) and host.do("valid", log), f"descriptors after stop {i + 1}")
        host.do("close", log)
        seen.append(host.do("resources"))
    first, last = seen[4], seen[-1]
    t.note(first=seen[0], fifth=first, last=last)
    t.equal(last["descriptors"], first["descriptors"], "open descriptors after 5 and after 20 runs")
    t.check(last["threads"] <= first["threads"] + 4, f"threads: {first['threads']} and {last['threads']}")
    t.check(last["memory"] < first["memory"] + 15, f"memory: {first['memory']:.0f} and {last['memory']:.0f} MiB")
    before = host.do("resources")
    for _ in range(20):
        host.check(*n.arguments())
    after = host.do("resources")
    t.equal(after["descriptors"], before["descriptors"], "descriptors after 20 checks")


@test(secs=30)
def stop_during_start(t):
    """bok_stop at many moments of the start: no hang, the descriptor always closed, clear results"""
    lab, n = lone(t)
    host = n.launch()
    results = {}
    rng = random.Random(7)
    for i in range(70):
        # Close together in the first milliseconds, where a small node already runs, and wider later.
        delay = i * 0.0001 if i < 40 else rng.random() * 0.04
        fd = n.tun()
        r = host.do("start_and_stop", [*n.arguments(), fd, -1], delay, seconds=20)
        kind = r["start"] or ("early" if r["early"] else "ran")
        results[kind] = results.get(kind, 0) + 1
        t.check(r["start"] in (None, "stopped during the start"), f"result after {delay * 1000:.1f} ms: {r['start']!r}")
        t.check(r["took"] < 6, f"bok_stop took {r['took']:.1f} s")
        t.check(not host.do("valid", fd), f"descriptor after {delay * 1000:.1f} ms")
        t.equal(host.status()["state"], "stopped", "state")
    t.note(**{k.replace(" ", "_"): v for k, v in results.items()})
    t.check(results.get("stopped during the start", 0) >= 5, f"precondition: the stop often came during the start: {results}")
    start, _ = begin(n)
    t.equal(start.get(), None, "a start afterwards")
    t.check(lab.connected(n, lab.L), "the node works")


@test(secs=20, cost=2)
def concurrent(t):
    """All functions from many threads at the same time, while a node starts, runs and stops"""
    lab, n = lone(t)
    host = n.launch()
    c, k, p = n.arguments()
    before = host.do("resources")["descriptors"]
    for _ in range(3):
        jobs = [host.begin("many", "bok_status", [], 150, 3), host.begin("many", "bok_check", [c, k, p], 15, 3),
                host.begin("many", "bok_rebind", [], 60, 2), host.begin("many", "bok_reload", [c, k, p], 20, 2),
                host.begin("many", "bok_version", [], 100, 2), host.begin("many", "bok_generate_network_key", [], 50, 2)]
        for _ in range(4):
            starts = [begin(n)[0]] + [host.begin_call("bok_start", c, k, p, host.do("open", "/dev/null", os.O_RDWR), -1)]
            got = [s.get() for s in starts]
            t.check(sum(g is None for g in got) <= 1, f"at most one start succeeds: {got}")
            waits = [host.begin_call("bok_wait") for _ in range(3)]
            stops = [host.begin_call("bok_stop") for _ in range(3)]
            [x.get(15) for x in stops + waits]
        for j, name in zip(jobs, ("status", "check", "rebind", "reload", "version", "generate")):
            r = j.get(60)
            t.equal(r["errors"], [], f"exceptions in {name}")
            if name == "reload":
                t.check(set(r["results"]) <= {None, "no node is running"}, f"results of bok_reload: {r['results']}")
            if name == "check":
                t.equal(len(r["results"]), 1, "bok_check gives the same result whatever the node does")
    host.call("bok_stop")
    t.equal(host.status()["state"], "stopped", "state at the end")
    t.check(host.do("resources")["descriptors"] <= before + 8, "descriptors at the end")
    start, _ = begin(n)
    t.check(start.get() is None and lab.connected(n, lab.L), "a node works afterwards")


@test(secs=14)
def check_beside_node(t):
    """bok_check, also of bad configurations, does not disturb a running node"""
    lab, n = lone(t)
    n.start()
    t.need(lab.connected(n, lab.L), "the nodes reach each other")
    before, start = n.counters(), time.time()
    ping = n.ping_background(lab.L, 7, 0.05)
    c, k, p = n.arguments()
    other = t.add_key(wire.Key()).text
    jobs = [n.host.begin("many", "bok_check", a, 12, 3) for a in ([c, k, p], [c, other, p], ["a: [", k, p], [c, "x", p], [c, k, "x"],
            [json.dumps(put(json.loads(c), "listen.batch", 9999)), k, p])]
    for j in jobs:
        t.equal(len(j.get(60)["results"]), 1, "each check always gives the same result")
    t.check(gap(ping.join(), start, start + 6.5) < 0.5, "the tunnel was not interrupted")
    after = n.host.status()
    t.equal((after["state"], [x["fingerprint"] for x in after["bok"]["keys"]], after["restart_required"]),
            ("running", [lab.key.fingerprint], False), "state and keys")
    t.check(n.counters()["bok.tx.masked"] > before["bok.tx.masked"], "the counters are still those of the node")


@test(secs=24)
def reload_keys(t):
    """Key change in three rounds with a program as peer, without an interruption"""
    lab, n = lone(t)
    n.start()
    t.need(lab.connected(n, lab.L), "the nodes reach each other")
    old, new = lab.key, wire.Key()
    stop = n.ping_until_stopped(lab.L)
    for keys in ([old, new], [new, old], [new]):
        for x in (lab.L, n):
            x.keys = keys
            x.reload()
            t.equal([k["fingerprint"] for k in x.status()["keys"]], [k.fingerprint for k in keys], f"keys of {x.name}")
        time.sleep(1.5)
    replies = stop()
    t.note(longest_gap=round(gap(replies), 2))
    t.check(len(replies) > 60 and gap(replies) < 0.6, f"pause of {gap(replies):.1f} s")
    t.equal(n.host.status()["restart_required"], False, "restart_required")


@test(secs=24)
def reload_refused(t):
    """A refused reload changes nothing: each kind of error, also with other changes in the same text"""
    lab, n = lone(t)
    n.start()
    t.need(lab.connected(n, lab.L), "the nodes reach each other")
    c, k, p = n.arguments()
    other = t.add_key(wire.Key()).text
    # If any part of these texts were applied, the pings from the lighthouse would no longer arrive.
    blocked = put(json.loads(c), "firewall.inbound", [{"port": "1", "proto": "tcp", "host": "any"}])
    start = time.time()
    stop = lab.L.ping_until_stopped(n, 0.1)
    cases = [("YAML", "a: [", other, p, "config: yaml: .*"), ("empty", "", other, p, "no bok section in config"),
             ("section", json.dumps(put(blocked, "bok.junk", 5)), other, p, r"config:1: bok\.junk: must be a mapping"),
             ("keys", json.dumps(blocked), "x", p, "keys: line 1: not a bok1 key"), ("pki", json.dumps(blocked), other, "x", "pki: not a JSON.*"),
             ("no certificates", json.dumps(blocked), other, None, r"pki\.ca: missing"),
             ("route", json.dumps(put(blocked, "tun.unsafe_routes", [{"route": "x"}])), other, p, ".+"),
             ("large aliases", "\n".join(f"{x}: {json.dumps(v)}" for x, v in blocked.items()) + "\n" + expanding(20000), other, p,
              "config: larger than 4 MiB when its aliases are expanded"),
             ("ports", json.dumps(put(blocked, "firewall.outbound", [{"port": "1-65535", "proto": "tcp", "host": "any"}] * 2)), other, p,
              'firewall: the port ranges of all rules contain more than 65536 ports, use "any"'),
             ("name in listen.host", json.dumps(put(blocked, "listen.host", "a.example.com")), other, p, r"listen\.host: must be an address, not a name")]
    cases += [(option, json.dumps(put(blocked, option, bad[0])), other, p, re.escape(f"{option}: {text}")) for option, text, bad, _ in ROWS]
    for what, *arguments, error in cases:
        got = n.host.call("bok_reload", *arguments)
        t.check(got and re.fullmatch(f"(?s){error}", got), f"{what}: expected {error!r}, got {got!r}")
        s = n.host.status()
        t.equal((s["state"], [x["fingerprint"] for x in s["bok"]["keys"]], s["restart_required"]), ("running", [lab.key.fingerprint], False),
                f"{what}: state, keys and restart_required")
    time.sleep(6)  # Nebula's timers would notice a changed value now
    replies = stop()
    t.check(gap(replies, start + 0.5) < 1, f"the firewall never changed, longest pause {gap(replies):.1f} s")
    t.equal(n.host.call("bok_reload", json.dumps(blocked), k, p), None, "the same firewall in a correct reload")
    t.equal(lab.L.ping(n, 1.5, 0.2), [], "precondition: it does block the pings")


@test(secs=12)
def reload_applies(t):
    """restart_required, unchanged reloads, and pki in a reload"""
    lab, n = lone(t)
    n.start()
    c, k, p = n.arguments()
    t.equal((n.host.call("bok_reload", c, k, p), n.host.status()["restart_required"]), (None, False), "nothing changed")
    texts = json.loads(p)
    inline = json.dumps(put(json.loads(c), "pki", texts))
    t.equal(n.host.call("bok_reload", inline, k, None), None, "the certificates in the configuration instead of pki")
    t.equal(n.host.status()["restart_required"], False, "restart_required after moving them")
    changed = json.dumps(put(json.loads(c), "listen.port", PORT + 1))
    t.equal(n.host.call("bok_reload", changed, k, p), None, "another port")
    t.equal(n.host.status()["restart_required"], True, "restart_required after another port")
    t.check(lab.connected(n, lab.L), "the node still works with the old port")
    t.equal(n.host.call("bok_reload", c, k, p), None, "the old port again")
    t.equal(n.host.status()["restart_required"], True, "an option of Nebula stays reported until the next start")
    n.host.call("bok_stop")
    t.equal(n.host.status()["restart_required"], False, "restart_required after the stop")
    # The app has to create a new device for these, until the options are as they were.
    route = [{"route": "192.0.2.0/24", "via": "10.20.30.10"}]
    dns = {"enabled": True, "nameservers": ["10.20.30.10"], "search_domains": ["example.com"]}
    start, _ = begin(n)
    t.need(start.get() is None, "a new start")
    for what, option, value, want in (("mtu", "tun.mtu", 1200, True), ("routes", "tun.unsafe_routes", route, True), ("dns", "dns", dns, True),
                                      ("route that is not installed", "tun.unsafe_routes", [{**route[0], "install": False}], False),
                                      ("dns that is not enabled", "dns", {**dns, "enabled": False}, False)):
        t.equal(n.host.call("bok_reload", json.dumps(put(json.loads(c), option, value)), k, p), None, f"reload with another {what}")
        t.equal(n.host.status()["restart_required"], want, f"restart_required with another {what}")
        t.equal(n.host.call("bok_reload", c, k, p), None, "reload with the first configuration")
        t.equal(n.host.status()["restart_required"], False, f"restart_required with the former {what}")


def closing(host, since, devices):
    """What must never happen: listeners, and files opened for writing."""
    listens = host.calls("listen", since=since)
    writes = [e["path"] for e in host.calls("open", "openat", "creat", since=since)
              if e["name"] == "creat" or e["args"][1 if e["name"] == "open" else 2] & 3]
    # The process itself opens /dev/net/tun, once for each device that the test asked for.
    for _ in range(devices):
        writes.remove("/dev/net/tun")
    return listens, sorted(set(writes) - {"/dev/null"})


@test(secs=20)
def no_files_no_listeners(t):
    """Paths in every option and ignored sections: no such file is opened, nothing is written, no listener,
    at the start and after a reload"""
    lab, n = lone(t)
    n.trace = True
    host = n.launch()
    names = ["ca", "cert", "key", "keys", "host_key", "socket", "info", "metrics", "ssh"]
    for name in names:
        t.write(f"planted-{name}", "x")
    path = {name: t.path(f"planted-{name}") for name in names}
    ignored = {"sshd": {"enabled": True, "listen": "127.0.0.1:2222", "host_key": path["host_key"], "authorized_users": [{"user": "a", "keys": ["x"]}]},
               "stats": {"type": "prometheus", "listen": "127.0.0.1:9100", "path": "/metrics", "interval": "1s"},
               "local_api": {"control": {"enabled": True, "socket": path["socket"]}, "info": {"enabled": True, "socket": path["info"]}},
               "dns": {"enabled": True, "nameservers": ["10.20.30.10"], "search_domains": ["example.com"]}}
    config = json.loads(n.arguments()[0])
    full = {**config, **ignored, "pki": {"ca": path["ca"], "cert": path["cert"], "key": path["key"]}, "routines": 4,
            "tun": {"disabled": True, "dev": "other0", "routines": 4}}
    full["bok"]["key_file"] = path["keys"]
    full["lighthouse"].update(serve_dns=True, dns={"host": "127.0.0.1", "port": 53})
    # A quoted key like a merge key, which would bring everything back if the text were rewritten.
    full["<<"] = {**ignored, "listen": {"batch": 99999}, "counters": {"try_promote": 0}}
    full["lighthouse"]["<<"] = {"interval": -1, "serve_dns": True, "dns": {"host": "127.0.0.1", "port": 54}}
    full["tun"]["<<"] = {"disabled": True, "routines": 9}
    since = time.time()
    r = host.check(json.dumps(full), *n.arguments()[1:])
    t.check("error" not in r, f"such a configuration is valid with pki: {r}")
    log = n.open_log()
    since_start = time.time()
    start, _ = begin(n, config=json.dumps(full), log=log)
    t.need(start.get() is None, f"it starts: {start.data}")
    t.check(lab.connected(n, lab.L), "the node works although tun.disabled is set")
    t.equal(host.call("bok_reload", json.dumps(full), *n.arguments()[1:]), None, "reload")
    # First without the sections, then they are added by a reload.
    t.equal(host.call("bok_reload", *n.arguments()), None, "reload without the sections")
    t.equal(host.call("bok_reload", json.dumps(full), *n.arguments()[1:]), None, "reload that adds them")
    paths = {name: {**full, "pki": {**json.loads(n.arguments()[2]), name: path[name]}} for name in ("ca", "cert", "key")}
    for name, config in paths.items():
        text = f"pki.{name}: must be a PEM text, not a file"
        t.equal(host.check(json.dumps(config), n.arguments()[1], None), {"code": name, "error": text}, f"bok_check with a path in {name}")
        t.equal(host.call("bok_reload", json.dumps(config), n.arguments()[1], None), text, f"bok_reload with a path in {name}")
    time.sleep(1.5)
    with open(f"/proc/{n.pid}/net/tcp") as f:
        listening = [x for x in f.read().splitlines()[1:] if x.split()[3] == "0A"]
    t.equal(listening, [], "listening TCP sockets in the network of the node")
    host.call("bok_stop")
    for name, config in paths.items():
        p, _ = begin(n, config=json.dumps(config), pki="")
        t.equal(p.get(), f"pki.{name}: must be a PEM text, not a file", f"bok_start with a path in {name}")
    listens, writes = closing(host, since, 4)
    t.equal((listens, [w for w in writes if w != n.log_path]), ([], []), "listeners and files opened for writing")
    opened = {e.get("path", "") for e in host.calls("open", "openat", "openat2", since=since)}
    t.equal([p for p in opened if "planted" in p], [], "files that the configuration names")
    t.note(files_read=sorted(p for p in opened if not p.startswith("/proc/self/"))[:20])
    others = [p for p in opened if not p.startswith(("/proc/", "/sys/", "/etc/", "/dev/null", "/usr/share/zoneinfo")) and p not in (n.log_path, "/dev/net/tun")]
    t.equal(others, [], "other files that were opened")
    binds = [e for e in host.calls("bind", since=since_start) if e.get("family") in (2, 10)]
    t.check(len(binds) == 1, f"addresses bound: {binds}")
    t.equal([x for x in os.listdir("/run") if "bok" in x or "nebula" in x], [], "sockets in /run")


@test(secs=18)
def address_change(t):
    """The node keeps its tunnels when its address changes and bok_rebind is called"""
    lab, n = lone(t)
    n.launch()
    n.host.call("bok_rebind")
    n.start()
    t.need(lab.connected(n, lab.L), "the nodes reach each other")
    start = time.time()
    stop = n.ping_until_stopped(lab.L, 0.1)
    time.sleep(2)
    lab.ip("A", ["addr del 192.0.2.1/24 dev e0", "addr add 192.0.2.77/24 dev e0"])
    n.host.call("bok_rebind")
    n.host.do("many", "bok_rebind", [], 10, 4)
    time.sleep(7)
    replies = stop()
    t.note(longest_gap=round(gap(replies, start), 2))
    t.check(gap(replies, start) < 3, f"interruption of {gap(replies, start):.1f} s")
    t.check(lab.capture.select(src="192.0.2.77", dst=lab.L.addr), "packets come from the new address")


@test(secs=30)
def overlapping_runs(t):
    """bok_wait and bok_stop belong to the run they were called for, also if the next one has begun"""
    lab, n = lone(t)
    host = n.launch()
    start, _ = begin(n)
    t.need(start.get() is None, "the first start")
    for i in range(20):
        by_itself = i % 2 == 1
        waits = [host.begin_call("bok_wait") for _ in range(4)]
        time.sleep(0.05)
        t.check(not any(w.done() for w in waits), f"run {i + 1}: bok_wait waits")
        stops = []
        if by_itself:
            lab.ip("A", ["link del tun0"])
            t.need(t.wait(lambda: host.status()["state"] == "stopped", 5, "the run ends", 0.001), "the run ends")
        else:
            stops = [host.begin_call("bok_stop") for _ in range(4)]
            stops[0].get(10)
        # The next run begins at once, while other callers may not have returned yet.
        start, _ = begin(n)
        error = start.get()
        if error is not None:
            t.check(False, f"run {i + 2} did not start: {error}")
            break
        results = [w.get(5) for w in waits]
        [s.get(5) for s in stops]
        if by_itself:
            t.check(results[0] and len(set(results)) == 1, f"run {i + 1} ended by itself, results of bok_wait: {results}")
        else:
            t.equal(results, [None] * 4, f"run {i + 1} was stopped, results of bok_wait")
        t.equal(host.status()["state"], "running", f"state of run {i + 2}, which nobody stopped")
    t.check(lab.connected(n, lab.L), "the last run works")
    # The hardest case: 80 callers, and a start that clears the result as soon as the state allows it.
    for i in range(6):
        job = host.begin("wait_and_restart", [n.arguments()[0], "nonsense", n.arguments()[2]], 80, 4)
        time.sleep(0.6)
        lab.ip("A", ["link del tun0"])
        results = job.get(20)
        t.check(all(results) and len(set(results)) == 1, f"round {i + 1}: all callers get the reason of their run: "
                f"{sum(x is None for x in results)} of {len(results)} got NULL")
        start, _ = begin(n)
        t.need(start.get() is None, "the next start")
    wait = host.begin_call("bok_wait")
    host.call("bok_stop")
    wait.get(5)
    t.equal(host.status()["state"], "stopped", "the state is stopped before bok_wait returns")


@test(secs=16)
def reload_at_the_end(t):
    """Reloads while a node stops or ends by itself: no crash, no hang, the next node is untouched"""
    lab, n = lone(t)
    host = n.launch()
    c, k, p = n.arguments()
    for i in range(12):
        fd = n.tun()
        t.need(host.call("bok_start", c, k, p, fd, -1) is None, f"start {i + 1}")
        job = host.begin("many", "bok_reload", [c, k, p], 30, 3)
        time.sleep(0.002 * i)
        if i % 2:
            lab.ip("A", ["link del tun0"])
            t.wait(lambda: host.status()["state"] == "stopped", 5, "the node ends", 0.005)
        else:
            host.call("bok_stop")
        r = job.get(20)
        t.check(not r["errors"] and set(r["results"]) <= {None, "no node is running"}, f"results of the reloads: {r['results']} {r['errors']}")
        t.equal(host.status()["state"], "stopped", "state")
        t.check(not host.do("valid", fd), "the descriptor is closed")
    start, _ = begin(n)
    t.check(start.get() is None and lab.connected(n, lab.L), "a node works afterwards")


# --- the log ---

def noisy(lab, n, enough=lambda: False):
    """Makes the node write many log lines, and measures that the calls stay fast. The firewall
    changes each time, which Nebula logs."""
    slowest = 0.0
    n.config["logging"] = {**n.config.get("logging", {}), "level": "debug"}
    rule = {"port": "any", "proto": "any", "host": "any"}
    for i in range(300):
        n.config["firewall"]["inbound"] = [rule] + [{"port": str(1000 + i), "proto": "tcp", "host": "x" * 200}] * 3
        p = n.host.begin_call("bok_reload", *n.arguments())
        lab.t.need(p.get(20) is None, "a reload that makes log lines")
        slowest = max(slowest, p.seconds)
        if i >= 40 and enough():
            break
    return slowest


def working(lab, n, what):
    replies = n.ping(lab.L, 2, 0.05)
    lab.t.check(len(replies) > 25 and gap(replies) < 0.4, f"{what}: the node works, {len(replies)} replies, pause {gap(replies):.1f} s")


@test(secs=12)
def log_file(t):
    """A regular file: format, order, no change of the descriptor, and the text of a failed start"""
    lab, n = lone(t)
    host = n.launch()
    n.config["logging"] = {"level": "debug", "format": "json"}
    log = n.open_log()
    start, _ = begin(n, log=log)
    t.need(start.get() is None and lab.connected(n, lab.L), "the node runs")
    t.check(host.do("valid", log) and host.do("blocking", log), "the descriptor of the caller is open and still blocking")
    host.do("close", log)
    noisy(lab, n)
    host.call("bok_stop")
    lines = n.log().splitlines()
    t.check(len(lines) > 100 and all(json.loads(x)["msg"] for x in lines), f"{len(lines)} lines, all of them JSON")
    t.check(any("Disguise is active" in x for x in lines), "Bok's own messages")
    t.equal(host.status()["log_dropped"], 0, "log_dropped")
    size = len(n.log())
    log = n.open_log()
    start, _ = begin(n, keys="x", log=log)
    t.equal(start.get(), "keys: line 1: not a bok1 key", "a start that fails")
    t.check("keys: line 1: not a bok1 key" in n.log()[size:], "the log contains the text of a failed start")
    host.do("close", log)
    size = len(n.log())
    start, _ = begin(n)
    t.equal(start.get(), None, "a start without a log")
    t.equal(len(n.log()), size, "a log of an earlier node is no longer used")


@test(secs=24)
def log_after_end(t):
    """After the end of a node no line is written any more, also not into a file that got the number"""
    lab, n = lone(t)
    host = n.launch()
    n.config["logging"] = {"level": "debug"}
    os.mkdir(t.path("others"))
    for i in range(14):
        log = n.open_log()
        start, _ = begin(n, log=log)
        t.need(start.get() is None, f"start {i + 1}")
        host.do("close", log)
        ping = n.ping_background(lab.L, 0.6, 0.02)
        time.sleep(0.1 + 0.03 * i)
        if i % 3 == 2:
            lab.ip("A", ["link del tun0"])
            host.call("bok_wait")
        host.do("stop_and_occupy", t.path("others"), 60)
        size = len(n.log())
        time.sleep(0.4)
        t.equal(host.do("release_all"), [], f"run {i + 1}: sizes of foreign files that were written to")
        t.equal(len(n.log()), size, f"run {i + 1}: size of the log after the end")
        ping.join()
    t.check("Packet store" in n.log(), "precondition: the node logged at the level debug")


@test(secs=8)
def log_long_lines(t):
    """A line of the log has at most 64 KiB and is cut visibly, with a key at the cut"""
    lab, n = lone(t)
    key = t.add_key(wire.Key())
    n.config["logging"] = {"level": "debug"}
    n.config["firewall"]["inbound"] += [{"port": "1", "proto": "tcp", "groups": ["n" * size + " " + key.text + "m" * 90_000]}
                                        for size in (10, 65_300, 65_400, 65_450, 65_500, 65_536)]
    n.start()
    lines = n.log().encode().split(b"\n")
    cut = [x for x in lines if x.endswith(b" [...]")]
    t.note(longest=max(map(len, lines)), cut=len(cut))
    t.check(len(cut) >= 6, f"precondition: Nebula logs these rules: {len(cut)} lines were cut")
    t.check(max(map(len, lines)) <= 65536 + 100, f"the longest line has {max(map(len, lines))} bytes")
    hidden(t, "log", n.log(), False, key.text[5:])
    t.check(lab.connected(n, lab.L), "the node works")


@test(secs=16)
def log_unread_pipe(t):
    """A pipe that nobody reads: lines are dropped and counted, nothing waits"""
    lab, n = lone(t)
    host = n.launch()
    r, w = host.do("pipe")
    start, _ = begin(n, log=w)
    t.need(start.get() is None, "the node starts")
    slowest = noisy(lab, n, lambda: host.status()["log_dropped"] > 50)
    dropped = host.status()["log_dropped"]
    t.note(log_dropped=dropped, slowest_reload=round(slowest, 3))
    t.check(dropped > 0, "precondition: the pipe is full, lines were dropped")
    t.check(slowest < 2, f"the slowest call took {slowest:.1f} s")
    working(lab, n, "full pipe")
    t.check(host.do("blocking", w), "the mode of the caller's descriptor is unchanged")
    text = host.do("read", r)
    t.check(len(text) > 30000 and all(x.startswith("time=") for x in text.splitlines()), "what arrived are whole lines")
    noisy(lab, n)
    more = host.do("read", r)
    t.check(more.lstrip("\n").startswith("time="), f"lines arrive again when there is room: {more[:80]!r}")
    stop = host.begin_call("bok_stop")
    stop.get(5)
    t.check(stop.seconds < 2, "the stop does not wait for the pipe")
    s = host.status()
    t.check(s["state"] == "stopped" and s["log_dropped"] >= dropped, f"log_dropped after the end: {s['log_dropped']}, before: {dropped}")
    start, _ = begin(n)
    t.equal((start.get(), host.status()["log_dropped"]), (None, 0), "log_dropped after a new start")


@test(secs=12)
def log_closed(t):
    """A pipe whose reader is gone: no signal ends the process, and the node works"""
    lab, n = lone(t)
    host = n.launch()
    r, w = host.do("pipe")
    start, _ = begin(n, log=w)
    t.need(start.get() is None, "the node starts")
    host.do("close", r)
    noisy(lab, n)
    t.need(host.alive(), "the process was not ended by SIGPIPE")
    working(lab, n, "closed pipe")
    t.check(host.status()["log_dropped"] > 0, "dropped lines are counted")
    # The caller may close its own descriptor directly after the call as well.
    host.call("bok_stop")
    log = n.open_log()
    start, _ = begin(n, log=log)
    start.get()
    host.do("close", log)
    size = len(n.log())
    noisy(lab, n)
    t.check(len(n.log()) > size, "the library uses a descriptor of its own")


@test(secs=16)
def log_full_disk(t):
    """A disk that is full for a while: the node works, and later lines arrive again"""
    lab, n = lone(t)
    os.mkdir("/run/small")
    sh("mount -t tmpfs -o size=128k tmpfs /run/small")
    host = n.launch()
    log = host.do("open", "/run/small/log", os.O_WRONLY | os.O_CREAT | os.O_APPEND)
    start, _ = begin(n, log=log)
    t.need(start.get() is None, "the node starts")
    slowest = noisy(lab, n, lambda: host.status()["log_dropped"] > 50)
    t.check(host.status()["log_dropped"] > 0, "precondition: the disk is full, lines were dropped")
    t.check(slowest < 2, f"the slowest call took {slowest:.1f} s")
    working(lab, n, "full disk")
    with open("/run/small/log", "rb") as f:
        before = f.read()
    with open("/run/small/log", "r+b") as f:
        f.truncate(0)
    c, k, p = n.arguments()
    host.call("bok_reload", c, k, p)
    with open("/run/small/log") as f:
        after = f.read()
    t.outputs += [("log on the small disk", before), ("log afterwards", after.encode())]
    t.check(after and all(x.startswith("time=") for x in after.lstrip("\n").splitlines()), f"whole lines arrive again: {after[:200]!r}")


# --- signals, sleep ---

@test(secs=10)
def signals(t):
    """The library handles no signals: those of the process are called, the node continues"""
    lab, n = lone(t)
    host = n.launch()
    numbers = [signal.SIGHUP, signal.SIGTERM, signal.SIGUSR1, signal.SIGINT]
    for s in numbers:
        host.do("handle", int(s))
    n.config["listen"]["port"] = PORT
    start, _ = begin(n, log=n.open_log())
    t.need(start.get() is None and lab.connected(n, lab.L), "the node runs")
    size = len(n.log())
    for s in numbers:
        os.kill(n.pid, s)
        time.sleep(0.2)
    t.equal(sorted(host.do("handled")), sorted(int(s) for s in numbers), "handlers of the process that were called")
    working(lab, n, "after the signals")
    t.check("eload" not in n.log()[size:], "no reload because of SIGHUP")


@test(secs=16)
def sleep(t):
    """After hours of sleep: no clock warning, the tunnel continues, packets are accepted"""
    lab = Lab(t, "LA", library="A")
    lab.L.offset = lab.A.offset = 0
    lab.start()
    t.need(lab.connected(lab.A, lab.L), "the nodes reach each other")
    stop = lab.A.ping_until_stopped(lab.L, 0.1)
    time.sleep(1)
    for hours in (1, 9):
        # The clocks of all nodes move together, as if the whole network had slept.
        for n in (lab.L, lab.A):
            n.set_clock(hours * 3600, hours * 3600)
        time.sleep(5.5)
    replies = stop()
    t.check(gap(replies) < 1.5, f"pause of {gap(replies):.1f} s")
    for n in (lab.L, lab.A):
        t.equal(n.grep("The local clock was changed"), [], f"clock warnings of {n.name}")
        t.check(n.counters()["bok.rx.opened"] > 4, f"{n.name} accepts sealed packets")


# --- secrets ---

@test(secs=16)
def secrets(t):
    """Keys of every kind in every argument, whole and damaged: none in results, log and error output"""
    lab, n = lone(t)
    host = n.launch()
    c, k, p = n.arguments()
    config, own = json.loads(c), json.loads(p)
    t.add_pem("key of the node", own["key"])
    kinds = planted(t)
    log = n.open_log()
    count = 0
    for name, secret in kinds.items():
        pem = "-----BEGIN" in secret
        # As the content of the arguments.
        attempts = [(secret, k, p), (c, secret, p), (c, k, secret), (c, f"{k}{secret}\n", p), (c, k, json.dumps({**own, "x": secret}))]
        for field in ("ca", "cert", "key"):
            if name != "Nebula key" or field != "key":
                attempts.append((c, k, json.dumps({**own, field: secret})))
            attempts.append((c, k, json.dumps({**own, field: [secret]})))
            attempts.append((json.dumps(put(config, f"pki.{field}", secret)), k, json.dumps({f: v for f, v in own.items() if f != field})))
        attempts.append((c, k, json.dumps(own)[:-3] + secret))
        # In options of all kinds, and as their names.
        for option in ("listen.host", "listen.port", "listen.batch", "tun.dev", "tun.mtu", "tun.unsafe_routes", "tun.routes", "lighthouse.hosts",
                       "lighthouse.advertise_addrs", "lighthouse.interval", "static_host_map", "firewall.inbound", "firewall.conntrack", "logging.level",
                       "logging.format", "relay.relays", "punchy.delay", "handshakes.try_interval", "pki.blocklist", "sshd", "sshd.host_key",
                       "stats.path", "dns", "dns.nameservers", "bok", "bok.junk", "bok.key_file", "bok.public_addrs", "bok.max_datagram",
                       "bok." + secret, "listen." + secret, secret, "cipher"):
            if "." in secret:
                continue
            for value in (secret, [secret], {secret: secret}, {"route": secret, "via": secret}):
                attempts.append((json.dumps(put(config, option, value)), k, p) if option.split(".")[0] in ("bok", "listen", secret, "logging")
                                or not isinstance(value, dict) else (json.dumps(put(put(config, option, 0), option, value)), k, p))
        # YAML that the decoder rejects, and quotes.
        for text in (f"{{{{ {secret} }}}}", f"bok: {{{{ {json.dumps(secret)} }}}}", f"{json.dumps(secret)}: 1\n{json.dumps(secret)}: 2\n",
                     f"bok: {json.dumps(secret)}\n", f"bok: !{secret[:40]!r} x" if not pem else f"bok: |\n  {secret}", f"a: *{secret}"):
            attempts.append((text, k, p))
        for a in attempts:
            count += 1
            host.call("bok_check", *a)
            if count % 9 == 0:
                fd = n.tun()
                if host.call("bok_start", *a, fd, log) is None:
                    host.call("bok_status")
                    host.call("bok_stop")
    # A running node, and reloads that fail or not.
    start, _ = begin(n, log=log)
    t.need(start.get() is None, "the node runs")
    for name, secret in kinds.items():
        for a in ((secret, k, p), (c, secret, p), (c, k, secret), (json.dumps(put(config, "logging.level", secret)), k, p),
                  (json.dumps(put(config, "tun.unsafe_routes", [{"route": secret}])), k, p), (json.dumps(put(config, "relay.relays", [secret])), k, p),
                  (json.dumps(put(config, "static_host_map", {secret: [secret]})), k, p)):
            host.call("bok_reload", *a)
    host.call("bok_status")
    t.need(host.alive(), "the process survived all of them")
    t.note(attempts=count, bytes_searched=sum(len(x[1]) for x in t.outputs) + len(n.log()))
    t.check(count > 300 and len(n.log()) > 1000, "precondition: many attempts, and a log")


def planted(t):
    """Secrets of every kind, freshly made, whole and damaged. All are registered for the search."""
    key = t.add_key(wire.Key())
    out = {"network key": key.text, "network key without prefix": key.text[5:]}
    commands = {"Nebula key": [t.bok_cert, "keygen", "-out-key", t.path("n.key"), "-out-pub", t.path("n.pub")],
                "Nebula P256 key": [t.bok_cert, "keygen", "-curve", "P256", "-out-key", t.path("p.key"), "-out-pub", t.path("p.pub")],
                "Nebula CA key": [t.bok_cert, "ca", "-name", "x", "-out-key", t.path("c.key"), "-out-crt", t.path("c.crt")],
                "SSH key": ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "x", "-f", t.path("s.key")],
                "EC key": ["ssh-keygen", "-q", "-t", "ecdsa", "-m", "PEM", "-N", "", "-C", "x", "-f", t.path("e.key")]}
    for name, command in commands.items():
        r = t.run(*command)
        t.need(r.returncode == 0, f"{name}: {r.err}")
        with open(command[command.index("-out-key") + 1] if "-out-key" in command else command[-1]) as f:
            pem = t.add_pem(name, f.read())
        out[name] = pem
    for name in ("Nebula key", "SSH key", "EC key"):
        pem = out[name]
        out[name + ", escaped"] = pem.replace("\n", "\\n")
        out[name + ", escaped twice"] = pem.replace("\n", "\\\\n")
        out[name + ", CRLF"] = pem.replace("\n", "\r\n")
        out[name + ", end missing"] = pem[:pem.index("-----END")]
        out[name + ", cut in the last line"] = pem[:pem.index("-----END") + 9]
        # A block of another kind without an end must not swallow the beginning of the key.
        damaged = "-----BEGIN NEBULA CERTIFICATE V2-----\nMIIBAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n" + pem
        out[name + ", behind a damaged block"] = damaged
        out[name + ", behind a damaged block, escaped"] = damaged.replace("\n", "\\n")
    return out
