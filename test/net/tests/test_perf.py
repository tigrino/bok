"""Speed compared with plain Nebula, and with Bok 1.0.0. Runs alone: run --perf"""
import os
import re
import statistics

from harness import test
from lab import Lab
from library import Host
from phone import App
from test_names import program
from test_names_node import supported

ROUNDS = 7


def measure(t, nodes, isolated, **config):
    """Two labs in one test would share addresses, so both kinds of nodes use the same one in turn."""
    idle(t)
    lab = Lab(t, nodes, isolated=isolated, capture=False).configure(config)

    def start(kind):
        for n in lab.nodes.values():
            n.binary, n.plain = getattr(t, kind), kind == "nebula"
        lab.start()
    return alternate(t, lab, start, "nebula", "bok", lab.A, lab.B)


def idle(t):
    load = os.getloadavg()[0]
    if load > os.cpu_count() / 4:
        t.skip(f"other programs keep the machine busy, load {load:.0f}")


def alternate(t, lab, start, old, new, a, b):
    """Speed from a to b with two kinds of nodes in turn. start(kind) starts all nodes."""
    results, latency, served = {old: [], new: []}, {old: [], new: []}, False
    for round_ in range(ROUNDS):
        # Alternating order cancels a slow drift of the machine.
        for kind in (old, new) if round_ % 2 else (new, old):
            start(kind)
            t.need(lab.connected(a, b), f"{kind}: the nodes reach each other")
            if not served:
                b.serve()
                served = True
            a.speed(b, 0.5)
            results[kind].append(a.speed(b, 3))
            out = a.sh(f"ping -q -i 0.002 -c 800 {b.vpn}")
            latency[kind].append(float(re.search(r"= [\d.]+/([\d.]+)", out)[1]) * 1000)
            for n in lab.nodes.values():
                n.stop()
    speed = {k: statistics.median(v) for k, v in results.items()}
    change = [y / x * 100 - 100 for y, x in zip(results[new], results[old])]
    spread = statistics.stdev(change) / len(change) ** 0.5
    t.note(**{f"{k}_mbit": round(v) for k, v in speed.items()}, change_percent=round(statistics.median(change), 1), standard_error=round(spread, 1),
           **{f"{k}_us": round(statistics.median(v)) for k, v in latency.items()}, rounds=[results[old], results[new]])
    return statistics.median(change), spread, statistics.median(latency[new]) - statistics.median(latency[old])


def judge(t, limit, change, spread, latency, noise=4):
    # No verdict is better than a wrong one. A skipped test does not count as passed.
    if spread >= noise:
        t.skip(f"the machine is too busy for a judgement, standard error {spread:.1f}%")
    t.check(change > -limit, f"throughput changed by {change:.1f}%, the limit is -{limit}%")
    t.check(latency < 60, f"latency grew by {latency:.0f} microseconds")


@test(secs=90, timeout=240, cost=99, default=False)
def direct(t):
    """Direct tunnel with default settings: less than 5% slower than plain Nebula"""
    judge(t, 5, *measure(t, "LAB", ""))


@test(secs=90, timeout=240, cost=99, default=False)
def offloads(t):
    """Direct tunnel with UDP and tun offloads: less than 5% slower"""
    judge(t, 5, *measure(t, "LAB", "", listen={"udp_offloads": True}, tun={"use_offloads": True}))


@test(secs=100, timeout=240, cost=99, default=False)
def relayed(t):
    """Through a relay: no goal in the documents, 18% measured there. Fails above 30%"""
    judge(t, 30, *measure(t, "LARB", "AB"))


@test(secs=90, timeout=240, cost=99, default=False, previous=True)
def names_lighthouse(t):
    """A lighthouse that hands out names: at most 2% slower than 1.0.0 (D 15.14)"""
    if not t.previous:
        t.skip("there is no tag v1.0.0 to build the previous version from")
    program(t)
    idle(t)
    lab = Lab(t, "LA", capture=False)

    def start(kind):
        lab.L.binary = t.bok if kind == "present" else f"{t.previous}/bin/bok"
        lab.start()
    judge(t, 2, *alternate(t, lab, start, "previous", "present", lab.A, lab.L), noise=1)


@test(secs=90, timeout=240, cost=99, default=False, library=True, previous=True)
def names_library(t):
    """The library with lookups: at most 2% slower than 1.0.0 with bok_start (D 15.14)"""
    if not t.previous:
        t.skip("there is no tag v1.0.0 to build the previous version from")
    idle(t)
    lab = Lab(t, "LA", library="A", capture=False)
    present, node = t.libbok, lab.A
    supported(t, Host(t))
    app = App(t)

    def start(kind):
        lab.L.start()
        node.host, t.libbok = None, present if kind == "present" else f"{t.previous}/libbok/libbok.so"
        if kind == "previous":
            return node.start()
        host = node.launch()
        config, keys, pki = node.arguments()
        error = host.call("bok_start_names", config, keys, pki, None, node.tun(), -1, app.connect(host))
        t.need(error is None, f"bok_start_names: {error}")
    judge(t, 2, *alternate(t, lab, start, "previous", "present", node, lab.L), noise=1)
