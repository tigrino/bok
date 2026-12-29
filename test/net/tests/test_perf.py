"""Speed compared with plain Nebula. Runs alone: run --perf"""
import os
import re
import statistics

from harness import test
from lab import Lab

ROUNDS = 7


def measure(t, nodes, isolated, **config):
    """Two labs in one test would share addresses, so both kinds of nodes use the same one in turn."""
    load = os.getloadavg()[0]
    if load > os.cpu_count() / 4:
        t.skip(f"other programs keep the machine busy, load {load:.0f}")
    lab = Lab(t, nodes, isolated=isolated, capture=False).configure(config)
    results = {"nebula": [], "bok": []}
    latency = {"nebula": [], "bok": []}
    served = False
    for round_ in range(ROUNDS):
        # Alternating order cancels a slow drift of the machine.
        for kind in ("nebula", "bok") if round_ % 2 else ("bok", "nebula"):
            for n in lab.nodes.values():
                n.binary, n.plain = getattr(t, kind), kind == "nebula"
            lab.start()
            t.need(lab.connected(lab.A, lab.B), f"{kind}: the nodes reach each other")
            if not served:
                lab.B.serve()
                served = True
            lab.A.speed(lab.B, 0.5)
            results[kind].append(lab.A.speed(lab.B, 3))
            out = lab.A.sh(f"ping -q -i 0.002 -c 800 {lab.B.vpn}")
            latency[kind].append(float(re.search(r"= [\d.]+/([\d.]+)", out)[1]) * 1000)
            for n in lab.nodes.values():
                n.stop()
    speed = {k: statistics.median(v) for k, v in results.items()}
    change = [b / n * 100 - 100 for b, n in zip(results["bok"], results["nebula"])]
    spread = statistics.stdev(change) / len(change) ** 0.5
    t.note(nebula_mbit=round(speed["nebula"]), bok_mbit=round(speed["bok"]),
           change_percent=round(statistics.median(change), 1), standard_error=round(spread, 1),
           nebula_us=round(statistics.median(latency["nebula"])), bok_us=round(statistics.median(latency["bok"])),
           rounds=[results["nebula"], results["bok"]])
    return statistics.median(change), spread, statistics.median(latency["bok"]) - statistics.median(latency["nebula"])


def judge(t, limit, change, spread, latency):
    # No verdict is better than a wrong one. A skipped test does not count as passed.
    if spread >= 4:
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
