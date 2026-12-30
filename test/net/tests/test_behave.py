"""Operation: recovery, key rotation, address changes, clocks, load."""
import os
import re
import signal
import time

import observer
import wire
from harness import test
from lab import PORT, Lab, gap, sh


# --- crashes and clean ends ---

def crash(t, public, phase, limit):
    lab = Lab(t, net="pub" if public else "doc")
    if public:
        lab.public("L", "A", "B")
    lab.start()
    t.need(lab.connected(lab.A, lab.B), "the nodes reach each other")
    ping = lab.A.ping_background(lab.B, limit + 16, 0.1)
    time.sleep(5 + phase)
    crashed = time.time()
    lab.B.kill()
    time.sleep(0.2)
    lab.B.start()
    replies = ping.join()
    longest = gap(replies, crashed - 4, crashed + limit + 8)
    t.note(interruption=round(longest, 1))
    t.check(longest < limit, f"interruption of {longest:.1f} s, the limit is {limit} s")
    t.check(longest > 0.15, "precondition: the crash interrupted the tunnel")


# The architecture measured 7 to 11 s with a routable public address and 17 to 20 s without.
@test(secs=36)
def crash_public(t):
    """A node with a routable public address crashes and restarts: back within 13 s"""
    crash(t, True, 0, 13)


@test(secs=36)
def crash_public_other_phase(t):
    """The same with the crash at another point of Nebula's timers"""
    crash(t, True, 2.5, 13)


@test(secs=44, cost=0)
def crash_private(t):
    """The same without a routable address: back within 22 s"""
    crash(t, False, 1.3, 22)


@test(secs=14)
def clean_stop(t):
    """SIGTERM: exit code 0, Goodbye, peers are told, and a restarted node is reached at once"""
    lab = Lab(t).start()
    t.need(lab.connected(lab.A, lab.B), "the nodes reach each other")
    log, since, start = len(lab.A.log()), time.time(), time.monotonic()
    t.equal(lab.B.stop(), 0, "exit code after SIGTERM")
    t.check(time.monotonic() - start < 5, f"the end took {time.monotonic() - start:.1f} s")
    t.check(lab.B.grep("Goodbye"), "the log ends with Goodbye")
    t.check(not os.path.exists(lab.B.socket), "the control socket was removed")
    time.sleep(0.3)
    seen = observer.kinds(lab.decode(lab.capture.select(src=lab.B.addr, since=since)))
    t.check(seen["close"] >= 2, f"sealed close packets to both peers: {dict(seen)}")
    t.check(lab.A.grep("Close tunnel received", log), "the peer closed the tunnel")
    lab.B.start()
    start = time.monotonic()
    t.check(lab.connected(lab.A, lab.B), "the node is reachable again")
    t.note(back_after=round(time.monotonic() - start, 1))
    t.check(time.monotonic() - start < 6, "reachable again within 6 s")


@test(secs=16)
def repeated_restarts(t):
    """Starts and stops under traffic, with one and four routines and with offloads"""
    lab = Lab(t).start()
    ping = lab.A.ping_background(lab.B, 14, 0.02)
    for n in range(8):
        lab.B.config.update(routines=1 + n % 2 * 3)
        lab.B.config["listen"]["udp_offloads"] = n % 4 > 1
        code = lab.B.stop(signal.SIGINT if n % 3 == 1 else signal.SIGTERM, 6)
        t.equal(code, 0, f"exit code of run {n + 1}")
        lab.B.start()
        time.sleep(0.3)
    ping.join()
    t.check(lab.connected(lab.A, lab.B), "the nodes reach each other afterwards")


# --- keys ---

def rotate(t, nodes, isolated=""):
    lab = Lab(t, nodes, isolated=isolated).start()
    a, b, old, new = lab.A, lab.B, lab.key, wire.Key()
    t.need(lab.connected(a, b), "the nodes reach each other")
    stop = a.ping_until_stopped(b)
    time.sleep(1.5)
    for step, keys in enumerate(([old, new], [new, old], [new]), 1):
        for n in lab.nodes.values():
            n.keys = keys
            n.reload()
            shown = n.status()["keys"]
            t.equal([(k["fingerprint"], k["sending"]) for k in shown],
                    [(k.fingerprint, k is keys[0]) for k in keys], f"keys of {n.name} after pass {step}")
            time.sleep(0.4)
        time.sleep(0.6)
        if step == 1:
            t.equal([n.counters()["key." + new.fingerprint] for n in lab.nodes.values()],
                    [0] * len(nodes), "packets with the new key while nobody sends with it")
        if step == 2:
            passed = time.time()
            t.check(b.counters()["key." + new.fingerprint] > 0, "packets with the new key arrive")
    time.sleep(1)
    replies = stop()
    longest = gap(replies)
    t.note(longest_gap=round(longest, 2), replies=len(replies))
    t.check(longest < 0.6, f"pause of {longest:.2f} s during the rotation")
    late = lab.capture.select(since=passed)
    observer.check_datagrams(t, lab, late, [new])
    recorded = [p.data for p, _ in lab.decode(lab.capture.select(dst=b.addr, until=passed), [old])]
    before = b.counters()["bok.drop.foreign"]
    t.equal(len(lab.attack(b, recorded)), 0, "replies to packets with the old key")
    t.equal(b.counters()["bok.drop.foreign"] - before, len(recorded), "packets with the old key are foreign now")
    t.check(len(recorded) > 40 and len(replies) > 100, "precondition: packets with the old key, and many pings")


@test(secs=20)
def rotation(t):
    """Key rotation in three passes by SIGHUP, under traffic, without a pause"""
    rotate(t, "LAB")


@test(secs=20)
def rotation_relayed(t):
    """The same through a relay"""
    rotate(t, "LARB", "AB")


@test(secs=24)
def rotation_new_handshakes(t):
    """New tunnels between nodes that are one pass apart, in all three passes"""
    lab = Lab(t).start()
    old, new = lab.key, wire.Key()
    passes = [[old], [old, new], [new, old], [new]]
    for step, (before, after) in enumerate(zip(passes, passes[1:]), 1):
        for behind, ahead in ((lab.B, lab.A), (lab.A, lab.B)):
            lab.L.keys, ahead.keys, behind.keys = after, after, before
            lab.L.reload()
            for n in (ahead, behind):
                n.stop()
                n.start()
            t.check(lab.connected(lab.A, lab.B, 12), f"new tunnel in pass {step}, {behind.name} is still behind")


@test(secs=36)
def rotation_offline_node(t):
    """A node that missed the rotation is cut off until it gets the new key"""
    lab = Lab(t, "LABC").start()
    t.need(lab.connected(lab.A, lab.C), "the nodes reach each other")
    old, new = lab.key, wire.Key()
    lab.C.stop()
    for keys in ([old, new], [new, old], [new]):
        for n in (lab.L, lab.A, lab.B):
            n.keys = keys
            n.reload()
    lab.C.start()
    before = lab.L.counters()["bok.drop.foreign"]
    t.check(not lab.connected(lab.C, lab.A, 8), "the node with the old key is cut off")
    t.check(lab.L.counters()["bok.drop.foreign"] > before, "its packets are foreign")
    lab.C.keys = [new]
    lab.C.reload()
    t.check(lab.connected(lab.C, lab.A, 20), "it is back after a reload with the new key")


# --- addresses and networks ---

@test(secs=22)
def address_change(t):
    """The tunnel follows a node that changes its address"""
    lab = Lab(t).start()
    t.need(lab.connected(lab.A, lab.B), "the nodes reach each other")
    start = time.time()
    ping = lab.A.ping_background(lab.B, 14, 0.1)
    time.sleep(3)
    lab.ip("A", ["addr del 192.0.2.1/24 dev e0", "addr add 192.0.2.77/24 dev e0"])
    replies = ping.join()
    longest = gap(replies, start, start + 13.5)
    t.note(longest_gap=round(longest, 1))
    t.check(lab.capture.select(src="192.0.2.77", dst=lab.B.addr), "packets come from the new address")
    t.check(longest < 8, f"interruption of {longest:.1f} s")


@test(secs=30)
def plain_nebula(t):
    """Bok and plain Nebula with the same certificates: no tunnel, no answer, no hang"""
    lab = Lab(t, plain="B").start()
    attempts = [lab.A.ping_background(lab.B, 9, 0.3), lab.B.ping_background(lab.A, 9, 0.3)]
    t.equal([len(p.join()) for p in attempts], [0, 0], "replies between A (Bok) and B (plain Nebula)")
    to_b = lab.capture.select(src=(lab.L.addr, lab.A.addr), dst=lab.B.addr)
    # Nobody asked A for B's address, since the Bok lighthouse does not know it.
    t.equal(len(to_b), 0, "answers of Bok nodes to plain Nebula")
    t.check(len(lab.capture.select(src=lab.B.addr, dst=lab.L.addr)) > 5, "precondition: B tried to reach the lighthouse")
    t.check(lab.L.counters()["bok.drop.foreign"] > 5, "its packets are counted as foreign")
    t.check(lab.connected(lab.A, lab.L), "Bok nodes are not disturbed")
    for n in (lab.A, lab.L):
        t.equal(n.stop(), 0, f"exit code of {n.name}")


@test(secs=24)
def plain_nebula_lighthouse(t):
    """A Bok node with a plain Nebula lighthouse, and direct contact in both directions"""
    lab = Lab(t, plain="LB")
    lab.A.config["static_host_map"][lab.B.vpn] = [f"{lab.B.addr}:{PORT}"]
    lab.B.config["static_host_map"][lab.A.vpn] = [f"{lab.A.addr}:{PORT}"]
    lab.start()
    attempts = [lab.A.ping_background(lab.B, 8, 0.3), lab.B.ping_background(lab.A, 8, 0.3),
                lab.A.ping_background(lab.L, 8, 0.3)]
    t.equal([len(p.join()) for p in attempts], [0, 0, 0], "replies")
    t.check(lab.capture.select(src=lab.B.addr, dst=lab.A.addr), "precondition: B sent handshakes to A")
    t.check(lab.capture.select(src=lab.A.addr, dst=lab.B.addr), "precondition: A sent handshakes to B")
    t.check(lab.A.counters()["bok.drop.foreign"] > 5, "packets of plain nodes are foreign")
    t.check(lab.A.grep("Handshake timed out"), "Nebula reports a timeout")
    t.equal(lab.A.stop(), 0, "exit code")


@test(secs=16)
def missing_public_address(t):
    """A peer that uses an address missing from public_addrs cannot connect, and the log says why"""
    lab = Lab(t)
    lab.L.config["bok"]["public_addrs"] = ["192.0.2.99"]
    lab.start()
    t.check(not lab.connected(lab.A, lab.L, 5), "no connection")
    t.check(lab.L.counters()["bok.drop.destination"] > 0, "counted")
    t.check(lab.L.grep("not in bok.public_addrs"), "logged")
    lab.public("L").L.reload()
    t.check(lab.connected(lab.A, lab.L, 20), "connected after the correction and a reload")


@test(secs=12)
def names_like_keys(t):
    """The filter for keys changes no working configuration: a computer named bok1, groups that look like keys"""
    lab = Lab(t)
    # A lighthouse named bok1, whose port is a number: bok1:4000 is an address, not a key.
    sh("mount -t tmpfs -o mode=755 tmpfs /etc && echo '192.0.2.10 bok1' >/etc/hosts")
    group = "aB3" + "x/Y+z" * 8
    r = t.run(t.bok_cert, "sign", "-ca-crt", f"{t.pki}/ca.crt", "-ca-key", f"{t.pki}/ca.key", "-name", "bok1:abc", "-networks",
              "10.20.30.1/24", "-groups", f"{group},bok1:4x", "-out-crt", t.path("a.crt"), "-out-key", t.path("a.key"))
    t.need(r.returncode == 0, f"a certificate with such names: {r.err}")
    lab.A.config["pki"].update(cert=t.path("a.crt"), key=t.path("a.key"))
    lab.L.config["listen"]["port"] = 4000
    for n in (lab.A, lab.B):
        n.config["static_host_map"] = {lab.L.vpn: ["bok1:4000"]}
    base = {"port": "any", "proto": "icmp"}
    for name, rule in (("group", {**base, "group": group}), ("groups", {**base, "groups": [group, "bok1:4x"]}), ("host", {**base, "host": "bok1:abc"}),
                       ("ca_name", {**base, "ca_name": "example-authority", "host": "bok1:abc"})):
        lab.B.config["firewall"]["inbound"] = [rule]
        if not lab.B.starts:
            lab.start()
            t.need(lab.connected(lab.A, lab.L), "the lighthouse is found at bok1:4000")
        else:
            lab.B.reload()
        t.check(lab.connected(lab.A, lab.B), f"a rule with {name} still matches")
        t.check(not lab.L.ping(lab.B, 1, 0.3), f"precondition: the rule with {name} admits nobody else")


@test(secs=16, library=True)
def many_dns_addresses(t):
    """Of a name with many addresses, only the 8 lowest are used, and always the same ones when the
    server changes their order. Program (A) and library (C)"""
    lab = Lab(t, "LAC", library="C")
    everything = [f"198.51.100.{i}" for i in (200, 30, 4, 77, 9, 150, 12, 101, 55, 3, 240, 18, 66, 91, 8)]
    lowest = sorted(everything, key=lambda x: int(x.split(".")[3]))[:8]
    few = [f"203.0.113.{i}" for i in range(1, 9)]
    lab.ip("X", [f"addr add {a}/32 dev e0" for a in everything + few])
    lab.inside("X", lambda: lab.sink(PORT))
    asked = lab.dns({"many.example.com": everything, "few.example.com": few})
    nodes = (lab.A, lab.C)
    for n in nodes:
        n.sh("sh -c 'ip route add 198.51.100.0/24 dev e0; ip route add 203.0.113.0/24 dev e0'")
        n.config["static_host_map"].update({"10.20.30.77": [f"many.example.com:{PORT}"], "10.20.30.78": [f"few.example.com:{PORT}"]})
    lab.A.config["static_map"] = {"cadence": "1s"}  # the library allows 10 s at least
    lab.start()
    time.sleep(1)
    pings = [n.ping_background(x, 9, 0.5) for x in ("10.20.30.77", "10.20.30.78") for n in nodes]
    [p.join() for p in pings]
    t.note(queries=asked.count("many.example.com"))
    t.check(asked.count("many.example.com") >= 6, f"precondition: the name was looked up often: {asked.count('many.example.com')}")
    for n in nodes:
        used = {p.dst for p in lab.capture.select(src=n.addr) if p.dport == PORT}
        t.equal(sorted(used & set(everything)), sorted(lowest), f"{n.name}: addresses of the large answer that get packets")
        t.equal(sorted(used & set(few)), sorted(few), f"{n.name}: all 8 addresses of the other name are used")
    changes = lab.A.grep("DNS results changed")
    t.check(len(changes) <= 2, f"a different order is no change, which Nebula would log each time: {len(changes)} lines")


@test(secs=16)
def full_mesh(t):
    """Five nodes, everybody reaches everybody, all with public_addrs"""
    lab = Lab(t, "LARBC").public("L", "A", "R", "B", "C").start()
    nodes = list(lab.nodes.values())
    t.check(all(lab.connected(a, b) for a in nodes for b in nodes if a is not b), "all 20 directions")
    t.equal([n.counters()["bok.drop.destination"] for n in nodes], [0] * 5, "wrong destinations")


@test(secs=16)
def mtu_sweep(t):
    """Every packet size up to the MTU passes in both directions, none grows"""
    lab = Lab(t).start()
    t.need(lab.connected(lab.A, lab.B), "the nodes reach each other")
    missing = []
    for first in range(0, 1273, 212):
        for a, b in ((lab.A, lab.B), (lab.B, lab.A)):
            last = min(first + 211, 1272)
            out = a.sh(f"sh -c 'for s in $(seq {first} {last}); do "
                       f"ping -n -q -M do -c 1 -W 1 -s $s {b.vpn} >/dev/null || echo $s; done'", False)
            missing += out.split()
    t.equal(missing, [], "ping sizes without a reply")
    t.equal(max(len(p.data) for p in lab.capture.packets), 1332, "the largest datagram at MTU 1300")
    t.check("message too long" in lab.A.sh(f"ping -M do -c 1 -W 1 -s 1273 {lab.B.vpn} 2>&1", False).lower(),
            "one byte more exceeds the MTU")


@test(secs=16, cost=2)
def jumbo(t):
    """tun.mtu of 8900 on a network with large frames, direct and with a relay in between"""
    lab = Lab(t, "LARB", isolated="AB", mtu=9100).configure({"tun": {"mtu": 8900}}).start()
    t.need(lab.connected(lab.A, lab.B), "the nodes reach each other")
    for a, b, size in ((lab.A, lab.L, 8932), (lab.A, lab.B, 8932 + 32)):
        t.check(len(a.ping(b, 2, 0.1, 8872, "-M do")) > 10, "pings of the full size")
        b.serve()
        t.equal(a.transfer(b, 20_000_000), "ok", "TCP transfer")
        t.equal(max(len(p.data) for p in lab.capture.packets), size, "the largest datagram")


# --- clocks ---

def wrong_clock(t, offset):
    """All nodes start together. A node rejects what seems older than its own start, so a
    difference of 100 s delays the connection by up to that time (architecture, 5.6)."""
    lab = Lab(t)
    lab.B.offset = offset
    lab.start()
    return lab


@test(secs=130, cost=0)
def clock_100_ahead(t):
    """A clock that is 100 s ahead works, after a delay of at most the difference"""
    lab, start = wrong_clock(t, 100), time.monotonic()
    t.check(lab.connected(lab.A, lab.B, 125), "the nodes reach each other")
    t.note(connected_after=round(time.monotonic() - start))
    observer.check_datagrams(t, lab, lab.capture.packets)


@test(secs=130, cost=0)
def clock_100_behind(t):
    """A clock that is 100 s behind works, after a delay of at most the difference"""
    lab, start = wrong_clock(t, -100), time.monotonic()
    t.check(lab.connected(lab.A, lab.B, 125), "the nodes reach each other")
    t.note(connected_after=round(time.monotonic() - start))
    observer.check_datagrams(t, lab, lab.capture.packets)


def far_off(t, offset):
    lab = wrong_clock(t, offset)
    t.check(not lab.connected(lab.A, lab.B, 12), "no connection")
    t.check(lab.L.counters()["bok.drop.time"] > 0, "the lighthouse counts wrong times")
    line = (lab.L.grep("Dropped a packet with a wrong time") or [""])[0]
    m = re.search(r"seconds=(-?\d+)", line)
    t.check(m and abs(int(m[1]) - offset) <= 2, f"the log names the difference: {line}")
    t.check(len(lab.L.grep("Dropped a packet with a wrong time")) == 1, "one line per minute")
    lab.B.set_clock(0)
    t.check(lab.connected(lab.A, lab.B, 25), "connected after the clock was corrected")


@test(secs=40)
def clock_300_ahead(t):
    """A clock that is 300 s ahead cannot connect, is counted and logged, and recovers"""
    far_off(t, 300)


@test(secs=40)
def clock_300_behind(t):
    """A clock that is 300 s behind cannot connect, is counted and logged, and recovers"""
    far_off(t, -300)


@test(secs=20)
def clock_steps(t):
    """Steps of a running clock are logged once with their size and do not disturb the tunnel"""
    lab = Lab(t)
    lab.A.offset = 0
    lab.start()
    t.need(lab.connected(lab.A, lab.B), "the nodes reach each other")
    start = time.time()
    ping = lab.A.ping_background(lab.B, 14, 0.1)
    time.sleep(1)
    lab.A.set_clock(1)
    time.sleep(5.5)  # the next sealed packet arrives within lighthouse.interval
    t.equal(lab.A.grep("The local clock was changed"), [], "a step of 1 s is not logged")
    lab.A.set_clock(31)
    time.sleep(5.5)
    lines = lab.A.grep("The local clock was changed")
    m = re.search(r"seconds=(-?\d+)", (lines or [""])[0])
    t.check(len(lines) == 1 and "level=WARN" in lines[0] and m and 29 <= int(m[1]) <= 31, f"a step of 30 s: {lines}")
    lab.A.set_clock(-20)
    replies = ping.join()
    t.check(gap(replies, start, start + 13) < 1, "the tunnel continued")


@test(secs=18)
def sleep(t):
    """After hours of sleep: no clock warning, the tunnel continues, nonces have expired"""
    lab = Lab(t).configure({"tun": {"dev": "vpn0"}})
    for n in lab.nodes.values():
        n.offset = 0
    lab.start()
    t.need(lab.connected(lab.A, lab.B), "the nodes reach each other")
    dest = wire.dest_hash(lab.B.addr, PORT)
    time.sleep(1.2)
    lab.send(lab.B, [lab.key.seal(wire.header(15), dest, time.time()) for _ in range(300)])
    before = lab.B.counters()["bok.nonces"]
    t.check(before >= 300, f"precondition: nonces in the cache: {before}")
    stop = lab.A.ping_until_stopped(lab.B, 0.1)
    for hours in (0.5, 9):
        # The clocks of all nodes move together, as if the whole network had slept.
        for n in lab.nodes.values():
            n.set_clock(hours * 3600, hours * 3600)
        time.sleep(5.5)  # the next sealed packet arrives within lighthouse.interval
    after = lab.B.counters()["bok.nonces"]
    t.check(after < 60, f"the nonces have expired during the sleep: {before} before, {after} after")
    replies = stop()
    t.check(gap(replies) < 1.5, f"pause of {gap(replies):.1f} s")
    for n in lab.nodes.values():
        t.equal(n.grep("The local clock was changed"), [], f"clock warnings of {n.name}")


@test(secs=8)
def sleep_start_check(t):
    """Sleep does not move the calculated start: a packet from a slow clock is accepted afterwards"""
    lab = Lab(t, "L")
    lab.L.offset = 0
    lab.start()
    time.sleep(1.2)

    def packet(age):
        return lab.key.seal(wire.header(15), wire.dest_hash(lab.L.addr, PORT), lab.L.now() - age)
    before = lab.L.counters()
    lab.send(lab.L, [packet(60)])
    time.sleep(0.2)
    middle = lab.L.counters()
    t.equal(middle["bok.drop.time"] - before["bok.drop.time"], 1, "a packet that is 60 s old, 1 s after the start")
    lab.L.set_clock(600, 600)
    lab.send(lab.L, [packet(60)])
    time.sleep(0.2)
    after = lab.L.counters()
    t.equal((after["bok.rx.opened"] - middle["bok.rx.opened"], after["bok.drop.time"] - middle["bok.drop.time"]), (1, 0),
            "a packet that is 60 s old, after 10 minutes of sleep")


# --- load ---

@test(secs=24, cost=6)
def flood(t):
    """A flood of foreign packets: bounded memory, no log flood, tunnel stays, normal again after"""
    lab = Lab(t, capture=False).configure({"logging": {"level": "debug"}})
    lab.start()
    b = lab.B
    t.need(lab.connected(lab.A, b), "the nodes reach each other")
    time.sleep(1)
    memory, log, before = b.memory(), len(b.log()), b.counters()
    ping = lab.A.ping_background(b, 12, 0.05)
    sent = [lab.flood(mode, b, 9, processes=2) for mode in ("random", "header")]
    peak = memory
    for _ in range(16):
        time.sleep(0.5)
        peak = max(peak, b.memory())
    total = sum(s.join() for s in sent)
    replies = ping.join()
    after = b.counters()
    lines = b.grep("Dropped a packet that is not from this network", log)
    foreign = after["bok.drop.foreign"] - before["bok.drop.foreign"]
    t.note(sent=total, received=foreign, memory_before=round(memory), memory_peak=round(peak),
           pings_answered=len(replies))
    t.check(foreign > 100_000, f"precondition: a real flood, {foreign} packets arrived")
    t.check(peak - memory < 40, f"memory grew from {memory:.0f} to {peak:.0f} MiB")
    t.check(1 <= len(lines) <= 2, f"log lines about foreign packets: {len(lines)}")
    t.check(len(b.log()) - log < 200_000, "size of the log")
    t.equal(after["bok.nonces"] - before["bok.nonces"] < 20, True, "foreign packets do not enter the replay cache")
    t.check(len(lab.A.ping(b, 3, 0.1)) > 20, "the tunnel works after the flood")
    t.equal(lab.A.grep("Handshake timed out"), [], "the tunnel was not lost")


@test(secs=70, cost=7, timeout=200)
def full_replay_cache(t):
    """More than 2^20 valid sealed packets: the cache stays bounded and the node keeps working"""
    lab = Lab(t, "LA", capture=False).start()
    node = lab.L
    memory, limit = node.memory(), 1 << 20
    key = lab.key.text + "\n"
    first = lab.key.seal(wire.header(15), wire.dest_hash(node.addr, PORT), time.time() + 60)
    time.sleep(1.1)
    lab.send(node, [first, first])
    base = node.counters()
    t.equal(base["bok.drop.replayed"], 1, "a copy is recognised before the flood")
    rounds, peak = 0, memory
    while node.counters()["bok.rx.opened"] < limit * 1.12 and rounds < 8:
        rounds += 1
        job = lab.flood("sealed", node, 60_000, 9_000, processes=5, input=key)
        job.join()
        peak = max(peak, node.memory())
        c = node.counters()
        t.check(c["bok.nonces"] <= limit, f"entries in the cache: {c['bok.nonces']}")
    c = node.counters()
    lines = node.grep("Replay cache is full")
    t.note(opened=c["bok.rx.opened"], nonces=c["bok.nonces"], memory_before=round(memory), memory_peak=round(peak))
    t.need(c["bok.rx.opened"] > limit, "precondition: more packets than the cache can hold")
    t.check(1 <= len(lines) <= 2 and "level=WARN" in lines[0], f"the log says that the cache is full: {lines}")
    t.check(peak - memory < 160, f"memory grew from {memory:.0f} to {peak:.0f} MiB")
    lab.send(node, [first])
    t.equal(node.counters()["bok.drop.replayed"] - c["bok.drop.replayed"], 0,
            "the oldest entries are gone, as the architecture says")
    late = lab.key.seal(wire.header(15), wire.dest_hash(node.addr, PORT), time.time())
    lab.send(node, [late, late])
    t.equal(node.counters()["bok.drop.replayed"] - c["bok.drop.replayed"], 1, "new copies are still recognised")
    t.check(lab.connected(lab.A, node), "peers still reach the node")


@test(secs=272, timeout=330, cost=0)
def long_run(t):
    """Four and a half minutes of steady traffic, beyond the life of a nonce"""
    lab = Lab(t).start()
    t.need(lab.connected(lab.A, lab.B), "the nodes reach each other")
    start = time.time()
    ping = lab.A.ping_background(lab.B, 262, 0.1)
    nonces, memory = [], []
    for _ in range(25):
        time.sleep(10)
        nonces.append(lab.L.counters()["bok.nonces"])
        memory.append(lab.L.memory())
    replies = ping.join()
    longest = gap(replies, start, start + 261)
    decoded = observer.check_datagrams(t, lab, lab.capture.packets)
    observer.check_padding(t, decoded, minimum=80)
    observer.check_stranger(t, lab.capture.packets, 4000)
    opened = lab.L.counters()["bok.rx.opened"]
    t.note(longest_gap=round(longest, 2), nonces=nonces[::6], opened=opened, memory=[round(memory[0]), round(memory[-1])],
           kinds=dict(observer.kinds(decoded)))
    t.check(longest < 1, f"pause of {longest:.1f} s")
    t.check(nonces[-1] < opened, f"nonces expire: {nonces[-1]} of {opened} are left")
    t.check(memory[-1] < memory[1] + 15, f"memory: {memory[1]:.0f} to {memory[-1]:.0f} MiB")
    t.equal(lab.A.grep("Handshake message sent.*10.20.30.2")[1:], [], "repeated handshakes")
