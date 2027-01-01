"""The program bok notices changes of the network by itself and reconnects, as the library does after bok_rebind. Servers,
where much changes that does not concern them, stay quiet. Helpers and scenarios are those of test_rebind.py.

The notebook N has the VPN address of the phone there, 10.20.30.70. Nobody tells it anything."""
import json
import os
import re
import subprocess
import sys
import time

import wire
from harness import test
from home import AWAY, HOME, HOME_ROUTER
from lab import Background, HERE
from library import Host, base_config, put, sign
from test_config import BOK_LINE, KEYED, Checker
from test_rebind import (AT_HOME, ELSEWHERE, HANDSHAKES, INTERVAL, OBSERVED, USED, WITHOUT_CALL, Pings, begin, both,
                         first_packets, handshakes, judge, network, way)

# Limits
NOTICED = 5.0       # seconds from the moment at which the new network can be used to the first reply
GAP = 4             # seconds without any network
OLD_PAUSE = 12      # seconds. Without the function it takes at least so long, from the change
QUIET = 20          # seconds without handshakes after the events on a server
CPU = 1.0           # seconds of processor time for more than a thousand events
LINES = 20          # new lines in the log for them

NOTEBOOK = {"N": (70, *AT_HOME)}


def prepare(t, kind, place=AT_HOME, expected="private", **options):
    net = network(t, kind, user="N", more=NOTEBOOK, **options)
    begin(net, place, expected)
    return net


def observe(t, net, change):
    """change returns the time from which the new network can be used."""
    pings = both(net)
    time.sleep(3)
    marked = len(net.N.log())
    moved = change()
    time.sleep(moved + OBSERVED - time.time())
    [p.end() for p in pings]
    judge(t, pings, moved, limit=NOTICED)
    # One change consists of several events.
    begun = {n: len(x) for n, x in handshakes(net, net.N.log()[marked:]).items() if x}
    t.note(ways=[way(net, n) for n in USED], handshakes=begun)
    t.check(all(x <= HANDSHAKES for x in begun.values()), f"at most {HANDSHAKES} handshakes with each peer: {begun}")


def after_a_gap(net, place):
    """No network for some seconds. Then link, address and default route come one after the other."""
    net.unplug("N")
    time.sleep(GAP)
    return net.move("N", *place, pause=0.5)


# --- a notebook changes its network ---

@test(secs=80)
def leave(t):
    """The notebook leaves the LAN of two computers that it uses by their private addresses. Outside, only a relay works"""
    net = prepare(t, "relayed")
    observe(t, net, lambda: net.move("N", *ELSEWHERE))


@test(secs=85)
def leave_after_a_gap(t):
    """The same with some seconds without a network. Outside, only port forwards work"""
    net = prepare(t, "forwarded", relays=False)
    observe(t, net, lambda: after_a_gap(net, ELSEWHERE))


@test(secs=80)
def come_home(t):
    """The notebook comes home with tunnels to the address outside, which does not work from inside. Without relays"""
    net = prepare(t, "forwarded", ELSEWHERE, HOME_ROUTER, relays=False)
    observe(t, net, lambda: net.move("N", *AT_HOME))


@test(secs=85)
def come_home_after_a_gap(t):
    """The same with some seconds without a network, and with relays"""
    net = prepare(t, "forwarded", ELSEWHERE, HOME_ROUTER)
    observe(t, net, lambda: after_a_gap(net, AT_HOME))


def second_interface(net):
    """Wi-Fi of another network, connected beside the cable of the home LAN. The cable is preferred."""
    net.cable("N", "e1", AWAY, ELSEWHERE[1] + "/24")
    net.ip("N", ["route add default via 192.168.88.1 dev e1 metric 600"])


@test(secs=80)
def cable_to_wifi(t):
    """The cable is unplugged while a Wi-Fi of another network is connected already, so that only the preferred route ends"""
    net = network(t, "punched", user="N", more=NOTEBOOK)
    second_interface(net)
    begin(net, AT_HOME, "private")
    observe(t, net, lambda: net.unplug("N"))


@test(secs=80)
def wifi_to_cable(t):
    """The cable of the home LAN is plugged in while the Wi-Fi stays connected: the address outside is now looked for through the cable, where it does not work"""
    net = network(t, "forwarded", user="N", more=NOTEBOOK)
    second_interface(net)
    net.unplug("N")
    begin(net, None, HOME_ROUTER)
    observe(t, net, lambda: net.move("N", *AT_HOME))


# --- the switch ---

@test(secs=50)
def switched_off(t):
    """watch_network: false: the pause of 1.3.0, and no handshakes before Nebula's timers have found the dead tunnels"""
    net = network(t, "relayed", user="N", more=NOTEBOOK)
    net.N.config["bok"]["watch_network"] = False
    begin(net, AT_HOME, "private")
    pings = both(net)
    time.sleep(3)
    moved = net.move("N", *ELSEWHERE)
    time.sleep(moved + 32 - time.time())
    [p.end() for p in pings]
    for p in pings:
        pause, _ = p.after(moved)
        t.note(**{p.name: round(pause, 2)})
        t.check(OLD_PAUSE <= pause <= WITHOUT_CALL, f"{p.name}: a pause between {OLD_PAUSE} and {WITHOUT_CALL} s: {pause:.1f} s")
    early = first_packets(net, "N", moved - 1, moved + 8)
    t.equal(len(early), 0, "first packets of handshakes in the first 8 s")


@test(secs=4, namespace=False)
def option(t):
    """bok.watch_network in the program: both values, and the message for all others"""
    c = Checker(t)
    for value in ("true", "false"):
        c.section(KEYED + f"  watch_network: {value}\n")
        c.valid(f"watch_network: {value}")
    for value in ("1", "0", "yes", "off", '"true"', "", "null", "[true]", "{a: true}", "5s"):
        c.section(KEYED + f"  watch_network: {value}\n")
        c.invalid(f"watch_network: {value or 'nothing'}", "FILE:LINE: bok.watch_network: must be true or false", line=BOK_LINE + 2)


@test(secs=4, library=True)
def option_library(t):
    """Settings with bok.watch_network are accepted by the library, and wrong values are refused as in the program"""
    host, pki, key = Host(t), sign(t, "phone"), t.add_key(wire.Key()).text + "\n"
    plain = host.check(json.dumps(base_config()), key, json.dumps(pki))
    t.need("error" not in plain, f"precondition: valid without the option: {plain}")
    for value in (True, False):
        r = host.check(json.dumps(put(base_config(), "bok.watch_network", value)), key, json.dumps(pki))
        t.equal({k: v for k, v in r.items() if k != "warnings"}, {k: v for k, v in plain.items() if k != "warnings"}, f"watch_network {value}")
        t.note(**{f"warnings_{value}": [w for w in r.get("warnings", []) if w not in plain["warnings"]]})
    for value in (1, "true", None, [True]):
        r = host.check(json.dumps(put(base_config(), "bok.watch_network", value)), key, json.dumps(pki))
        t.check(r.get("code") == "config" and "bok.watch_network: must be true or false" in r.get("error", ""), f"watch_network {value!r}: {r}")


# --- servers ---

SERVERS = ("A", "H1", "R1")     # a lighthouse and relay, a computer in a LAN, a server on the Internet


def cpu(node):
    """Seconds of processor time that the program has used."""
    with open(f"/proc/{node.pid}/stat") as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def batch(net, name, commands):
    """Many changes by one process of ip, as fast as it can. All of them must succeed."""
    r = subprocess.run(["ip", "-n", name, "-batch", "-"], input="\n".join(commands), text=True, capture_output=True)
    net.t.need(r.returncode == 0, f"ip in {name}: {r.stderr[:500]}")


def daily_work(net, name):
    """What changes on a server in a day, with nothing that leads to a peer. One command after the other."""
    addr = net.nodes[name].addr
    gateway = "192.0.2.254" if net.where[name] != HOME else "192.168.77.1"
    steps = [
        # A container starts: a bridge, and a pair of interfaces, one of them in a namespace of its own.
        "link add docker0 type bridge", "addr add 172.17.0.1/16 dev docker0", "link set docker0 up",
        "link add veth1 type veth peer name veth2", "link set veth1 master docker0", "link set veth1 up", "link set veth2 up",
        "addr add 172.17.0.2/16 dev veth2",
        # A dummy interface with routes.
        "link add dummy1 type dummy", "link set dummy1 up", "addr add 10.20.41.1/24 dev dummy1", "route add 10.20.42.0/24 via 10.20.41.2",
        "route add blackhole 10.20.43.0/24", "route del 10.20.42.0/24", "route del blackhole 10.20.43.0/24", "addr del 10.20.41.1/24 dev dummy1",
        # DHCP: the same address with a new lifetime, and the same default route.
        *[x for _ in range(2) for x in (f"addr replace {addr}/24 dev e0 valid_lft 3600 preferred_lft 3600", f"route replace default via {gateway} dev e0")],
        f"addr replace {addr}/24 dev e0 valid_lft forever preferred_lft forever",
        # An address more on the interface to the network, as of a service that moves between servers, and a capture there.
        "addr add 198.51.100.7/32 dev e0", "addr del 198.51.100.7/32 dev e0", "link set e0 promisc on", "link set e0 promisc off",
        # Another VPN.
        "tuntap add dev tun7 mode tun", "addr add 10.20.47.1/24 dev tun7", "link set tun7 up", "route add 10.20.48.0/24 dev tun7",
        "link del tun7",
        # The container ends.
        "link set veth1 nomaster", "link del veth1", "link del docker0", "link del dummy1"]
    for step in steps:
        net.ip(name, [step])
        time.sleep(0.25)


def storm(net, name):
    """More than a thousand events in a few seconds, as if many containers started and ended at the same time."""
    for i in range(5):
        batch(net, name, [x for k in range(40) for x in (f"link add d{k} type dummy", f"addr add 10.{100 + k}.0.1/24 dev d{k}", f"link set d{k} up")])
        batch(net, name, [x for k in range(40) for x in (f"route add 10.{100 + k}.1.0/24 dev d{k}", f"link del d{k}")])


def servers(t, work):
    """Each server has tunnels in use to all others, while work runs on all of them. Returns CPU time and new log lines."""
    net = network(t, "punched", user="N", nodes=("R1",), more=NOTEBOOK)
    net.start()
    everyone = [n for n in net.nodes if n != "B"]
    pairs = [(a, b) for a in SERVERS for b in everyone if a != b]
    for a, b in pairs:
        t.need(net.nodes[a].answer(net.nodes[b], 20) is not None, f"{a} reaches {b}")
    time.sleep(8)       # the handshakes of both sides are over
    pings = [Pings(net.nodes[a], net.nodes[b]) for a, b in pairs]
    time.sleep(2)
    since = time.time()
    before = {n: (cpu(net.nodes[n]), len(net.nodes[n].log())) for n in SERVERS}
    for w in [Background(lambda n=n: work(net, n)) for n in SERVERS]:
        w.join()
    took = time.time() - since
    time.sleep(QUIET)
    used = {n: round(cpu(net.nodes[n]) - before[n][0], 2) for n in SERVERS}
    lines = {n: len(net.nodes[n].log()[before[n][1]:].splitlines()) for n in SERVERS}
    until = time.time()
    [p.end() for p in pings]
    t.note(seconds=round(took, 1), cpu=used, lines=lines, pings=sum(p.sent for p in pings))
    for n in net.nodes:
        t.equal(len(first_packets(net, n, since, until)), 0, f"first packets of handshakes from {n}")
    for p in pings:
        t.check(p.sent > QUIET / INTERVAL * 0.9 and not p.lost(), f"{p.name}: no ping lost: {p.lost()} of {p.sent}")
    return used, lines


@test(secs=55)
def servers_daily_work(t):
    """Bridges, containers, another VPN, DHCP renewals, more addresses and routes on a lighthouse, a computer in a LAN and a server: no handshakes, no ping lost"""
    _, lines = servers(t, daily_work)
    t.check(max(lines.values()) <= LINES, f"at most {LINES} new lines in each log: {lines}")


@test(secs=60)
def servers_storm(t):
    """More than a thousand events in a few seconds on the same nodes: no handshakes, no ping lost, little CPU time, a short log"""
    used, lines = servers(t, storm)
    t.check(max(lines.values()) <= LINES, f"at most {LINES} new lines in each log: {lines}")
    most = CPU * (10 if t.race else 1)
    t.check(max(used.values()) <= most, f"at most {most} s of CPU time: {used}")


@test(secs=25)
def cannot_watch(t):
    """A node that gets no netlink sockets starts and has tunnels, and says once in its log that it does not watch the network"""
    net = network(t, "punched", user="N", more=NOTEBOOK)
    # Nebula itself needs netlink for its device.
    net.N.config["tun"] = {"disabled": True}
    net.N.start(wait=False, prefix=[sys.executable, "-B", f"{HERE}/no_netlink.py"])
    time.sleep(0.5)
    for n in net.nodes.values():
        if n is not net.N:
            n.start()
    t.need(net.N.proc.poll() is None, f"the node runs: {net.N.log()[-500:]}")
    t.wait(lambda: {net.A.vpn, net.B.vpn} <= set(net.N.tunnels()), 15, "tunnels to the lighthouses")
    net.H1.ping(net.N, 2)   # no reply without a device, but a tunnel
    t.wait(lambda: net.H1.vpn in net.N.tunnels(), 10, "a tunnel to H1")
    time.sleep(8)
    said = net.N.grep(r"(?i)watch_network|(watch|notice|follow|detect)\w* .*network|network.* (watch|notice|follow|detect)")
    t.note(said=said)
    t.equal(len(said), 1, f"lines about it in the log: {said}")
