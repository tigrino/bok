"""bok_rebind after a change of the network: a tunnel whose way is dead works again soon, one whose way still works is
not disturbed, and the calls cause few handshakes. The network with its routers is in lib/home.py.

The phone P has the VPN address 10.20.30.70. In most tests it uses two computers at home at the same time, H1 with a
lower and V1 with a higher address, because Nebula lets the address decide which side may go back to an older tunnel."""
import re
import signal
import subprocess
import time

from harness import test
from home import AWAY, AWAY_ROUTER, HOME, HOME_ROUTER, Home
from lab import PORT, Background, gap
from library import LibraryNode

# Limits in seconds
PAUSE = 3.0         # from the change of the network to the first reply, if bok_rebind is called at once
SETTLED = 1.0       # longest time without a reply after that
OBSERVED = 65       # so long after a change. Nebula's timers need 5 + 10 s to find a dead tunnel
WITHOUT_CALL = 24   # from the loss of the network, where Nebula's timers find the dead tunnel. Measured: 16 to 23
CALL = 0.5          # duration of a call of bok_rebind
STOP = 2.0          # duration of bok_stop
# Limits for many calls
LOST = 1            # pings on a way that still works
UNUSED = 60         # a tunnel without data for so long is not in use
HANDSHAKES = 3      # different handshakes for each peer in use, for ten calls within a second
PACKETS = 40        # their packets for each peer in use. This is one handshake without an answer: 10 attempts on 4 ways

INTERVAL = 0.2      # between two pings
AT_HOME, ELSEWHERE = (HOME, "192.168.77.70"), (AWAY, "192.168.88.70")
SYMMETRIC = {"symmetric": True, "strict": True}
HIGHER = {"V1": (90, HOME, "192.168.77.90")}
USED = ("H1", "V1")


class Pings:
    """Pings from one node to another until the end. A reply that comes late is not a lost one."""

    def __init__(self, a, b):
        self.name = f"{a.name}_{b.name}"
        self.proc = subprocess.Popen(["ip", "netns", "exec", a.name, "ping", "-D", "-n", "-i", str(INTERVAL), b.vpn],
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.reader = Background(self.proc.stdout.read)

    def end(self):
        self.proc.send_signal(signal.SIGINT)
        self.proc.wait()
        out = self.reader.join()
        self.replies = {int(n): float(at) for at, n in re.findall(r"(?m)^\[([\d.]+)\] \d+ bytes from .* icmp_seq=(\d+)", out)}
        self.times = sorted(self.replies.values())
        self.sent = int(re.search(r"(\d+) packets transmitted", out)[1])
        self.stopped = time.time()
        return self

    def lost(self):
        """Numbers of the pings without a reply. The last one may still have been on its way."""
        return [n for n in range(1, self.sent) if n not in self.replies]

    def after(self, moment, until=None):
        """(seconds until the first reply after a moment, longest time without one from there on)"""
        until = until or self.stopped
        later = [x for x in self.times if moment < x <= until]
        return (later[0] - moment, gap(later, None, until)) if later else (float("inf"), float("inf"))


def network(t, way, relays=True, more=None, nodes=(), user="P", **routers):
    """The phone, the computers at home and two lighthouses, which are relays. user is the node that moves, in
    test_watch.py a notebook.

    way   forwarded   the router at home forwards a port to each computer
          punched     both routers let in what was contacted, so hole punching works
          relayed     both routers are symmetric, so only a relay works from outside
    """
    if way == "relayed":
        routers = {"home": SYMMETRIC, "away": SYMMETRIC}
    if way == "forwarded":
        routers["home"] = {"forwards": {PORT + 11: ("192.168.77.11", PORT + 11), PORT + 90: ("192.168.77.90", PORT + 90)}}
    net = Home(t, ("A", "B", "H1", *(["P"] if user == "P" else []), *nodes), more={**HIGHER, **(more or {})}, **routers)
    net.user = net.nodes[user]
    if way == "forwarded":
        for n, port in (("H1", PORT + 11), ("V1", PORT + 90)):
            c = net.nodes[n].config
            c["listen"]["port"], c["bok"]["public_addrs"] = port, [net.nodes[n].addr, HOME_ROUTER]
    if user == "P":
        del net.P.config["bok_names"]
    if not relays:
        for n in (user, *USED):
            del net.nodes[n].config["relay"]
    return net


def way(net, name):
    """How the phone or notebook reaches a node: the address outside, or relay. None without a tunnel."""
    if not isinstance(net.user, LibraryNode):
        remote, relays = net.user.tunnels().get(net.nodes[name].vpn, (None, None))
        return None if remote is None else "relay" if relays else remote.rsplit(":", 1)[0]
    found = [p for p in net.user.peers() if net.nodes[name].vpn in p["vpn_addrs"] and not p["pending"]]
    return None if not found else found[0]["remote"].rsplit(":", 1)[0] if found[0]["remote"] else "relay"


def begin(net, place, expected=None, names=USED):
    """Starts the nodes, the phone or notebook at a place. Its tunnels to the computers use the expected way."""
    t, p = net.t, net.user
    if place and place != AT_HOME:
        net.move(p.name, *place)
    net.start()
    if isinstance(p, LibraryNode):
        p.start()
    for n in names:
        t.need(net.connected(p, net.nodes[n]), f"{p.name} reaches {n}")
        if expected:
            want = net.nodes[n].addr if expected == "private" else expected
            t.need(t.wait(lambda: way(net, n) == want, 5, f"the way to {n} is {want}"), f"the way to {n} is {want}: {way(net, n)}")


def rebind(net):
    """The call, and a check that it returns soon."""
    p = net.P.host.begin_call("bok_rebind")
    p.get(20)
    net.t.check(p.seconds < CALL, f"bok_rebind returns within {CALL} s: {p.seconds:.2f} s")


def judge(t, pings, moved, until=None, limit=PAUSE, label=""):
    for p in pings:
        pause, later = p.after(moved, until)
        t.note(**{f"{label}{p.name}": [round(pause, 2), round(later, 2)]})
        t.check(pause <= limit, f"{label}{p.name}: first reply within {limit} s after the change: {pause:.1f} s")
        t.check(later <= SETTLED, f"{label}{p.name}: no gap of more than {SETTLED} s afterwards: {later:.1f} s")


def stale(net, moved, old):
    """Datagrams on the dead ways from two seconds after the change on. They show who went back to an old tunnel: the
    phone, which sends to a former address of a peer, or a peer, which sends to that of the phone."""
    seen = net.capture.select(since=moved + 2)
    former = {old[n] for n in USED}
    return {"P": len([p for p in seen if p.port == "vP" and p.dst in former]),
            **{n: len([p for p in seen if p.port == f"v{n}" and p.dst == old["P"]]) for n in USED}}


def change(t, net, place, pings):
    """The phone moves while it uses its tunnels, calls bok_rebind, and is observed for a while."""
    time.sleep(3)
    # A peer knows the phone elsewhere by the address of the router there.
    old = {n: way(net, n) for n in USED} | {"P": net.P.addr if net.where["P"] == HOME else AWAY_ROUTER}
    moved = net.move("P", *place)
    rebind(net)
    time.sleep(moved + OBSERVED - time.time())
    [p.end() for p in pings]
    judge(t, pings, moved)
    t.note(stale=stale(net, moved, old))
    t.note(ways=[way(net, n) for n in USED])


def both(net):
    return [Pings(net.user, net.nodes[n]) for n in USED]


# --- the old way is dead ---

@test(secs=80, library=True)
def leave_direct(t):
    """The phone leaves the LAN of two computers, which it then reaches only directly, through port forwards"""
    net = network(t, "forwarded", relays=False)
    begin(net, AT_HOME, "private")
    change(t, net, ELSEWHERE, both(net))
    t.equal([way(net, n) for n in USED], [HOME_ROUTER] * 2, "the ways at the end")


@test(secs=80, library=True)
def leave_relayed(t):
    """The same if only a relay works outside"""
    net = network(t, "relayed")
    begin(net, AT_HOME, "private")
    change(t, net, ELSEWHERE, both(net))
    t.equal([way(net, n) for n in USED], ["relay"] * 2, "the ways at the end")


@test(secs=80, library=True)
def leave_found(t):
    """The same with relays and hole punching, and with a third computer that pings the phone, which sends only replies"""
    net = network(t, "punched", nodes=("H2",))
    begin(net, AT_HOME, "private", ("H1", "V1", "H2"))
    change(t, net, ELSEWHERE, [*both(net), Pings(net.H2, net.P)])


@test(secs=80, library=True, previous=True)
def leave_older(t):
    """The same with computers, lighthouses and relays that run 1.0.0, 1.1.0 and 1.2.0"""
    if not (t.previous and t.release_110 and t.release_120):
        t.skip("the older versions could not be built")
    net = network(t, "punched")
    for n, build in (("A", t.previous), ("B", t.release_110), ("H1", t.previous), ("V1", t.release_120)):
        net.nodes[n].binary = f"{build}/bin/bok"
    begin(net, AT_HOME, "private")
    change(t, net, ELSEWHERE, both(net))


@test(secs=80, library=True)
def return_direct(t):
    """The phone comes home with tunnels to the address outside, which does not work from inside. Without relays"""
    net = network(t, "forwarded", relays=False)
    begin(net, ELSEWHERE, HOME_ROUTER)
    change(t, net, AT_HOME, both(net))
    t.equal([way(net, n) for n in USED], [net.H1.addr, net.V1.addr], "the ways at the end")


@test(secs=80, library=True)
def return_found(t):
    """The same with relays"""
    net = network(t, "forwarded")
    begin(net, ELSEWHERE, HOME_ROUTER)
    change(t, net, AT_HOME, both(net))


@test(secs=100, library=True)
def back_and_forth(t):
    """Eight changes, one every 7 seconds, which is more than the number of tunnels that Nebula keeps for a peer"""
    net = network(t, "forwarded")
    begin(net, AT_HOME, "private")
    pings, moves = both(net), []
    time.sleep(3)
    for i in range(8):
        moves.append(net.move("P", *(AT_HOME if i % 2 else ELSEWHERE)))
        rebind(net)
        time.sleep(moves[-1] + (7 if i < 7 else 35) - time.time())
    [p.end() for p in pings]
    for i, moved in enumerate(moves):
        # The last reply before a change may come up to one interval before it.
        judge(t, pings, moved, moves[i + 1] - 0.1 if i < 7 else None, label=f"{i + 1}_")


# --- the old way still works ---

def few_lost(t, pings, what):
    for p in pings:
        p.end()
        t.note(**{f"{what}_{p.name}": f"{len(p.lost())} of {p.sent}"})
        t.check(len(p.times) > 20 and len(p.lost()) <= LOST, f"{what}, {p.name}: at most {LOST} ping lost: {p.lost()} of {p.sent}")


@test(secs=75, library=True)
def unchanged(t):
    """A call without any change, with tunnels in the LAN, to a server outside, through a relay and to a lighthouse: at most one ping lost in 20 s"""
    net = network(t, "relayed", nodes=("R1", "R2"))
    names = (*USED, "R1", "R2", "A")
    begin(net, AT_HOME, names=names)
    t.need(way(net, "R2") == "relay", f"the way to R2 is a relay: {way(net, 'R2')}")
    pings = [Pings(net.P, net.nodes[n]) for n in names]
    time.sleep(3)
    rebind(net)
    time.sleep(20)
    few_lost(t, pings, "unchanged")


@test(secs=75, library=True)
def still_works(t):
    """The phone moves, and its ways to a server outside, to a lighthouse and through a relay still work: at most one ping lost"""
    net = network(t, "relayed", nodes=("R1", "R2"))
    names = ("R1", "R2", "A")
    begin(net, AT_HOME, names=names)
    t.need(way(net, "R2") == "relay", f"the way to R2 is a relay: {way(net, 'R2')}")
    pings = [Pings(net.P, net.nodes[n]) for n in names]
    time.sleep(3)
    moved = net.move("P", *ELSEWHERE)
    rebind(net)
    time.sleep(moved + OBSERVED - time.time())
    t.note(way_R2=way(net, "R2"))
    few_lost(t, pings, "moved")


# --- many calls, many peers ---

def first_packets(net, port, since, until):
    """The first packets of handshakes that a node sent: (content, datagram). A handshake repeats the same content."""
    found = []
    for p, d in net.decode([p for p in net.capture.select(since=since, until=until) if p.port == f"v{port}"]):
        if d.form != "packet":
            continue
        # Through a relay, 16 bytes of a header come first and a tag of 16 bytes comes last.
        inner = d.plain[16:-16] if d.plain[:2] == b"\x11\x01" else d.plain
        if len(inner) >= 16 and inner[0] == 0x10 and int.from_bytes(inner[8:16], "big") == 1:
            found.append((inner, p))
    return found


def handshakes(net, log):
    """Name of a node -> the handshakes that the phone began with it. Only the log tells whom a handshake is for."""
    found = {n: set() for n in net.nodes}
    for line in log.splitlines():
        if "Handshake message sent" in line:
            vpn, index = re.search(r"vpnAddrs=\[([\d.]+)\]", line), re.search(r"initiatorIndex=(\d+)", line)
            found[next(n for n, x in net.nodes.items() if x.vpn == vpn[1])].add(index[1])
    return found


IDLE = {f"U{i}": (20 + i, HOME, f"192.168.77.{20 + i}") for i in range(1, 5)}


def ten_calls(t, place):
    """Ten calls within a second, while two tunnels are in use and five are not. Observed until Nebula's timers would
    have found a dead tunnel, too."""
    net = network(t, "punched", nodes=("R1",), more=IDLE)
    idle, begun = (*IDLE, "R1"), time.time()
    begin(net, AT_HOME, names=(*idle, *USED))
    last_use = time.time()
    # The counting works: all tunnels so far began with the phone.
    first, packets = handshakes(net, net.P.log()), first_packets(net, "P", begun, last_use)
    t.need(all(len(first[n]) == 1 for n in (*idle, *USED)), f"precondition: one handshake with each peer: {first}")
    t.need(len({content for content, _ in packets}) >= len(first) - 1, "precondition: their packets are in the capture")
    time.sleep(UNUSED - 10)
    pings = both(net)
    time.sleep(last_use + UNUSED - time.time())
    before = time.time()
    quiet = first_packets(net, "P", last_use + 5, before)
    t.need(not quiet, f"precondition: no handshakes before the calls: {len(quiet)}")
    marked = len(net.P.log())
    if place:
        net.move("P", *place)
    since = time.time()
    for i in range(10):
        rebind(net)
        time.sleep(max(0, since + (i + 1) * 0.1 - time.time()))
    called = time.time() - since
    t.need(called < 1.5, f"ten calls within a second: {called:.1f} s")
    time.sleep(since + 30 - time.time())
    until = time.time()
    [p.end() for p in pings]
    logged = handshakes(net, net.P.log()[marked:])
    packets = first_packets(net, "P", before, until)
    different = {content for content, _ in packets}
    t.note(handshakes={n: len(x) for n, x in logged.items() if x}, different=len(different), packets=len(packets))
    for n in idle:
        t.equal(len(logged[n]), 0, f"handshakes with {n}, which was not used")
        t.equal(len([p for _, p in packets if p.dst == net.nodes[n].addr]), 0, f"first packets to {n}")
        t.equal(len(first_packets(net, n, before, until)), 0, f"first packets from {n}")
    for n in (*USED, "A", "B"):
        t.check(len(logged[n]) <= HANDSHAKES, f"at most {HANDSHAKES} handshakes with {n}: {len(logged[n])}")
    # Also those that are not in the log. The lighthouses are in use, too: they get the new addresses.
    most = HANDSHAKES * (len(USED) + 2)
    t.check(len(different) <= most, f"at most {most} different handshakes: {len(different)}")
    t.check(len(packets) <= PACKETS * len(USED), f"at most {PACKETS * len(USED)} first packets: {len(packets)}")
    return pings


@test(secs=105, library=True)
def ten_calls_unchanged(t):
    """Ten calls within a second without a change: few handshakes, none with peers that were not used, at most one ping lost"""
    pings = ten_calls(t, None)
    for p in pings:
        t.check(len(p.lost()) <= LOST, f"{p.name}: at most {LOST} ping lost: {p.lost()} of {p.sent}")


@test(secs=105, library=True)
def ten_calls_moved(t):
    """Ten calls within a second after a change: few handshakes, none with peers that were not used"""
    ten_calls(t, ELSEWHERE)


@test(secs=80, library=True)
def ten_calls_recover(t):
    """Ten calls within a second do not delay the new tunnels"""
    net = network(t, "punched")
    begin(net, AT_HOME, "private")
    pings = both(net)
    time.sleep(3)
    moved = net.move("P", *ELSEWHERE)
    for _ in range(10):
        rebind(net)
        time.sleep(0.1)
    time.sleep(moved + OBSERVED - time.time())
    [p.end() for p in pings]
    judge(t, pings, moved)


# --- no network at the time of the call ---

def interrupted(t, seconds, second_call=True):
    """The network ends, bok_rebind is called, and another network comes later. Returns the pings and the time of it."""
    net = network(t, "punched")
    begin(net, AT_HOME, "private")
    pings = both(net)
    time.sleep(3)
    gone = net.unplug("P")
    rebind(net)
    time.sleep(gone + seconds - time.time())
    back = net.move("P", *ELSEWHERE)
    if second_call:
        rebind(net)
    time.sleep(back + 45 - time.time())
    [p.end() for p in pings]
    t.equal(net.P.host.status()["state"], "running", "the state at the end")
    return pings, back


@test(secs=65, library=True)
def no_network(t):
    """A call without a network, the network comes 4 seconds later with a second call: recovers not later than 1.3.0"""
    pings, back = interrupted(t, 4)
    judge(t, pings, back, limit=WITHOUT_CALL - 4)


@test(secs=65, library=True)
def no_second_call(t):
    """The same without the second call"""
    pings, back = interrupted(t, 4, second_call=False)
    judge(t, pings, back, limit=WITHOUT_CALL - 4)


@test(secs=65, library=True)
def network_back_4(t):
    """The second call, 4 seconds after the first one without a network, helps as fast as any other"""
    pings, back = interrupted(t, 4)
    judge(t, pings, back)


@test(secs=70, library=True)
def network_back_8(t):
    """The same after 8 seconds, when Nebula has given up a handshake that began with the first call"""
    pings, back = interrupted(t, 8)
    judge(t, pings, back)


@test(secs=90, library=True)
def network_back_30(t):
    """The same after 30 seconds, when the old tunnels are gone. 1.3.0 needs no help there"""
    pings, back = interrupted(t, 30)
    judge(t, pings, back)


def pair(t, first):
    """Android reports one change twice: two threads call at about the same time, and again about a second later. first
    is done before the first calls. The new network comes only between the calls."""
    net = network(t, "punched")
    begin(net, AT_HOME, "private")
    pings = both(net)
    time.sleep(3)
    first(net)
    begun = time.time()

    def calls():
        r = net.P.host.do("many", "bok_rebind", [], 1, 2)
        t.check(not r["errors"] and r["slowest"] < CALL, f"bok_rebind returns within {CALL} s: {r}")
    calls()
    time.sleep(begun + 0.9 - time.time())
    moved = net.move("P", *ELSEWHERE)
    time.sleep(max(0, begun + 1 - time.time()))
    calls()
    time.sleep(moved + OBSERVED - time.time())
    [p.end() for p in pings]
    judge(t, pings, moved)


@test(secs=80, library=True)
def pair_without_network(t):
    """Two calls one second apart. At the first one there is no network, at the second one there is: recovers from there as fast as with a single call"""
    pair(t, lambda net: net.unplug("P"))


@test(secs=80, library=True)
def pair_too_early(t):
    """The same while the old network still works at the first call, so that new tunnels begin there and die at once"""
    pair(t, lambda net: None)


# --- start, stop and reload ---

@test(secs=60, library=True)
def start_and_stop(t):
    """Calls from four threads during a start, directly after it, and during a stop, with tunnels in use and a changing network"""
    net = network(t, "punched")
    begin(net, AT_HOME)
    p, host, slowest, stops = net.P, net.P.host, 0, []
    pings = both(net)
    for i in range(8):
        time.sleep(0.3)
        net.move("P", *(AT_HOME if i % 2 else ELSEWHERE))
        calls = host.begin("many", "bok_rebind", [], 2000, 4)
        time.sleep(0.05 * i)
        stop = host.begin_call("bok_stop")
        stop.get(20)
        stops.append(round(stop.seconds, 2))
        r = calls.get(30)
        t.equal(r["errors"], [], "errors of bok_rebind")
        slowest = max(slowest, r["slowest"])
        s = host.status()
        t.equal((s["state"], s["reason"]), ("stopped", None), "state and reason after the stop")
        calls = host.begin("many", "bok_rebind", [], 2000, 4)
        p.start()
        host.call("bok_rebind")
        r = calls.get(30)
        slowest = max(slowest, r["slowest"])
        t.need(net.connected(p, net.H1, 20), f"the phone reaches H1 after start {i + 2}")
    [x.end() for x in pings]
    t.note(stops=stops, slowest_call=round(slowest, 3))
    t.check(max(stops) < STOP, f"bok_stop returns within {STOP} s: {stops}")
    t.check(slowest < CALL, f"bok_rebind returns within {CALL} s: {slowest:.2f} s")
    t.check(host.alive(), "the process lives")


@test(secs=45, library=True)
def reload(t):
    """Calls from four threads during reloads, with tunnels in use and a changing network: every reload succeeds, and the tunnels work afterwards"""
    net = network(t, "punched")
    begin(net, AT_HOME)
    p, host = net.P, net.P.host
    pings, slowest = both(net), 0
    for i in range(6):
        net.move("P", *(AT_HOME if i % 2 else ELSEWHERE))
        calls = host.begin("many", "bok_rebind", [], 2000, 4)
        reloads = host.begin("many", "bok_reload", p.arguments(), 5, 2)
        r, c = reloads.get(30), calls.get(30)
        t.equal((r["results"], r["errors"], c["errors"]), ([None], [], []), "results of bok_reload, and errors")
        slowest = max(slowest, c["slowest"])
        time.sleep(1)
    t.equal(host.status()["state"], "running", "the state")
    time.sleep(WITHOUT_CALL)
    since = time.time()
    time.sleep(5)
    [x.end() for x in pings]
    for x in pings:
        t.check(gap([at for at in x.times if at > since], since, x.stopped) <= SETTLED, f"{x.name}: the tunnel works {WITHOUT_CALL} s after the last change")
    t.note(slowest_call=round(slowest, 3))
    t.check(slowest < CALL, f"bok_rebind returns within {CALL} s: {slowest:.2f} s")
