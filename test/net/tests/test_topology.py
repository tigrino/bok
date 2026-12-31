"""Who finds whom, with lighthouses on the Internet and one at home behind a NAT router (lib/home.py), and what works
at home while the Internet is down.

The rule: a node registers with every lighthouse in its lighthouse.hosts, and asks them for others. A lighthouse
neither registers nor asks. So X finds Y if Y registers with a lighthouse that X asks."""
import socket
import time
from types import SimpleNamespace

from harness import test
from home import HOME_ROUTER, Home
from lab import PORT, Background, gap
from phone import Phone

SYMMETRIC = {"symmetric": True, "strict": True}
GIVE_UP = 8     # seconds without a reply that count as not found. Nebula gives up a handshake after 5.5 s


def reach(t, net, expected, within=3.0):
    """Pings of several pairs at the same time, each without a tunnel before. The way: direct, relayed, none, or
    "found" where the faster one wins: a relay is ready at once, hole punching takes about a second."""
    running = [(a, b, way, Background(lambda a=a, b=b, way=way: net.reach(a, b, GIVE_UP if way == "none" else 20)))
               for (a, b), way in expected.items()]
    for a, b, way, result in running:
        took, got = result.join()
        t.note(**{f"{a}_{b}": [took, got]})
        t.check(got == way or way == "found" and got in ("direct", "relayed"), f"from {a} to {b}: expected {way}, got {got}")
        t.check(took is None or took <= within, f"{a} reaches {b} within {within} s: {took} s")


def upstream(net):
    """The lighthouse at home has the others in lighthouse.hosts, and relays."""
    public = [net.A.vpn, net.B.vpn]
    net.H.config["lighthouse"]["hosts"], net.H.config["relay"] = public, {"relays": public}


def contact(t, net, a, *to):
    for b in to:
        t.need(net.nodes[a].answer(net.nodes[b], 10) is not None, f"{a} reaches {b}")


def restart(net, *names):
    for n in names:
        net.nodes[n].stop()
    for n in names:
        net.nodes[n].start(wait=False)
    for n in names:
        net.nodes[n].ready()


@test(secs=6)
def router(t):
    """The routers of the suite do what the tests rely on: ports, what they let in, port forwards, the end of a mapping, no Internet"""
    net = Home(t, ("A", "B", "H1"), home={"idle": 1.5, "forwards": {777: ("192.168.77.11", 7)}})
    r = net.router

    def opened(name, port):
        def work():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("", port))
            s.settimeout(0.3)
            return s
        return net.inside(name, work)
    a, a2, b, inside, forwarded = opened("A", 1000), opened("A", 1001), opened("B", 1000), opened("H1", 5000), opened("H1", 7)
    to_a, to_b, outside = (net.A.addr, 1000), (net.B.addr, 1000), (HOME_ROUTER, 5000)

    def got(s):
        try:
            return s.recvfrom(100)
        except TimeoutError:
            return None

    a.sendto(b"early", outside)
    t.equal(got(inside), None, "nothing comes in without a mapping")
    inside.sendto(b"out", to_a)
    t.equal(got(a), (b"out", outside), "the port outside is the one inside")
    for s, what, passes in ((a, "the peer", True), (a2, "another port of the peer", True), (b, "another address", False)):
        s.sendto(b"in", outside)
        t.equal(got(inside) is not None, passes, f"{what} gets in")
    inside.sendto(b"out", to_b)
    t.equal(got(b), (b"out", outside), "the same port for all destinations")
    r.strict = True
    a2.sendto(b"in", outside)
    t.equal(got(inside), None, "strict: another port of the peer does not get in")
    time.sleep(1.6)
    a.sendto(b"late", outside)
    t.equal(got(inside), None, "a mapping ends")
    r.symmetric = True
    inside.sendto(b"out", to_a)
    inside.sendto(b"out", to_b)
    first, second = got(a), got(b)
    t.check(first and second and len({first[1][1], second[1][1], 5000}) == 3, f"symmetric: another port for each destination: {first}, {second}")
    b.sendto(b"in", (HOME_ROUTER, 777))
    t.equal(got(forwarded), (b"in", to_b), "a port forward")
    forwarded.sendto(b"back", to_b)
    t.equal(got(b), (b"back", (HOME_ROUTER, 777)), "and the way back")
    r.online = False
    inside.sendto(b"out", to_a)
    b.sendto(b"in", (HOME_ROUTER, 777))
    t.equal((got(a), got(forwarded)), (None, None), "no Internet")


# --- a lighthouse behind NAT ---

@test(secs=25)
def lighthouse_not_found(t):
    """A lighthouse behind NAT, configured as in the example: its LAN reaches it, nodes elsewhere do not, also after it has contacted the other lighthouses, and it finds no node elsewhere"""
    net = Home(t, ("A", "B", "H", "H1", "R1", "R2")).start()
    reach(t, net, {("R1", "H"): "none", ("R2", "H"): "none", ("H", "R1"): "none", ("H1", "H"): "direct"})
    contact(t, net, "H", "A", "B", "H1")
    reach(t, net, {("R1", "H"): "none", ("R2", "H"): "none"})


@test(secs=25)
def lighthouse_with_upstream(t):
    """With lighthouse.hosts and relays it does not register either. It is found only after it has contacted the others, never through a relay, and not at all behind a symmetric NAT"""
    net = Home(t, ("A", "B", "H", "R1", "R2"))
    upstream(net)
    net.start()
    reach(t, net, {("R1", "H"): "none"})
    contact(t, net, "H", "A", "B")
    reach(t, net, {("R1", "H"): "direct", ("R2", "H"): "direct"}, 4)


@test(secs=15)
def lighthouse_symmetric(t):
    """The same behind a symmetric NAT: not found, although it has contacted the others and has relays"""
    net = Home(t, ("A", "B", "H", "R1", "R2"), home=SYMMETRIC)
    upstream(net)
    net.start()
    contact(t, net, "H", "A", "B")
    reach(t, net, {("R1", "H"): "none", ("R2", "H"): "none"})


@test(secs=10)
def lighthouse_forwarded(t):
    """With a port forward, both addresses in public_addrs and the one outside in static_host_map of the other nodes, it is reached directly, also behind a symmetric NAT"""
    net = Home(t, ("A", "B", "H", "H1", "R1", "R2"), home={**SYMMETRIC, "forwards": {PORT: ("192.168.77.10", PORT)}})
    net.H.config["bok"]["public_addrs"] = [net.H.addr, HOME_ROUTER]
    for n in ("R1", "R2"):
        net.nodes[n].config["static_host_map"][net.H.vpn] = [f"{HOME_ROUTER}:{PORT}"]
    net.start()
    reach(t, net, {("R1", "H"): "direct", ("R2", "H"): "direct", ("H1", "H"): "direct"})


# --- lists of different length ---

@test(secs=10)
def different_lists(t):
    """Nodes with three lighthouses and nodes with two of them find each other, in both directions"""
    net = Home(t, ("A", "B", "H", "H1", "H2", "R1", "R2")).start()
    reach(t, net, {("H1", "R1"): "found", ("R2", "H1"): "found", ("R1", "H2"): "found", ("H2", "R2"): "found"})


@test(secs=30)
def unreachable_lighthouse(t):
    """A node away from home with the lighthouse at home in its list: it finds all others, but never this one. It tries its address without end, at a limited rate"""
    net = Home(t, ("A", "B", "H", "H1", "M"))
    upstream(net)
    net.start()
    contact(t, net, "H", "A", "B")
    since = time.time()
    reach(t, net, {("M", "H"): "none", ("M", "A"): "direct", ("M", "H1"): "found"})
    time.sleep(max(0, since + 21 - time.time()))
    sent = [p for p in net.capture.select(dst=net.H.addr, since=since, until=since + 21) if p.port == "vM"]
    size = sum(len(p.data) + 28 for p in sent)
    t.note(packets=len(sent), bytes=size)
    # Measured: 60 packets and 34 KB in a minute.
    t.check(any(p.time > since + 10 for p in sent), "it still tries after 10 seconds")
    t.check(len(sent) <= 45 and size <= 35000, f"at most 45 packets and 35000 bytes in 21 s: {len(sent)}, {size}")


# --- the Internet is down ---

@test(secs=35)
def offline(t):
    """Without the Internet, nodes at home find each other through the lighthouse at home, also after a restart. A node that does not have it in its list is not found. Existing tunnels stay"""
    net = Home(t, ("A", "B", "H", "H1", "H2", "H3")).start()
    contact(t, net, "H3", "H1")
    since, stop = time.time() + 0.5, net.H3.ping_until_stopped(net.H1)
    time.sleep(1)
    net.router.online = False
    reach(t, net, {("H1", "H2"): "direct"})
    reach(t, net, {("H2", "H3"): "none", ("H3", "H2"): "none"})
    longest = gap(stop(), since, time.time() - 0.5)
    t.check(longest < 1, f"the existing tunnel has no gap: {longest:.2f} s")
    restart(net, "H", "H1", "H2")
    reach(t, net, {("H1", "H2"): "direct"}, 12)


def lan_lighthouse(net):
    """The recommended design: the computer H is an ordinary node. Beside it runs a second process L, a lighthouse
    without a tun device, only for the home LAN. A and B do not know it."""
    L, public = net.second("L", 31, "H"), [net.A.vpn, net.B.vpn]
    net.lighthouse(L)
    L.config["tun"], L.config["bok"]["public_addrs"] = {"disabled": True}, [L.addr]
    net.H.config.update(lighthouse={"hosts": public}, relay={"relays": public}, punchy={"punch": True}, listen={"port": 0})
    for n in ("H1", "H2"):
        c = net.nodes[n].config
        del c["static_host_map"][net.H.vpn]
        c["lighthouse"]["hosts"].remove(net.H.vpn)
    for n in ("H", "H1", "H2"):
        net.knows(n, "L")


@test(secs=30)
def second_process(t):
    """An ordinary node and a second process on the same computer, which is a lighthouse only for the LAN: the node is reached from everywhere, also behind a symmetric NAT, and nodes at home find each other without the Internet, also after a restart"""
    net = Home(t, ("A", "B", "H", "H1", "H2", "R1", "R2"), home=SYMMETRIC)
    lan_lighthouse(net)
    net.start()
    reach(t, net, {("R1", "H"): "found", ("R2", "H"): "relayed"})
    net.router.online = False
    reach(t, net, {("H1", "H2"): "direct", ("H2", "H"): "direct"})
    restart(net, "H", "L", "H1", "H2")
    reach(t, net, {("H1", "H2"): "direct", ("H2", "H"): "direct"}, 12)


@test(secs=30)
def fixed_addresses(t):
    """Private addresses in static_host_map instead of a lighthouse in the LAN: servers that have each other, and a device that has them, open tunnels without the Internet. A server cannot open one to the device before. Away from home the address does no harm"""
    net = Home(t, ("A", "B", "H1", "H2", "H3", "M"))
    for n in ("H1", "H2"):
        net.nodes[n].config["listen"]["port"] = PORT
    for n, others in (("H1", ("H2",)), ("H2", ("H1",)), ("H3", ("H1", "H2")), ("M", ("H1", "H2"))):
        for o in others:
            net.nodes[n].config["static_host_map"][net.nodes[o].vpn] = [f"{net.nodes[o].addr}:{PORT}"]
    net.start()
    reach(t, net, {("M", "H1"): "found"})
    net.router.online = False
    reach(t, net, {("H1", "H2"): "direct", ("H1", "H3"): "none"})
    reach(t, net, {("H3", "H1"): "direct"})
    reach(t, net, {("H1", "H3"): "direct"})
    restart(net, "H1", "H2")
    reach(t, net, {("H2", "H1"): "direct"}, 12)


# --- names ---

@test(secs=45, library=True)
def names(t):
    """A phone uses the lists of all lighthouses together. While only the one at home answers, it keeps the others, also over a restart with the stored text"""
    net = Home(t, ("A", "B", "H", "H1", "R1", "P")).start()
    p = Phone(t, SimpleNamespace(lab=net), node=net.P, **{k: net.P.config[k] for k in ("static_host_map", "lighthouse", "relay")})
    p.server = net.A.vpn
    home, everyone = {"h.bok", "h1.bok"}, {"a.bok", "b.bok", "h.bok", "h1.bok", "r1.bok"}

    def known():
        return set(p.known()) - {"p.bok"}   # a lighthouse may have seen the phone itself
    time.sleep(10)  # a lighthouse looks for new certificates every 10 seconds
    p.start()
    t.wait(lambda: p.states() == ["current"] * 3, 10, "all lists have arrived")
    t.equal(known(), everyone, "hosts from three lists")
    net.router.online = False
    a = p.ask("r1.bok")
    t.equal(a and a.addrs, [net.R1.vpn], "a host that only the others know")
    stored = p.result()["stored"]
    for text, hosts, what in ((stored, everyone, "with the stored text"), (None, home, "without it")):
        p.stop()
        p.start(text)
        t.wait(lambda: p.states() == ["silent", "silent", "current"], 12, "only the lighthouse at home answers")
        t.equal(known(), hosts, f"hosts after a restart {what}")
