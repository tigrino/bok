"""Datagrams built by the suite's own encoder, sent to a real node, with exact counters.

One node without peers, so that nothing else changes its counters.
"""
import os
import signal
import time

import observer
import wire
from harness import test
from lab import PORT, Lab

RX = ("bok.rx.unmasked", "bok.rx.opened", "bok.rx.decoys")
DROPS = ("bok.drop.foreign", "bok.drop.time", "bok.drop.destination", "bok.drop.replayed")
INDEX = 0x01020304

# Packets that Nebula drops without an answer: a type that does not exist.
def silent(size=16):
    return wire.header(15, INDEX, 7) + bytes(size - 16)


def data(size=80, index=INDEX):
    return wire.header(wire.MESSAGE, index, 7) + os.urandom(size - 16)


def relay(size=112, index=INDEX, inner=None):
    inner = inner or data(size - 32)
    return wire.header(wire.MESSAGE, index, 7, subtype=1) + inner + os.urandom(16)


class Target:
    """A single node, and a way to send something and learn what the counters did."""

    def __init__(self, t, net="doc", family=4, public=False, keys=None, wait=0, both=False, **config):
        self.t = t
        self.lab = Lab(t, "L", net=net, family=family, both_families=both)
        self.node = self.lab.L
        self.key = self.lab.key
        if keys:
            self.node.keys = keys
        if public:
            self.lab.public("L")
        self.lab.configure(config)
        self.start(wait)

    def start(self, wait=0):
        """Packets stamped in the second of the start are rejected, so that one must pass."""
        self.started = time.time()
        self.node.start()
        time.sleep(1.1 + wait)

    def seal(self, packet=None, *, age=0, dest=None, key=None, **options):
        dest = wire.dest_hash(self.node.addr, PORT) if dest is None else dest
        return (key or self.key).seal(silent() if packet is None else packet, dest,
                                      self.node.now() - age, **options)

    def expect(self, what, datagrams, *, replies=0, dst=None, **counters):
        """Every datagram must increase exactly one counter, namely the expected one.

        counters: foreign, time, destination, replayed, unmasked, opened, decoys, held
        """
        t, names = self.t, {k.split(".")[-1]: k for k in RX + DROPS + ("bok.recv_error.held",)}
        before = self.node.counters()
        got = self.lab.attack(self.node, datagrams, wait=0.15, dst=dst)
        after = self.node.counters()
        change = {short: after[name] - before[name] for short, name in names.items()
                  if after[name] != before[name]}
        if "held" not in counters:
            change.pop("held", None)
        t.equal(change, {k: v for k, v in counters.items() if v}, what)
        t.equal(len(got), replies, f"{what}, datagrams in reply")
        return self.lab.decode(got)


@test(secs=6)
def foreign(t):
    """Everything that no key accepts is dropped, counted as foreign, and not answered"""
    x = Target(t)
    k = x.key
    for size in (0, 1, 15, 16, 31, 32, 51, 52, 64, 500, 1232, 1452, 5000, 9001, 9002, 60000):
        x.expect(f"{size} random bytes", [os.urandom(size) for _ in range(3)], foreign=3)
    for kind in range(8):
        x.expect(f"plain Nebula packet of type {kind}", [wire.header(kind, INDEX, 1) + os.urandom(n)
                                                         for n in (0, 16, 200)], foreign=3)
    x.expect("masked, 31 bytes", [k.mask(data(31))], foreign=1)
    for name, p in (("handshake", wire.header(0, counter=1) + bytes(200)), ("test", wire.header(4, INDEX, 1) + bytes(16)),
                    ("recv_error", wire.header(2, INDEX) + bytes(16)), ("subtype 2", wire.header(1, INDEX, 1, 2) + bytes(64)),
                    ("version 0", wire.header(1, INDEX, 1, version=0) + bytes(64)),
                    ("version 2", wire.header(1, INDEX, 1, version=2) + bytes(64)),
                    ("reserved 1", wire.header(1, INDEX, 1, reserved=1) + bytes(64)),
                    ("reserved 0x100", wire.header(1, INDEX, 1, reserved=256) + bytes(64))):
        x.expect(f"masked header with {name}", [k.mask(p)], foreign=1)
    x.expect("relayed, 63 bytes", [k.mask(relay()[:63])], foreign=1)
    for name, inner in (("handshake", wire.header(0, counter=1) + bytes(200)), ("relay", relay()),
                        ("random", os.urandom(80)), ("reserved", wire.header(1, INDEX, 1, reserved=1) + bytes(64))):
        x.expect(f"relayed with inner {name}", [k.mask(relay(inner=inner), relayed=True)], foreign=1)
    x.expect("relayed, body not encrypted", [k.mask(relay(), relayed=False)], foreign=1)
    other = wire.Key()
    x.expect("another key", [other.mask(data()), other.mask(relay()), x.seal(key=other)], foreign=3)
    good = x.seal(padding=40)
    bad = []
    for i in range(0, len(good), 5):
        b = bytearray(good)
        b[i] ^= 1 << i % 8
        bad.append(bytes(b))
    x.expect("sealed with one changed bit", bad, foreign=len(bad))
    x.expect("sealed, shortened or extended", [good[:-1], good[1:], good + b"\0", good[:51]], foreign=4)
    x.expect("sealed, the same without damage", [good], opened=1)


@test(secs=5)
def malformed(t):
    """Authenticated but malformed packets count as foreign, all others are accepted"""
    x = Target(t)
    for name, d in (("kind 0", x.seal(kind=0)), ("kind 3", x.seal(kind=3)), ("kind 255", x.seal(kind=255)),
                    ("reserved 1", x.seal(reserved=1)), ("reserved 128", x.seal(reserved=128)),
                    ("length above the content", x.seal(length=17)), ("length 65535", x.seal(length=65535)),
                    ("length above the padding", x.seal(length=27, padding=10)),
                    ("packet of 15 bytes", x.seal(silent()[:15])), ("empty packet", x.seal(b"", padding=30)),
                    ("length 15 of 16", x.seal(length=15)), ("decoy with a packet", x.seal(kind=2)),
                    ("decoy with length 1", x.seal(b"", kind=2, length=1, padding=1)),
                    ("52 bytes, kind 1", x.seal(b""))):
        x.expect(name, [d], foreign=1)
    # Malformed packets do not reach the time check, and the time does not matter for them.
    x.expect("malformed and too old", [x.seal(kind=3, age=500)], foreign=1)
    for name, d in (("no padding", x.seal()), ("padding", x.seal(padding=500)),
                    ("padding that is not zero", x.seal(padding=os.urandom(100))),
                    ("length up to the end", x.seal(length=26, padding=10)),
                    ("8949 bytes, the largest", x.seal(silent(8949)))):
        x.expect(name, [d], opened=1)
    x.expect("8950 bytes, one too many", [x.seal(silent(8950))], foreign=1)


@test(secs=5)
def accepted(t):
    """Valid masked, relayed, sealed and decoy datagrams reach the right counter"""
    x = Target(t)
    k = x.key
    x.expect("masked data", [k.mask(data(n)) for n in (32, 33, 80, 1332, 9001)], unmasked=5, held=5)
    x.expect("masked relayed data", [k.mask(relay(n)) for n in (64, 65, 112, 1364)], unmasked=4)
    x.expect("the same masked packet twice", [k.mask(data())] * 2, unmasked=2)
    # Section 5.4 of the architecture: a later version may seal tunnel data as well.
    x.expect("sealed tunnel data", [x.seal(data()), x.seal(relay())], opened=2)
    x.expect("decoys", [x.seal(b"", kind=2, padding=n) for n in (0, 12, 460, 1400)], decoys=4)
    # The order in section 3.5: decoys stop before the destination and the replay check.
    x.expect("decoy for another address", [x.seal(b"", kind=2, dest=1)], decoys=1)
    x.expect("repeated decoy", [x.seal(b"", kind=2)] * 3, decoys=3)
    x.expect("any destination without public_addrs", [x.seal(dest=1), x.seal(dest=0)], opened=2)


@test(secs=6)
def replay(t):
    """A nonce is accepted once, whatever else is different"""
    x = Target(t)
    p = x.seal(padding=20)
    x.expect("the original", [p], opened=1)
    x.expect("copies", [p] * 5, replayed=5)
    x.expect("copies from another address", [p] * 2 + [x.seal()], replayed=2, opened=1)
    nonce = os.urandom(24)
    x.expect("one nonce for two packets", [x.seal(nonce=nonce), x.seal(silent(40), nonce=nonce)],
             opened=1, replayed=1)
    burst = [x.seal() for _ in range(500)]
    x.expect("500 packets and their copies", burst + burst[::-1], opened=500, replayed=500)
    t.check(x.node.counters()["bok.nonces"] >= 503, "the gauge bok.nonces follows the cache")


@test(secs=8)
def time_check(t):
    """Wrong times and packets from before the start are dropped"""
    x = Target(t, wait=4)
    x.expect("ahead by 118 s", [x.seal(age=-118)], opened=1)
    x.expect("ahead by 123 s", [x.seal(age=-123)], time=1)
    x.expect("ahead by an hour", [x.seal(age=-3600)], time=1)
    x.expect("behind by 123 s", [x.seal(age=123)], time=1)
    x.expect("time 0", [x.seal(age=time.time())], time=1)
    x.expect("the last possible time", [x.seal(age=time.time() - 0xFFFFFFFF)], time=1)
    x.expect("2 s old, after the start", [x.seal(age=2)], opened=1)
    before = time.time() - x.started + 2
    t.need(before < 100, "the node has not been running for long")
    x.expect("from 2 s before the start", [x.seal(age=before)], time=1)
    x.expect("decoys with a wrong time", [x.seal(b"", kind=2, age=-200), x.seal(b"", kind=2, age=before + 5)], time=2)
    wrong = x.node.grep("Dropped a packet with a wrong time")
    early = x.node.grep("Dropped a packet from before the start")
    t.equal((len(wrong), len(early)), (1, 1), "log lines about wrong times and about the start")
    t.check(wrong and "level=WARN" in wrong[0] and "seconds=123" in wrong[0].replace("122", "123")
            and x.lab.attacker in wrong[0], f"level, seconds and address in the log line: {wrong}")
    t.check(early and "level=INFO" in early[0] and "subsystem=bok" in early[0], f"level of the log line: {early}")


@test(secs=272, timeout=330, cost=0)
def time_limits(t):
    """Limits of the time check on a node that runs for long, and expiry of nonces"""
    x = Target(t)
    start = time.monotonic()
    future = x.seal(age=-117)   # valid for about 237 s, longer than any other packet can be
    x.expect("ahead by 117 s", [future], opened=1)
    time.sleep(123)
    x.expect("behind by 117 s, up for more than 120 s", [x.seal(age=117)], opened=1)
    x.expect("behind by 118 s", [x.seal(age=118)], opened=1)
    x.expect("behind by 122 s", [x.seal(age=122)], time=1)
    time.sleep(max(0, start + 234 - time.monotonic()))
    x.expect("copy after 234 s, its time is still valid", [future], replayed=1)
    time.sleep(max(0, start + 243 - time.monotonic()))
    x.expect("copy after 243 s", [future], time=1)
    entries = x.node.counters()["bok.nonces"]
    time.sleep(max(0, start + 262 - time.monotonic()))
    x.expect("a new packet", [x.seal()], opened=1)
    now = x.node.counters()["bok.nonces"]
    t.note(nonces_before=entries, nonces_after=now)
    t.check(now < entries + 1, f"the first nonce has expired: {entries} entries, then {now}")


@test(secs=6)
def destination(t):
    """With public_addrs, packets for any other address or port are dropped"""
    x = Target(t)
    x.node.stop()
    own = x.node.addr
    x.node.config["bok"]["public_addrs"] = [own, "203.0.113.7:4000", "[2001:db8::7]:4001", "64:ff9b::cb00:7109"]
    x.start()
    for name, addr, port in (("own address", own, PORT), ("own address, mapped", f"::ffff:{own}", PORT),
                             ("own address, NAT64", "64:ff9b::c000:20a", PORT),
                             ("forwarded port", "203.0.113.7", 4000), ("IPv6", "2001:db8::7", 4001),
                             ("NAT64 entry", "203.0.113.9", PORT)):
        x.expect(name, [x.seal(dest=wire.dest_hash(addr, port))], opened=1)
    for name, addr, port in (("other address", "192.0.2.11", PORT), ("other port", own, PORT + 1),
                             ("port of another entry", own, 4000), ("no port 23817 for this one", "203.0.113.7", PORT),
                             ("other IPv6", "2001:db8::8", 4001), ("other prefix", "2001:db8:ffff::c000:20a", PORT)):
        x.expect(name, [x.seal(dest=wire.dest_hash(addr, port))], destination=1)
    x.expect("hash 0", [x.seal(dest=0)], destination=1)
    p = x.seal(dest=5)
    x.expect("dropped packets do not enter the replay cache", [p, p], destination=2)
    lines = x.node.grep("sent to an address that is not in bok.public_addrs")
    t.check(len(lines) == 1 and "level=WARN" in lines[0], f"one warning about the destination: {lines}")


@test(secs=6)
def several_keys(t):
    """Up to four keys receive, each with its own counter"""
    keys = [wire.Key() for _ in range(4)]
    x = Target(t, keys=keys)
    shown = x.node.status()["keys"]
    t.equal([k["fingerprint"] for k in shown], [k.fingerprint for k in keys], "fingerprints in the order of the file")
    t.equal([k["sending"] for k in shown], [True, False, False, False], "the sending key")
    for n, k in enumerate(keys, 1):
        before = x.node.counters()
        x.expect(f"packets with key {n}", [x.seal(key=k)] * 1 + [k.mask(data())] * n + [x.seal(b"", kind=2, key=k)],
                 opened=1, unmasked=n, decoys=1)
        after = x.node.counters()
        t.equal([after["key." + i.fingerprint] - before["key." + i.fingerprint] for i in keys],
                [n + 2 if i is k else 0 for i in keys], f"received per key, for key {n}")
    x.expect("a fifth key", [x.seal(key=wire.Key())], foreign=1)


def unknown_tunnel(x, dst=None, index=INDEX):
    """Sealed tunnel data for a tunnel that does not exist. Nebula answers with recv_error."""
    return x.seal(data(index=index), dest=wire.dest_hash(dst or x.node.addr, PORT))


@test(secs=6)
def recv_error_sent(t):
    """The error leaves only as answer to a sealed packet for a routable public address"""
    x = Target(t, net="pub", public=True)
    for index in (INDEX, 0xFFFFFFFF, 1):
        got = x.expect("sealed packet for the public address", [unknown_tunnel(x, index=index)],
                       opened=1, replies=1, held=0)
        if t.check(got, "the reply can be decoded"):
            p, d = got[0]
            t.equal((d.form, d.plain[0], d.index), ("packet", 0x12, index), "the reply is a sealed recv_error")
            t.check(p.sport == PORT and p.dport == 40000, "ports of the reply")
    observer.check_datagrams(t, x.lab, x.lab.capture.select(src=x.node.addr))
    # A masked packet with the same index and source is no reason to answer.
    x.expect("masked data", [x.key.mask(data())] * 5, unmasked=5, held=5)
    p = unknown_tunnel(x)
    x.expect("a copy is not answered again", [p, p, p], opened=1, replayed=2, replies=1, held=0)
    x.expect("a sealed packet with a wrong destination", [unknown_tunnel(x, "192.31.196.99")], destination=1)
    x.expect("interleaved", [x.key.mask(data()), unknown_tunnel(x), x.key.mask(data())],
             unmasked=2, opened=1, held=2, replies=1)


@test(secs=6)
def recv_error_held(t):
    """Without a routable public address the error never leaves"""
    x = Target(t)
    x.expect("no public_addrs", [unknown_tunnel(x)], opened=1, held=1)
    x.node.config["bok"]["public_addrs"] = [x.node.addr]
    x.node.reload()
    x.expect("documentation address", [unknown_tunnel(x)], opened=1, held=1)
    x.node.config["bok"]["public_addrs"] = [x.node.addr, "192.31.196.10"]
    x.node.reload()
    x.expect("the routable entry is not the one used", [unknown_tunnel(x)], opened=1, held=1)
    x.expect("the routable entry is used", [unknown_tunnel(x, "192.31.196.10")], opened=1, held=0, replies=1)


# First and last addresses of the ranges in section 3.7, and their neighbours.
NOT_ROUTABLE = """10.0.0.1 10.255.255.254 100.64.0.1 100.127.255.254 169.254.0.1 172.16.0.1 172.31.255.254
192.0.0.1 192.0.0.254 192.0.2.1 192.0.2.254 192.88.99.1 192.168.0.1 192.168.255.254 198.18.0.1 198.19.255.254
198.51.100.1 203.0.113.1 203.0.113.254
64:ff9b:1::1 100::1 100:0:0:1::1 2001::1 2001:1ff:ffff::1 2001:db8::1 2001:db8:ffff::1 2002::1 3fff::1
3fff:fff:ffff::1 5f00::1 fc00::1 fdff::1 fec0::1""".split()
ROUTABLE = """1.1.1.1 9.255.255.254 11.0.0.1 100.63.255.254 100.128.0.1 126.255.255.254 128.0.0.1 169.253.255.254
169.255.0.1 172.15.255.254 172.32.0.1 191.255.255.254 192.0.1.1 192.0.3.1 192.88.98.1 192.88.100.1 192.167.255.254
192.169.0.1 198.17.255.254 198.20.0.1 198.51.99.1 198.51.101.1 203.0.112.1 203.0.114.1 223.255.255.254
64:ff9b::101:101 2001:200::1 2001:db7:ffff::1 2001:db9::1 2003::1 2620:4f:8000::1 3ffe:ffff::1 4000::1 fbff::1""".split()


@test(secs=5)
def routable(t):
    """The recv_error rule for addresses at the edges of all special-purpose ranges"""
    x = Target(t)
    x.node.config["bok"]["public_addrs"] = NOT_ROUTABLE + ROUTABLE
    x.node.reload()
    shown = {a["addr"]: a["routable"] for a in x.node.status()["public_addrs"]}
    cases = [(a, False) for a in NOT_ROUTABLE] + [(a, True) for a in ROUTABLE]
    # The destination in the packet decides, whatever address the attacker really used.
    got = x.expect("sealed packets for all addresses",
                   [unknown_tunnel(x, addr, 1000 + i) for i, (addr, _) in enumerate(cases)],
                   opened=len(cases), replies=len(ROUTABLE), held=len(NOT_ROUTABLE))
    answered = {d.index - 1000 for _, d in got}
    for i, (addr, want) in enumerate(cases):
        t.equal(i in answered, want, f"recv_error for {addr}")
        c = wire.canonical(addr)
        name = f"{c}:{PORT}" if c.version == 4 else f"[{c}]:{PORT}"
        t.equal(shown.get(name), want, f"bok-status for {addr}")


@test(secs=5)
def ipv6(t):
    """The same rules with IPv6 between the nodes"""
    x = Target(t, net="pub", family=6, public=True)
    x.expect("random", [os.urandom(n) for n in (0, 31, 200, 1400)], foreign=4)
    x.expect("masked", [x.key.mask(data())], unmasked=1, held=1)
    p = unknown_tunnel(x)
    x.expect("sealed", [p, p], opened=1, replayed=1, replies=1)
    x.expect("other destination", [x.seal(dest=wire.dest_hash("2620:4f:8000::99", PORT))], destination=1)


@test(secs=8)
def dual_stack(t):
    """A node that listens on :: treats IPv4 peers the same as with an IPv4 socket"""
    x = Target(t, net="pub", both=True, listen={"host": "::"})
    v4, v6 = x.node.addr, x.lab.address("L", family=6)
    x.node.config["bok"]["public_addrs"] = [v4, v6]
    x.node.reload()
    x.expect("IPv4", [unknown_tunnel(x, v4)], opened=1, replies=1, dst=v4)
    x.expect("IPv6", [unknown_tunnel(x, v6)], opened=1, replies=1, dst=v6)
    x.expect("IPv4, copy", [x.seal(dest=1)], destination=1, dst=v4)


@test(secs=6)
def routines(t):
    """With four routines, all sockets share the replay cache and the counters"""
    x = Target(t, net="pub", public=True, routines=4)
    lab, burst = x.lab, [unknown_tunnel(x, index=5000 + i) for i in range(200)]
    before = x.node.counters()
    since = time.time()
    # Different source ports reach different sockets.
    for copy in range(4):
        for part in range(8):
            lab.send(x.node, burst[part::8], sport=41000 + copy * 100 + part, pace=0)
    time.sleep(0.5)
    after = x.node.counters()
    t.equal(after["bok.rx.opened"] - before["bok.rx.opened"], 200, "packets opened")
    t.equal(after["bok.drop.replayed"] - before["bok.drop.replayed"], 600, "copies dropped")
    got = lab.decode(lab.capture.select(src=x.node.addr, dst=lab.attacker, since=since))
    t.equal(sorted(d.index for _, d in got), list(range(5000, 5200)), "one recv_error per packet")


@test(secs=5)
def sigint(t):
    """The counters start at zero after a restart, as do keys and cache"""
    x = Target(t)
    x.expect("a packet", [x.seal()], opened=1)
    t.equal(x.node.stop(signal.SIGINT), 0, "exit code after SIGINT")
    x.start()
    c = x.node.counters()
    t.equal({k: v for k, v in c.items() if v}, {}, "counters after a restart")
