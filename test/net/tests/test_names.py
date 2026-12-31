"""Names of hosts (DESIGN 15, ARCHITECTURE 7.5), step 1 of section 15.16: settings, the list of a
lighthouse, bok ctl bok-names, bok invite and bok enroll, bok_check, and bok_names with arguments.
Step 2, fetching and lookups on the phone, is in test_names_node.py.

The other end of the exchange, the rules and all stored forms are in lib/names.py. lib/peer.py
is a node that sends whatever a test wants through a real tunnel."""
import contextlib
import hashlib
import io
import itertools
import json
import os
import random
import re
import shutil
import signal
import socket
import stat
import struct
import sys
import time

import enroll
import names
import peer
import simple_yaml
import wire
from enroll import Authority
from harness import T, test
from lab import CERTS, Background, Lab, checksum, sh, udp_packet
from library import Host, authority, base_config, pki_texts, put, sign
from names import DAY, HEAD, MAX_LIST, MAX_STORE, Pool, Settings, Store, Table, pack_list, pack_lists, parse_message, stored_text, to_text
from peer import Peer, key_pair
from test_config import BOK_LINE, KEYED, Checker
from test_enroll import Desk, Phone
from test_invite import Office, table
from test_reload import yaml_head

ZONE = "bok_names.zone: names in {} are never looked up on the Internet"


def program(t):
    """Skips the test if the program ignores the section, as 1.0.0 does."""
    c = Checker(t)
    c.section(KEYED + "bok_names: 5\n")
    if c.run().returncode == 0:
        t.skip("the program has no names yet")
    return c


def library(t):
    """A host whose bok_check has the field names."""
    host = Host(t)
    r = host.check(json.dumps(base_config()), t.add_key(wire.Key()).text, json.dumps(pki_texts(t, "node-alpha")))
    if "names" not in r:
        t.skip("the library has no names yet")
    return host


# --- networks and certificates ---

class Net:
    """A lab with a CA of its own that began 400 days ago, so certificates can have expired long ago."""

    def __init__(self, t, nodes="L", library="", **options):
        self.t, self.lab = t, Lab(t, nodes, library=library, **options)
        self.ca = CA
        t.add_pem("CA key", self.ca.key_pem)
        self.keys = {}
        for n in self.lab.nodes.values():
            self.certify(n, CERTS[n.name], [n.vpn + "/24"])

    def certify(self, node, name, networks, **options):
        """Gives a node of the lab a certificate of this CA."""
        c = self.issue(name, networks, **options)
        texts = {"ca": self.ca.cert.pem, "cert": c.pem, "key": enroll.to_pem("NEBULA X25519 PRIVATE KEY", self.keys[c.raw])}
        self.t.add_pem(f"key of {name}", texts["key"])
        if hasattr(node, "host"):
            node.pki = texts
        else:
            for field, text in texts.items():
                node.config["pki"][field] = self.t.write(f"{node.name}-{field}.pem", text)
        node.cert = c
        return c

    def issue(self, name, networks=7, days=(-10, 200), ca=None, **options):
        """A number as network is the end of the address. days are relative to now."""
        networks = [f"10.20.30.{networks}/24"] if isinstance(networks, int) else networks
        (private, public), now = key_pair(), int(time.time())
        c = (ca or self.ca).issue(name, public, now + int(days[0] * DAY), now + int(days[1] * DAY), networks, **options)
        self.keys[c.raw] = private
        return c

    def version1(self, c):
        """The same certificate as version 1, for the same key."""
        first = names.issue_v1(self.ca, c.name, c.public, c.not_before, c.not_after, c.networks)
        self.keys[first.raw] = self.keys[c.raw]
        return first

    def peer(self, name="visitor", networks=90, **options):
        c = name if not isinstance(name, str) else self.issue(name, networks)
        return Peer(self.lab, c, self.keys[c.raw], **options)


# --- the suite's own implementation ---

CA = Authority("example-net", start=int(time.time()) - 400 * DAY, end=int(time.time()) + 20 * 365 * DAY)


def make(name, networks=7, days=(-10, 200), ca=None, version=2, **options):
    """A certificate without a private key. A number as network is the end of the address."""
    networks = [f"10.20.30.{networks}/24"] if isinstance(networks, int) else networks
    start, end = (int(time.time() + d * DAY) for d in days)
    if version == 1:
        return names.issue_v1(ca or CA, name, os.urandom(32), start, end, networks, **options)
    return (ca or CA).issue(name, os.urandom(32), start, end, networks, **options)


@test(secs=5, namespace=False)
def own_checks(t):
    """The suite's own lists, stored texts and exchange: the vector of the document, limits, and refusal of wrong forms"""
    vector = pack_lists([("10.20.30.1", b"")])
    t.equal((vector.hex(), to_text(vector)), ("01040a141e0100000000", "boknames1:AQQKFB4BAAAAAA"), "test vector")
    t.equal({str(k): v for k, v in names.parse_text(to_text(vector)).items()}, {"10.20.30.1": b""}, "and back")
    t.equal(len(to_text(bytes(names.MAX_STORED))), names.MAX_TEXT, "longest text")
    v2, v1 = make("nas.bok", 5), make("nas.bok", 5, version=1)
    both = pack_list([v2, v1])
    t.equal(([c.raw for c in names.parse_list(both)[0]], both[0], len(names.entry(v2))), ([v1.raw, v2.raw], 1, 3 + len(v2.raw)), "a list with both versions, sorted")
    t.check(all(Pool([CA.cert]).accepts(c) for c in (v1, v2)), "their signatures")
    t.check(not Pool([Authority().cert]).accepts(v2) and not Pool([CA.cert], [v2.fingerprint]).accepts(v2), "another CA, and the block list")
    changed = enroll.parse_cert(2, v2.raw.replace(b"nas.bok", b"nas.bak"))
    t.check(not Pool([CA.cert]).accepts(changed), "a changed name")
    # The certificate in a handshake has no public key. The signature can contain the bytes that mark its beginning.
    for signature in (None, b"\x83\x40" * 32):
        c = make("nas.bok", 5, signature=signature)
        t.check(peer._read_payload(peer._payload(c, 7, 9), c.public) == (c, 7, 9), "a certificate in a handshake")
    for what, raw in SKIPPED(v2):
        t.equal(len(names.parse_list(raw + names.entry(v2))[0]), 1, f"skipped: {what}")
    big, wrong = b"\2\x10\0" + bytes(4096), names.entry(v2)

    def refused(what, func, *args):
        try:
            func(*args)
            t.check(False, f"{what} is refused")
        except names.FormatError:
            t.check(True, what)
    for what, raw in BROKEN_LISTS(v2):
        refused(what, names.parse_list, raw)
    names.parse_list(big * 31)
    for what, text in BROKEN_TEXTS(wrong):
        refused(what, names.parse_text, text)
    # Transfers.
    lists = {n: os.urandom(n) for n in (0, 1, 1050, 1051, 5000, MAX_LIST)}
    for size, count in ((names.REQUEST_SIZE, 125), (460, 320)):
        f = names.Fetch(None, size)
        states = []
        while not states or states[-1] == "more":
            states.append(f.step(names.answer(lists[MAX_LIST], f.message)))
        t.equal((len(states), bytes(f.data) == lists[MAX_LIST]), (count, True), f"requests of {size} bytes for the largest list")
    data = pack_list(make(f"node{i}", i) for i in range(1, 30))
    t.check(names.fetch(lambda q: names.answer(data, q)) == (data, -(-len(data) // 1050)), "a list")
    t.check(names.fetch(lambda q: names.answer(data, q), data) == (data, 1), "unchanged")
    t.equal(names.fetch(lambda q: names.answer(b"", q)), (b"", 1), "an empty list")
    others = [pack_list([make(f"x{i}", i)] * 40 + [make("y", i)]) for i in range(1, 6)]
    for changes, good in ((1, True), (2, True), (3, False)):
        served, asked = [data, *others], []

        def ask(q):
            asked.append(q)
            return names.answer(served[min(len(asked) // 2, changes)], q)
        try:
            t.check(names.fetch(ask)[0] == served[changes] and good, f"{changes} changes during the transfer")
        except names.FormatError as e:
            t.check(not good and "failed after" in str(e), f"{changes} changes during the transfer: {e}")
    # The store.
    now = time.time()
    old, new, moved, more = make("nas.bok", 5, (-50, 10)), make("NAS.bok", 5), make("nas.bok", 6), make("nas.bok", ["10.20.30.5/24", "2001:db8:30::5/64"], (-5, 300))
    t.equal({c.raw for c in Store([old, new, moved]).certs}, {new.raw, moved.raw}, "a renewal replaces the old one, another address does not")
    t.equal([c.raw for c in Store([new, old]).certs], [new.raw], "the older one is not added")
    t.equal([c.raw for c in Store([new, more]).certs], [more.raw], "additional address")
    t.equal({c.raw for c in Store([more, make("nas.bok", 5, (-1, 300))]).certs} >= {more.raw}, True, "fewer addresses do not replace")
    few = Store([make("a", 1, (-300, -29)), make("b", 2, (-300, -31)), make("c", 3, (5, 9)), make("d", 4, ca=Authority())]).list(Pool([CA.cert]), now)
    t.equal([c.name for c in few], ["a", "c"], "expired for 29 and 31 days, not valid yet, foreign CA")


def SKIPPED(c):
    """Entries that are skipped and counted, section 15.3."""
    head = 2 if c.raw[1] < 128 else 2 + (c.raw[1] & 127)
    padded = enroll.der(0x30, c.raw[head:] + enroll.der(0x89, b"x"))
    return [("version 0", names.entry(c, 0)), ("version 3", names.entry(c, 3)), ("version 255", names.entry(c, 255)), ("version 1 for one of version 2", names.entry(c, 1)),
            ("garbage", b"\2\0\5hello"), ("one byte", b"\1\0\1\0"), ("a CA", names.entry(CA.cert)), ("cut off inside", names.entry(enroll.Cert(2, c.raw[:-9]))),
            ("bytes behind the fields", names.entry(enroll.Cert(2, padded)))]


def BROKEN_LISTS(c):
    """Lists that are refused as a whole."""
    good = names.entry(c)
    return [("length 0", b"\2\0\0"), ("length 4097", b"\2\x10\1" + bytes(4097)), ("one byte is missing", good[:-1]), ("one byte behind it", good + b"\2"),
            ("two bytes behind it", good + b"\2\0"), ("length beyond the end", good + b"\2\xff\xff"), ("one byte too long", (b"\2\x10\0" + bytes(4096)) * 31 + b"\2\x0f\xa1" + bytes(4001))]


def BROKEN_TEXTS(good):
    """Texts that a phone cannot use, section 15.4."""
    one = [("10.20.30.10", good)]
    text = to_text(pack_lists(one))
    count = bytes([2]) + pack_lists(one)[1:]
    return [("another prefix", text.replace("boknames1", "boknames2")), ("no prefix", text[10:]), ("no content", "boknames1:"), ("padding", to_text(bytes([0, 0])) + "="),
            ("white space", text[:30] + "\n" + text[30:]), ("a space behind it", text + " "), ("other alphabet", "boknames1:+/+/"), ("unused bits", "boknames1:AB"), ("one letter less", text[:-1]),
            ("bytes behind it", to_text(pack_lists(one) + b"\0")), ("one address twice", to_text(pack_lists(one * 2))), ("17 lighthouses", to_text(pack_lists([(f"10.20.30.{i}", b"") for i in range(17)]))),
            ("count too high", to_text(count)), ("address of 5 bytes", to_text(b"\1\5" + bytes(9))), ("address of 0 bytes", to_text(b"\1\0" + bytes(4))),
            ("damaged list", to_text(pack_lists([("10.20.30.10", good[:-1])]))), ("length 0xffffffff", to_text(b"\1\4" + bytes(4) + b"\xff" * 4)),
            ("length 0x80000000", to_text(b"\1\4" + bytes(4) + b"\x80\0\0\0")), ("length 0x7fffffff", to_text(b"\1\4" + bytes(4) + b"\x7f\xff\xff\xff")),
            ("IPv4 address in 16 bytes", to_text(pack_lists([("::ffff:10.20.30.10", good)]))), ("list too long", to_text(b"\1\4" + bytes(4) + struct.pack("!I", MAX_LIST + 1) + bytes(MAX_LIST + 1))), ("one character too long", to_text(bytes(names.MAX_STORED)) + "A"), ("other text", "hello")]


# The table of cases in section 15.5. Each function makes certificates for one row, with random days, and
# says what must come out: addresses of names, names of addresses, and the problem of each certificate.
# form writes a name with or without the zone.
def case_renewal(rng, form):
    old, new = make(form("nas"), 5, (-rng.uniform(100, 300), rng.uniform(1, 90))), make(form("nas"), 5, (-rng.uniform(1, 90), 200))
    return [old, new], {"nas": [5]}, {5: "nas"}, {old.raw: "gone", new.raw: None}


def case_dismantled(rng, form):
    old, new = make(form("backup"), 6, (-200, rng.uniform(1, 90))), make(form("guest"), 6, (-rng.uniform(1, 90), 200))
    return [old, new], {"backup": None, "guest": [6]}, {6: "guest"}, {old.raw: "replaced", new.raw: None}


def case_same_name(rng, form):
    nas, phone = (make(form("nas"), n, (-rng.uniform(1, 300), 200)) for n in (5, 7))
    return [nas, phone], {"nas": None}, {5: None, 7: None}, {nas.raw: "ambiguous", phone.raw: "ambiguous"}


def case_expired_29(rng, form):
    nas, phone = make(form("nas"), 5, (-300, -rng.uniform(0.1, 29.9))), make(form("nas"), 7, (-rng.uniform(1, 300), 200))
    return [nas, phone], {"nas": None}, {5: None, 7: None}, {nas.raw: "expired", phone.raw: "ambiguous"}


def case_expired_31(rng, form):
    nas, phone = make(form("nas"), 5, (-300, -rng.uniform(30.1, 90))), make(form("nas"), 7, (-rng.uniform(1, 300), 200))
    return [nas, phone], {"nas": [7]}, {7: "nas", 5: None}, {nas.raw: "gone", phone.raw: None}


def case_moved(rng, form):
    old, new = make(form("nas"), 5, (-rng.uniform(100, 300), 60)), make(form("nas"), 8, (-rng.uniform(1, 90), 200))
    return [old, new], {"nas": None}, {5: None, 8: None}, {old.raw: "ambiguous", new.raw: "ambiguous"}


def case_versions(rng, form):
    start = -rng.uniform(1, 90)
    one, two = make(form("nas"), 5, (start, 200), version=1), make(form("nas"), ["10.20.30.5/24", "10.20.30.15/24"], (start, 200))
    return [one, two], {"nas": [5, 15]}, {5: "nas", 15: "nas"}, {one.raw: "gone", two.raw: None}


def case_not_answered(rng, form):
    """The rows of step 3 without a name, and an address outside of the VPN."""
    rows = [("desk.lab", "dots"), ("google.com", "dots"), ("google.com.bok", "dots"), ("wpad", "reserved"), ("isatap.bok", "reserved"), ("LOCALHOST", "reserved"), ("Living room", "characters"),
            ("gr\u00f6\u00dfe", "characters"), ("a_b", "characters"), ("-a", "characters"), ("a..b", "characters"), ("nas.bok.", "characters")]
    certs = [make(n, 20 + i) for i, (n, _) in enumerate(rows)] + [make(form("far"), ["10.20.31.5/24"])]
    return certs, {"desk": None, "google.com": None, "wpad": None, "far": None}, {20: None}, {c.raw: p for c, (_, p) in zip(certs, [*rows, (0, "address")])}


def case_expired_outside(rng, form):
    c = make(form("far"), ["10.20.31.5/24"], (-300, -rng.uniform(0.1, 29)))
    return [c], {"far": None}, {}, {c.raw: "expired"}


CASES = {f.__name__[5:]: f for f in (case_renewal, case_dismantled, case_same_name, case_expired_29, case_expired_31, case_moved, case_versions, case_not_answered, case_expired_outside)}
ZONES = ("bok", "bok.example.com")


def bystanders(rng):
    """Certificates that must not matter for any row."""
    kinds = [lambda i: make(f"other{i}", 100 + i, (-rng.uniform(1, 300), rng.uniform(1, 100))), lambda i: make(f"later{i}", 100 + i, (3, 9)),
             lambda i: make(f"past{i}", 100 + i, (-300, -rng.uniform(1, 60)))]
    return [rng.choice(kinds)(i) for i in range(rng.randrange(4))]


def judge_case(t, what, rng, zone, hosts_of, lookup, more=()):
    """One row of the table with random dates, spelling, bystanders and order. hosts_of(certs) gives the entries as
    (certificate, names, problem), lookup(certs, name) the addresses, the name for a reverse name, or None."""
    def form(name):
        return rng.choice((name + "." + zone, name, name.upper(), name.capitalize() + "." + zone.upper()))
    certs, known, owners, problems = CASES[what](rng, form)
    certs = [*certs, *bystanders(rng), *more]
    rng.shuffle(certs)
    entries = {raw: (n, p) for raw, n, p in hosts_of(certs)}
    for raw, problem in problems.items():
        c = next(c for c in certs if c.raw == raw)
        got = entries.get(raw, (None, "gone"))
        t.equal(got[1], problem, f"{what}: problem of {c.name!r}")
        t.equal(len(got[0] or []), int(problem is None), f"{what}: number of names of {c.name!r}")
    if lookup:
        for name, want in known.items():
            full = name if "." in name else f"{name}.{zone}"
            t.equal(lookup(certs, full), want and [f"10.20.30.{n}" for n in want], f"{what}: {full}")
            t.equal(lookup(certs, name), None, f"{what}: {name} without the zone")
        for n, want in owners.items():
            t.equal(lookup(certs, f"{n}.30.20.10.in-addr.arpa"), want and f"{want}.{zone}", f"{what}: reverse lookup of 10.20.30.{n}")
    return certs


def model_table(certs, zone="bok", faults=(), networks=("10.20.30.7/24",), hosts=None, **options):
    return Table(Settings(zone, hosts or {}), networks, certs, faults=faults, **options)


def model_ends(zone, faults=()):
    """The two functions that judge_case needs, made from the suite's own rules."""
    def hosts_of(certs):
        return [(e.cert.raw, e.names, e.problem) for e in model_table(certs, zone, faults).hosts(time.time()) if e.cert]

    def lookup(certs, name):
        r = model_table(certs, zone, faults).lookup(name, time.time())
        return None if r.kind != "known" else r.name or [str(a) for a in r.addrs]
    return hosts_of, lookup


@test(secs=20, cost=2, namespace=False)
def own_rules(t):
    """The suite's own rules for names against the table of cases of the document, many random variants of each row"""
    rng = random.Random(15)
    for zone in ZONES:
        for what in CASES:
            for _ in range(25):
                judge_case(t, what, rng, zone, *model_ends(zone))
    # The order has no effect, no name of a certificate has another ending or two labels in front of the zone.
    pool = [make(rng.choice(("nas", "NAS.bok", "guest.bok", "a.b.bok", "x.lab", "com")), rng.randrange(5, 9), (-rng.uniform(1, 200), rng.uniform(-60, 90))) for _ in range(150)]
    now = time.time()
    for i in range(400):
        certs = rng.sample(pool, rng.randrange(1, 8))
        rows = [(e.names, e.cert.raw, e.problem) for e in model_table(certs).hosts(now)]
        t.equal([(e.names, e.cert.raw, e.problem) for e in model_table(certs[::-1]).hosts(now)], rows, "order of the certificates")
        t.check(all(re.fullmatch(r"[a-z]+\.bok", n) for e in rows for n in e[0]), f"names: {rows}")
    # Rows of the table of lookups, literally.
    c = [make("nas.bok", 5), make("desk.lab", 6), make("web", 9)]
    table_ = model_table(c, "bok", hosts={"printer": "192.0.2.10", "a.b.bok": "192.0.2.11", "bok": "192.0.2.12"}, search=["example.com"])
    for name, kind, zone, retry in LOOKUPS:
        r = table_.lookup(name, now)
        t.equal((r.kind, r.zone, r.retry), (kind, zone, retry), f"lookup of {name!r}")
    t.equal([names.check_zone(z) for z in ("bok", "internal", "home.arpa", "a.home.arpa", "bok.example.com", "lab", "example.com", "x.arpa", "a.local")],
            [None] * 5 + ["warn"] * 2 + ["reserved"] * 2, "zones")


# name, kind, zone, retry, for the certificates nas.bok, desk.lab and web, fixed names, and the search domain example.com
LOOKUPS = [("", "foreign", "", False), (".", "foreign", "", False), ("nas.bok", "known", "bok", False), ("NAS.Bok.", "known", "bok", False), ("web.bok", "known", "bok", False),
           ("nas", "foreign", "", False), ("web", "foreign", "", False), ("printer", "foreign", "", False), ("desk.lab", "foreign", "", False), ("desk.lab.bok", "unknown", "bok", False),
           ("printer.bok", "known", "bok", False), ("a.b.bok", "known", "bok", False), ("bok", "known", "bok", False), ("x.bok", "unknown", "bok", True), ("X.BOK.", "unknown", "bok", True),
           ("x.y.bok", "unknown", "bok", False), ("wpad.bok", "unknown", "bok", False), ("-x.bok", "unknown", "bok", False), ("x_y.bok", "unknown", "bok", False), ("xbok", "foreign", "", False),
           ("x.notbok", "foreign", "", False), ("nas.bok.example.com", "unknown", "", False), ("bok.example.com", "unknown", "", False), ("www.example.com", "foreign", "", False),
           ("nas.example.com", "foreign", "", False), ("5.30.20.10.in-addr.arpa", "known", "", False), ("5.30.20.10.IN-ADDR.arpa.", "known", "", False),
           ("6.30.20.10.in-addr.arpa", "unknown", "", False), ("77.30.20.10.in-addr.arpa", "unknown", "", False), ("30.20.10.in-addr.arpa", "unknown", "", False),
           ("20.10.in-addr.arpa", "foreign", "", False), ("in-addr.arpa", "foreign", "", False), ("x.5.30.20.10.in-addr.arpa", "unknown", "", False),
           ("b._dns-sd._udp.0.30.20.10.in-addr.arpa", "unknown", "", False), ("300.30.20.10.in-addr.arpa", "unknown", "", False), ("05.30.20.10.in-addr.arpa", "unknown", "", False),
           ("5.31.20.10.in-addr.arpa", "foreign", "", False), ("10.2.0.192.in-addr.arpa", "known", "", False), ("13.2.0.192.in-addr.arpa", "foreign", "", False),
           ("8.b.d.0.1.0.0.2.ip6.arpa", "foreign", "", False), ("www.google.com", "foreign", "", False)]


def icmp_echo(src, dst, content):
    body = b"\x08\0\0\0\0\1\0\1" + content
    body = body[:2] + checksum(body).to_bytes(2, "big") + body[4:]
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0, 64, 1, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return head[:10] + checksum(head).to_bytes(2, "big") + head[12:] + body


@test(secs=10)
def own_peer(t):
    """The suite's own node: tunnels in both directions with real ones, data, tests, a relay, and what 1.0.0 does with a request"""
    net = Net(t, "LARB", isolated="ABX")
    lab = net.lab
    # The same address as the attacker's, but it can only reach lighthouse and relay directly.
    far = net.peer("far", 91)
    got = []
    near = net.peer("near", 92, place="R", port=5000, packet=lambda _, p: got.append(p))
    lab.A.config["static_host_map"][near.vpn] = [f"{lab.R.addr}:5000"]
    lab.start()
    tunnel = far.connect(lab.L)
    t.need(tunnel, "a tunnel to the lighthouse")
    t.equal((tunnel.cert.name, tunnel.vpn), ("node-lighthouse", lab.L.vpn), "the certificate of the other side")
    t.check(far.alive(tunnel), "answer to a test")
    far.send(tunnel, wire.MESSAGE, icmp_echo(far.vpn, lab.L.vpn, b"hello"))
    t.check(t.wait(lambda: any(c.endswith(b"hello") and c[20] == 0 for _, c in far.got(tunnel, wire.MESSAGE)), 3, "reply to a ping"), "data in both directions")
    t.equal(far.connect(lab.B, seconds=1), None, "precondition: no direct way to the other node")
    relay = far.connect(lab.R)
    t.need(relay, "a tunnel to the relay")
    through = far.connect(lab.B, relay=(relay, lab.B.vpn))
    t.need(through, "a tunnel through the relay")
    t.check(through.cert.name == "node-bravo" and far.alive(through), "it works in both directions")
    # The node begins the handshake, as a phone does with its lighthouse.
    lab.A.sh(f"timeout 3 {sys.executable} -c 'import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b\"question\", (\"{near.vpn}\", 53))'")
    t.wait(lambda: got, 3, "a packet of a node that opened the tunnel")
    t.check(got and got[0].endswith(b"question") and got[0][20:24][2:] == b"\0\x35", "its content")
    other = net.peer(net.version1(net.issue("old", 93)))
    with_v1 = other.connect(lab.L)
    t.check(with_v1 and other.alive(with_v1), "a certificate of version 1")
    stranger = net.peer(net.issue("stranger", 94, ca=Authority("other-net")))
    t.equal(stranger.connect(lab.L, seconds=1), None, "a certificate of another CA gets no tunnel")
    wrong = net.peer("wrong", 95, key=wire.Key())
    t.equal(wrong.connect(lab.L, seconds=1), None, "and another network key neither")
    errors = [e for p in (far, near, other, stranger, wrong) for e in p.events if "error" in e[1]]
    t.equal(errors, [], "faults of the suite's own node")


@test(secs=6)
def old_lighthouse(t):
    """Nebula 1.12.0 without the patch drops a request, stays silent and keeps the tunnel, as does Bok 1.0.0"""
    net = Net(t, "L", plain=True)
    net.lab.L.config["logging"]["level"] = "debug"
    net.lab.start()
    p = net.peer(key=None)
    tunnel = p.connect(net.lab.L)
    t.need(tunnel and p.alive(tunnel), "a tunnel")
    for _ in range(3):
        t.equal(p.exchange(tunnel, names.request(), 0.3), None, "no answer")
    t.check(p.alive(tunnel), "the same tunnel still works")
    t.equal(len(net.lab.L.grep("Unexpected packet received")), 3, "log lines")


@test(secs=8, previous=True)
def previous_version(t):
    """Bok 1.0.0: program and library ignore the section, also an invalid one. As a lighthouse it stays silent, as a node it is in the list"""
    if not t.previous:
        t.skip("there is no tag v1.0.0 to build the previous version from")
    old, c = f"{t.previous}/bin/bok", Checker(t)
    t.check(t.run(old, "-version").out.startswith("bok 1.0.0 "), "precondition: this is 1.0.0")
    host, key, pki = Host(t, "old", libbok=f"{t.previous}/libbok/libbok.so"), c.key.text, json.dumps(pki_texts(t, "node-alpha"))
    head = yaml_head(base_config())
    for what, text in (("valid", dict((x[0], x[1]) for x in SETTINGS_VALID)["the example"]), ("no mapping", "bok_names: 5\n"), ("reserved zone", "bok_names: {zone: local}\n"), ("unknown option", "bok_names: {zones: [bok]}\n")):
        c.section(KEYED + text)
        t.equal(t.run(old, "-test", "-config", c.path).returncode, 0, f"program 1.0.0, {what}")
        r = host.check(head + text, key, pki)
        t.check("error" not in r and r["warnings"] == [], f"library 1.0.0, {what}: {r}")
    net = Net(t, "LA")
    lighthouse, node = net.lab.L, net.lab.A
    lighthouse.config["bok_names"] = node.config["bok_names"] = {"zone": "lab"}
    lighthouse.config["logging"]["level"], lighthouse.binary = "debug", old
    lighthouse.start()
    p = net.peer("visitor.bok", 90)
    tunnel = p.connect(lighthouse)
    t.need(tunnel, "a tunnel to the old lighthouse")
    t.equal((p.exchange(tunnel, names.request(), 0.5), p.alive(tunnel)), (None, True), "it does not answer, and the tunnel stays")
    t.equal(len(lighthouse.grep("Unexpected packet received")), 1, "its log line")
    lighthouse.stop()
    program(t)
    lighthouse.binary, node.binary = t.bok, old
    net.lab.start()
    t.need(net.lab.connected(node, lighthouse), "an old node reaches a new lighthouse")
    shows(lighthouse, [["node-alpha.lab"], ["node-lighthouse.lab"]], "it is in the list", 12)


# --- settings, section 15.2 ---

LONG = ".".join(["a" * 63, "b" * 63, "c" * 61])  # 189 characters
HOSTS = "bok_names:\n  hosts:\n"
LIKE_KEY = "aB3" + "x" * 40  # 43 characters that the filter for the output hides
# What, section, text of the error behind "bok_names", line of the error counted from the name of the section.
SETTINGS_ERRORS = [
    *[(f"section: {v or 'nothing'}", f"bok_names: {v}\n", ": must be a mapping", 0) for v in ("", "null", "[bok]", "bok", "5", "false", '""')],
    ("zones", "bok_names:\n  zones: [bok]\n", ".zones: unknown option", 1), ("search", "bok_names:\n  zone: bok\n  search: x\n", ".search: unknown option", 2),
    ("unknown options in the order of the alphabet, before others", "bok_names:\n  zone: 5\n  zz: 1\n  aa: 1\n", ".aa: unknown option", 3),
    ("an unusual name", "bok_names:\n  Zone: bok\n", ": unknown option", 1), ("a name of 33 characters", f"bok_names:\n  {'a' * 33}: 1\n", ": unknown option", 1),
    *[(f"enabled: {v or 'nothing'}", f"bok_names:\n  enabled: {v}\n", ".enabled: must be true or false", 1) for v in ("", "null", "1", '"true"', "maybe", "[true]", "{a: true}")],
    *[(f"zone: {v[:20] or 'nothing'}", f"bok_names:\n  zone: {v}\n", ".zone: not a DNS name", 1)
      for v in ("", "null", "5", "true", "[bok]", "{a: bok}", '""', "bok.", ".bok", '"."', "a..b", "-bok", "bok-", "a.-b.c", "b_k", "b\u00f6k", '"b k"', '"123"', "bok.123", "a" * 64, LONG + "c", '"*.bok"')],
    *[(f"zone: {v}", f"bok_names:\n  zone: {v}\n", ".zone: reserved", 1)
      for v in ("local", "LOCAL", "lab.local", "localhost", "a.localhost", "onion", "a.b.onion", "invalid", "x.invalid", "arpa", "in-addr.arpa", "30.20.10.in-addr.arpa", "ip6.arpa", "xhome.arpa")],
    *[(f"hosts: {v or 'nothing'}", f"bok_names:\n  hosts: {v}\n", ".hosts: must be a mapping", 1) for v in ("", "null", "[printer]", "printer", "5", "true")],
    ("65 names", HOSTS + "".join(f"    h{i}: 192.0.2.{i + 1}\n" for i in range(65)), ".hosts: more than 64 names", None),
    *[(f"name {v[:20]}", f"{HOSTS}    a: 192.0.2.1\n    {v}: 192.0.2.10\n", ".hosts: not a DNS name", 3)
      for v in ("-x", "x-", "x.", '"x y"', "x_y", "dr\u00fccker", '""', "x..bok", ".bok", '"5"', "a" * 64, ".".join(["a" * 60] * 4) + ".abcdef.bok")],
    ("a complete name that is too long", f"bok_names:\n  zone: {LONG}\n  hosts:\n    a.{'x' * 62}.{LONG}: 192.0.2.10\n", ".hosts: not a DNS name", 3),
    *[(f"name {v}", f"{HOSTS}    {v}: 192.0.2.10\n", ".hosts: the name is not in the zone", 2) for v in ("printer.lab", "a.b", "printer.xbok", "bok.lab", "printer.bok.lab")],
    ("a name in the default zone", "bok_names:\n  zone: bok.example.com\n  hosts:\n    printer.bok: 192.0.2.10\n", ".hosts: the name is not in the zone", 3),
    ("printer and printer.bok", f"{HOSTS}    printer.bok: 192.0.2.10\n    printer: 192.0.2.10\n", ".hosts: the name appears twice", 2),
    ("upper and lower case", f"{HOSTS}    printer: 192.0.2.10\n    PRINTER: 192.0.2.11\n", ".hosts: the name appears twice", 2), ("the zone twice", f"{HOSTS}    bok: 192.0.2.10\n    BOK: 192.0.2.11\n", ".hosts: the name appears twice", 2),
    *[(f"addresses {v[:20] or 'nothing'}", f"{HOSTS}    printer: {v}\n", ".hosts: must have 1 to 8 addresses", 2)
      for v in ("", "null", "[]", "5", "true", "{a: 192.0.2.1}", "[" + ", ".join(f"192.0.2.{i}" for i in range(1, 10)) + "]")],
    *[(f"address {v}", f"{HOSTS}    printer: {v}\n", ".hosts: not a usable address", 2)
      for v in ("printer.lab", '""', "192.0.2", "192.0.2.01", "192.0.2.10/32", "192.0.2.10:631", '"[2001:db8::1]"', "0.0.0.0", '"::"', "127.0.0.1", "127.1.2.3", '"::1"', "224.0.0.1", "239.1.2.3", '"ff02::1"',
                "255.255.255.255", '"fe80::1%eth0"', '"::ffff:127.0.0.1"', '"::ffff:0.0.0.0"', "[192.0.2.1, 0.0.0.0]", "[5]", "[null]", "[[192.0.2.1]]", "[192.0.2.1, true]", "[192.0.2.1, 192.0.2.1]", '[192.0.2.1, "::ffff:192.0.2.1"]', '["2001:db8::1", "2001:DB8:0::1"]')],
    ("a zone like a network key without prefix", f"bok_names:\n  zone: {LIKE_KEY}\n", ".zone: not a DNS name", 1), ("a name like a network key", f"{HOSTS}    {LIKE_KEY}: 192.0.2.10\n", ".hosts: not a DNS name", 2),
    ("enabled before zone", "bok_names:\n  hosts: 5\n  zone: 5\n  enabled: 5\n", ".enabled: must be true or false", 3), ("zone before hosts", "bok_names:\n  hosts: 5\n  zone: 5\n", ".zone: not a DNS name", 2),
    ("hosts in the order of their names", f"{HOSTS}    c: x\n    b: []\n    a: 192.0.2.1\n", ".hosts: must have 1 to 8 addresses", 3),
    ("an error although it is switched off", "bok_names:\n  enabled: false\n  zone: local\n", ".zone: reserved", 2),
]
# What, section, zone for the warning.
SETTINGS_VALID = [
    ("empty mapping", "bok_names: {}\n", None), ("defaults written out", "bok_names: {enabled: true, zone: bok, hosts: {}}\n", None), ("switched off", "bok_names: {enabled: false}\n", None),
    *[(f"zone {z}", f"bok_names: {{zone: {z}}}\n", None) for z in ("BOK", "internal", "Internal", "home.arpa", "vpn.home.arpa", "bok.example.com", LONG)],
    *[(f"zone {z}", f"bok_names: {{zone: {z}}}\n", names.lower(z)) for z in ("lab", "LAB", "example.com", "bok.internal", "nas.bok", "notlocal", "arpa.example")],
    ("a zone that is too long for a key", f"bok_names: {{zone: {LIKE_KEY}x}}\n", names.lower(LIKE_KEY) + "x"), ("a name in lower case, as long as a key", f"{HOSTS}    {LIKE_KEY.lower()}: 192.0.2.1\n", None),
    ("a warning although it is switched off", "bok_names: {enabled: false, zone: lab}\n", "lab"),
    ("the example", 'bok_names:\n  enabled: true\n  zone: bok\n  hosts:\n    printer: 192.0.2.10\n    camera.bok: [10.20.30.91, "2001:db8::10"]\n', None),
    ("the zone itself, several labels, upper case", f"{HOSTS}    bok: 192.0.2.1\n    A.b.c.bok: 192.0.2.1\n    Printer: '::ffff:192.0.2.1'\n    localhost: 192.0.2.2\n", None),
    ("a name of 253 characters", f"bok_names:\n  zone: {LONG}\n  hosts:\n    {'x' * 63}: 192.0.2.10\n    {'y' * 63}.{LONG}: 192.0.2.10\n", None),
    ("64 names with 8 addresses", HOSTS + "".join(f"    h{i}: [{', '.join(f'192.0.2.{j}' for j in range(1, 9))}]\n" for i in range(64)), None),
    ("aliases and a merge key", "x: &z lab\ny: &h {printer: &a 192.0.2.10}\nbok_names:\n  zone: *z\n  hosts:\n    <<: *h\n    camera: [*a]\n", "lab"),
    ("private, link-local and shared addresses", f"{HOSTS}    a: [10.0.0.1, 169.254.1.1, 100.64.0.1, 'fe80::1', 'fd00::1', 8.8.8.8]\n", None),
]


@test(secs=4, namespace=False)
def settings_program(t):
    """Every error of the section with its line, valid settings and their warnings, in the program"""
    c = program(t)
    for what, text, error, line in SETTINGS_ERRORS:
        c.section(KEYED + text)
        c.invalid(what, f"FILE:LINE: bok_names{error}", line="ANY" if line is None else BOK_LINE + 2 + line)
    for what, text, zone in SETTINGS_VALID:
        c.section(KEYED + text)
        out = c.valid(what).out
        found = re.findall(r"bok_names\.zone: names in \S+ are never looked up on the Internet", out)
        t.equal(found, [ZONE.format(zone)] if zone else [], f"{what}: warnings")
        t.check(not zone or re.search(r"(?m)^.*level=WARN.*bok_names\.zone: .*$", out), f"{what}: level of the warning")
    secret = c.key.text
    c.section(f"{KEYED}bok_names:\n  zone: {secret}\n")
    r = c.invalid("a key as zone", "FILE:LINE: bok_names.zone: not a DNS name", line=BOK_LINE + 3)
    t.check(secret[5:15] not in r.err, "the value is not shown")


@test(secs=3, namespace=False)
def settings_files(t):
    """The section in files of its own, in several ones, and errors in both sections"""
    c = program(t)
    main = c.head + KEYED.replace("{keys}", c.keys)
    t.write("d/a.yml", main)
    t.write("d/names.yml", "\nbok_names:\n  zone: lab\n")
    t.check(ZONE.format("lab") in c.valid("a file of its own", t.path("d")).out, "it is read")
    t.write("d/names.yml", "\nbok_names:\n  zone: local\n")
    c.invalid("an error there", f"{t.path('d/names.yml')}:3: bok_names.zone: reserved", t.path("d"))
    t.write("d/z.yml", "bok_names: {}\n")
    c.invalid("two sections", f"bok_names section in more than one file: {t.path('d/names.yml')}, {t.path('d/z.yml')}", t.path("d"))
    t.write("d/a.yml", main + "  x: 1\n")
    c.invalid("an error in the section bok comes first", f"{t.path('d/a.yml')}:{BOK_LINE + 2}: bok.x: unknown option", t.path("d"))
    for text in ("bok_names:\n  zone: local\n" + c.head + KEYED + "  x: 1\n", KEYED.join((c.head, "  x: 1\nbok_names: 5\n"))):
        c.section(text, "\n")
        r = c.run()
        t.check(r.returncode == 1 and re.fullmatch(r"bok: \S+:\d+: bok\.x: unknown option\n", r.err), f"errors in both sections: {r.err!r}")
    # Then the values that Nebula cannot use.
    refused = c.head + "handshakes: {retries: 5000}\n"
    c.section(KEYED + "bok_names: {zone: local}\n", refused)
    r = c.run()
    t.check(r.returncode == 1 and "bok_names.zone: reserved" in r.err and "retries" not in r.err, f"an error in bok_names comes before refused values: {r.err!r}")
    c.section(KEYED + "bok_names: {zone: bok}\n", refused)
    t.check("handshakes.retries: must be between" in c.run().err, "precondition: the value is refused")
    c.section(KEYED + "---\nbok_names: 5\n")
    c.valid("only the first document counts")
    c.section("bok_names: {zone: lab}\n")
    c.invalid("without the section bok", "no bok section in FILE")
    c.section(KEYED + "bok_names: {}\nbok_names: {}\n")
    c.invalid("the section twice in one file, message of Nebula's loader", "ANY")
    c.section(KEYED + "Bok_names: 5\nbok-names: 5\n")
    c.valid("other names of sections are ignored")


@test(secs=3)
def settings_library(t):
    """The same errors from bok_check, with the code config"""
    host = library(t)
    key, pki = t.add_key(wire.Key()).text, json.dumps(pki_texts(t, "node-alpha"))
    head = yaml_head(base_config())
    first = head.count("\n") + 1
    for what, text, error, line in SETTINGS_ERRORS:
        r = host.check(head + text, key, pki)
        want = rf"config:{r'[0-9]+' if line is None else first + line}: bok_names{re.escape(error)}"
        t.check(r.get("code") == "config" and re.fullmatch(want, r.get("error", "")), f"{what}: {error!r}, line {line}, got {str(r)[:200]}")
        r = json.loads(host.call("bok_names", head + text, pki, None))
        t.check(r.get("code") == "config" and re.fullmatch(want, r.get("error", "")), f"{what}: from bok_names, got {str(r)[:200]}")
    for what, text, zone in SETTINGS_VALID:
        r = host.check(head + text, key, pki)
        t.need("error" not in r, f"{what} is valid: {str(r)[:200]}")
        t.equal([w for w in r["warnings"] if "bok_names.zone" in w], [ZONE.format(zone)] if zone else [], f"{what}: warnings")
    r = host.check(head.replace("bok: {}", "bok: {x: 1}") + "bok_names: 5\n", key, pki)
    t.check("bok.x: unknown option" in r.get("error", ""), f"the section bok comes first: {r}")
    r = host.check(head + "bok_names: 5\n", "nonsense", pki)
    t.equal(r.get("code"), "config", "and the keys come later")


def entries_of(node):
    """The entries of bok ctl bok-names -json."""
    r = node.ctl("bok-names", "-json")
    node.t.need(r.returncode == 0, f"bok-names -json: {r.out}{r.err}")
    return json.loads(r.out)["hosts"]


def shows(node, want, what, seconds=2):
    """The names that the node shows, each entry with its list of names. It may need a moment after a start or reload."""
    end, got = time.monotonic() + seconds, None
    while got != want and time.monotonic() < end:
        got = [e["names"] for e in entries_of(node)]
        time.sleep(0.05)
    return node.t.equal(got, want, what)


@test(secs=6)
def settings_reload(t):
    """An invalid section in a reload changes nothing in the names, a valid one applies at once"""
    program(t)
    lab = Net(t, "L").lab
    n = lab.L
    n.config["bok_names"] = {"zone": "bok.example.com", "hosts": {"printer": "192.0.2.10"}}
    lab.start()
    first = [["printer.bok.example.com"], ["node-lighthouse.bok.example.com"]]
    shows(n, first, "names at the start")
    for what, section in (("wrong zone", {"zone": "local"}), ("no mapping", None), ("unknown option", {"zones": ["lab"]}), ("wrong address", {"hosts": {"a": "x"}})):
        n.config["bok_names"] = section
        n.write()
        since = len(n.log())
        t.equal(n.ctl("reload").returncode, 1, f"{what}: exit code of the reload")
        lines = n.grep("The bok_names section cannot be used, the previous settings stay active", since)
        t.check(len(lines) == 1 and "level=ERROR" in lines[0] and "error=" in lines[0] and "subsystem=bok" in lines[0], f"{what}: log line {lines}")
        shows(n, first, f"{what}: the names stay")
    # The rest of the configuration applies nevertheless.
    n.config["logging"]["level"] = "debug"
    n.write()
    n.ctl("reload")
    t.check("debug" in n.ctl("log-level").out, "the rest of the reload applies")
    n.config["bok_names"] = {"zone": "lab", "hosts": {"camera": "192.0.2.11"}}
    n.write()
    since = len(n.log())
    t.equal(n.ctl("reload").returncode, 0, "a valid section")
    shows(n, [["camera.lab"], ["node-lighthouse.lab"]], "new zone and new fixed name")
    t.check(ZONE.format("lab") in n.log()[since:], "the warning appears again")
    # An error in the section bok does not hold back a valid section bok_names.
    good, n.config["bok"], n.config["bok_names"] = n.config["bok"], {**n.config["bok"], "max_datagram": 5}, {"zone": "corp"}
    n.write()
    t.equal(n.ctl("reload").returncode, 1, "a wrong section bok with a valid section bok_names")
    shows(n, [["node-lighthouse.corp"]], "the valid section applies")
    n.config["bok"] = good
    del n.config["bok_names"]
    n.write()
    t.equal(n.ctl("reload").returncode, 0, "without the section")
    shows(n, [["node-lighthouse.bok"]], "the defaults")


# --- the lighthouse, section 15.8 ---

STATE = "/run/state"


class House:
    """A lighthouse that stores in /run/state. certs are in its file before the first start, content replaces the whole file."""

    def __init__(self, t, certs=(), content=None, nodes="L", state=STATE, options=None, **more):
        program(t)
        self.t, self.net = t, Net(t, nodes, **more)
        self.lab, self.n, self.state = self.net.lab, self.net.lab.L, state
        self.visitor = self.net.issue("visitor.bok", 90)
        self.known, self.recorder = [self.n.cert, self.visitor, *certs], []
        os.mkdir(STATE, 0o700)
        if certs or content is not None:
            self.store(self.known, content)
        for k, v in (options or {}).items():
            self.n.config = put(self.n.config, k, v)
        self.pool = Pool([CA.cert])

    def store(self, certs=(), content=None):
        with open(f"{STATE}/names", "wb") as f:
            f.write(names.FILE_HEAD + pack_list(certs) if content is None else content)
        os.chmod(f"{STATE}/names", 0o600)

    def start(self, wait=True):
        # A relative path would lead to the right directory from here, so only the rule keeps the node from using it.
        self.n.start(wait, ["env", "-C", "/run", *([f"STATE_DIRECTORY={self.state}"] if self.state else ["-u", "STATE_DIRECTORY"]), *self.recorder])
        return self

    def restart(self, change=None):
        self.n.stop()
        if change:
            change()
        return self.start()

    def visit(self, cert=None, **options):
        """A node of the suite with a tunnel to the lighthouse. By default its certificate is already known."""
        p = self.net.peer(cert or self.visitor, **options)
        tunnel = p.connect(self.n)
        self.t.need(tunnel, "a tunnel to the lighthouse")
        p.ask = lambda message: self.ask(p, tunnel, message)
        p.tunnel = tunnel
        return p

    def ask(self, p, tunnel, message):
        """The answer to one message, or None. A test behind it shows that the message has been handled."""
        seen = len(p.got(tunnel, wire.CONTROL, 0xB0))
        p.send_names(tunnel, message)
        self.t.need(p.alive(tunnel, 5), "the tunnel still works")
        got = p.got(tunnel, wire.CONTROL, 0xB0)[seen:]
        self.t.check(len(got) <= 1, "at most one answer to a message")
        return got[0][1] if got else None

    def expected(self, now=None):
        """The list that the suite would make from all known certificates."""
        return Store(self.known, self.pool).list(self.pool, now or self.n.now())

    def handed_out(self, p, what, seconds=12):
        """Waits until the list is the expected one, and returns its bytes."""
        end = time.monotonic() + seconds
        while True:
            data = names.fetch(p.ask)[0]
            if data == (want := pack_list(self.expected())) or time.monotonic() > end:
                break
            time.sleep(0.3)
        got = [c.name for c in names.parse_list(data)[0]]
        self.t.check(data == want, f"{what}: expected {[c.name for c in names.parse_list(want)[0]]}, got {got}")
        return data

    def stored(self):
        """The certificates in the file."""
        with open(f"{STATE}/names", "rb") as f:
            raw = f.read()
        self.t.check(raw.startswith(names.FILE_HEAD), f"begin of the file: {raw[:12]!r}")
        found, skipped = names.parse_list(raw[len(names.FILE_HEAD):], MAX_STORE)
        self.t.equal(skipped, 0, "unusable entries in the file")
        return found

    def stores(self, what, seconds=12):
        """Waits until the file contains the known certificates."""
        want = {c.raw for c in Store(self.known, self.pool).certs}

        def same():
            return os.path.exists(f"{STATE}/names") and {c.raw for c in self.stored()} == want
        self.t.check(self.t.wait(same, seconds, f"{what}: the file is complete"), f"{what}: the file contains the known certificates")


def judge_exchange(t, ask, data):
    """All rows of the table in section 15.7, for an end that has the list data. ask returns the answer or None."""
    digest, length, count = hashlib.sha256(data).digest(), len(data), 0

    def answer(what, q, offset, part, sent=True):
        nonlocal count
        count += 1
        raw = ask(q)
        if part is None:
            t.check(raw is None, f"{what}: no answer, got {raw and raw[:60]!r}")
            return
        if not t.check(raw is not None, f"{what}: an answer"):
            return
        t.check(len(raw) <= len(q), f"{what}: the answer has {len(raw)} bytes, the request {len(q)}")
        r = parse_message(raw)
        if t.check(r is not None, f"{what}: at least 50 bytes, got {len(raw)}"):
            t.equal((r.version, r.kind, r.number, r.offset, r.length), (1, 2, q[2:10], offset, length), f"{what}: fields")
            t.check(r.digest == digest and r.part == part, f"{what}: hash and part of {len(part)} bytes, got {len(r.part)}")
    for size in (50, 51, 460, 1100, 1300):
        room, what = size - HEAD, f"{size} bytes"
        for other in (names.ZEROS, b"\xff" * 32, digest[:31] + bytes([digest[31] ^ 1])):
            answer(f"{what}, another hash", names.request(0, other, size), 0, data[:room])
        for offset in (1, 5000, 0xFFFFFFFF):
            answer(f"{what}, another hash, offset {offset}", names.request(offset, names.ZEROS, size), 0, data[:room])
        answer(f"{what}, the hash", names.request(0, digest, size), 0, b"")
        for offset in {1, 700, length - 1, length, length + 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, *([0x100000000 - room] if room else [])} - {0, -1}:
            answer(f"{what}, the hash, offset {offset}", names.request(offset, digest, size), offset, data[offset:offset + room])
    answer("ignored fields", names.request(0, digest, 200, rest=b"\xff" * 154), 0, b"")
    answer("ignored fields, another hash", names.request(9, names.ZEROS, 200, rest=os.urandom(154)), 0, data[:150])
    good = names.request(0, digest, 300)
    for what, raw in (("49 bytes", good[:49]), ("10 bytes", good[:10]), ("2 bytes", good[:2]), ("1 byte", good[:1]), ("empty", b""), ("an answer", names.reply(b"12345678", 0, digest, length, bytes(100))),
                      *((f"version {v}", bytes([v]) + good[1:]) for v in (0, 2, 255)), *((f"kind {k}", good[:1] + bytes([k]) + good[2:]) for k in (0, 2, 4, 255))):
        answer(what, raw, 0, None)
    # Kind 3 is a question for updates, since 1.3.0. Without one, the lighthouse says "nothing there", see updates.answers.
    raw = ask(good[:1] + b"\3" + good[2:])
    t.check(raw is None or raw == names.reply(good[2:10], 0, names.ZEROS, 0, kind=4), f"kind 3: {raw and raw[:60]!r}")
    return count


@test(secs=6, namespace=False)
def own_faults(t):
    """Mistakes built into the suite's own lighthouse and rules are found by the checks that judge the product"""
    data = pack_list(make(f"node{i}", i) for i in range(1, 40))
    t.check(judge_exchange(t, lambda q: names.answer(data, q), data) > 60, "without a mistake nothing is found")
    judge_exchange(t, lambda q: names.answer(b"", q), b"")

    def found(check):
        """The number of failed checks."""
        f = T.__new__(T)
        f.failures, f.checks = [], 0
        with contextlib.redirect_stdout(io.StringIO()):
            check(f)
        return len(f.failures)
    for fault in ("any kind", "too long", "no unchanged"):
        t.check(found(lambda f: judge_exchange(f, lambda q: names.answer(data, q, [fault]), data)), f"exchange: {fault}")
    t.equal(found(lambda f: judge_exchange(f, lambda q: names.answer(data, q), data)), 0, "exchange: no fault")
    rng = random.Random(3)
    for fault, rows in (("oldest", "renewal dismantled"), ("newest wins", "same_name moved"), ("no grace", "expired_29"), ("dots", "not_answered"), ("reserved", "not_answered"), ("bare", "renewal")):
        for what in rows.split():
            t.check(found(lambda f: judge_case(f, what, rng, "bok", *model_ends("bok", [fault]))), f"rules, {what}: {fault}")


@test(secs=8)
def exchange(t):
    """The lighthouse answers each kind of request as the table says, never with more bytes, and survives nonsense"""
    h = House(t, [make(f"node{i}.bok", i) for i in range(20, 45)]).start()
    p = h.visit()
    data = h.handed_out(p, "the list from the file")
    t.need(len(data) > 3000, "precondition: a list of several parts")
    t.note(checks=judge_exchange(t, p.ask, data))
    before, rng = h.n.memory(), random.Random(4)
    good = names.request(0, hashlib.sha256(data).digest(), 1100)
    for i in range(6000):
        raw = bytearray(rng.choice((good, good[:rng.randrange(120)], rng.randbytes(rng.randrange(200)))))
        for _ in range(rng.randrange(3)):
            if raw:
                raw[rng.randrange(len(raw))] = rng.randrange(256)
        p.send_names(p.tunnel, bytes(raw))
        if i % 200 == 0:
            p.alive(p.tunnel)
    t.check(p.alive(p.tunnel, 10), "the lighthouse works after 6000 random messages")
    t.check(h.n.memory() - before < 40, f"memory grew by {h.n.memory() - before:.0f} MiB")
    h.handed_out(p, "the same list afterwards", 0)
    t.equal(h.n.grep("level=(ERROR|WARN).*(request|message|names)"), [], "no log entry for nonsense")
    # Two phones at the same time, one with small requests.
    other = h.visit(h.net.issue("other", 91, ca=CA))
    h.known.append(other.cert)
    results = [Background(lambda q=q, size=size: names.fetch(q.ask, size=size)[0]) for q, size in ((p, 460), (other, 1100))]
    t.check(all(len(names.parse_list(r.join())[0]) >= 27 for r in results), "two transfers at the same time")


@test(secs=16)
def list_content(t):
    """Which certificates are handed out: versions, expired, future, foreign and blocked ones, and unusable entries of the file"""
    c = [make("valid.bok", 11), make("old.bok", 12, version=1), make("both.bok", 13), make("past29.bok", 14, (-300, -29.5)), make("past31.bok", 15, (-300, -30.5)),
         make("future.bok", 16, (5, 100)), make("foreign.bok", 17, ca=Authority("other-net")), make("blocked.bok", 18), make("desk.lab", 19), make("Living room", 20),
         make("nas.bok", 21), make("nas.bok", 22), make("six.bok", ["10.20.30.23/24", "2001:db8:30::23/64"]), make("outside.bok", ["10.20.31.5/24"])]
    h = House(t)
    blocked = c[7].fingerprint.hex()
    h.n.config["pki"]["blocklist"] = [blocked]
    # The other curve needs a CA of its own.
    p256 = authority(t, "p256-net", -300 * DAY, "80000h", "-curve", "P256")
    c.append(enroll.parse_cert(2, enroll.from_pem(sign(t, "curve.bok", p256, number=24)["cert"])[0][1]))
    with open(p256 + ".crt") as f:
        curve_ca = f.read()
    t.write("net-ca.crt", CA.cert.pem + curve_ca)
    h.n.config["pki"]["ca"] = t.path("net-ca.crt")
    cas = [CA.cert, enroll.parse_cert(2, enroll.from_pem(curve_ca)[0][1])]
    h.pool = Pool(cas, [blocked])
    h.known += c
    unusable = b"".join(raw for _, raw in SKIPPED(c[0]))
    entries = [names.entry(x) for x in h.known]
    h.store(content=names.FILE_HEAD + b"".join(entries[:4]) + unusable + b"".join(entries[4:]))
    h.start()
    p = h.visit()
    data = h.handed_out(p, "list")
    t.equal(sorted(x.name for x in names.parse_list(data)[0]), sorted(["node-lighthouse", "visitor.bok", "valid.bok", "old.bok", "both.bok", "past29.bok", "future.bok", "desk.lab", "Living room", "nas.bok", "nas.bok",
                                                                      "six.bok", "outside.bok", "curve.bok"]), "names, literally")
    lines = h.n.grep("Certificates in the list of names cannot be read")
    t.check(len(lines) == 1 and f"count={len(SKIPPED(c[0]))}" in lines[0] and "level=WARN" in lines[0] and f"{STATE}/names" in lines[0], f"log line about unusable entries: {lines}")
    lines = h.n.grep("Two certificates have the same name, it is not answered")
    t.check(len(lines) == 1 and "nas.bok" in lines[0] and all(x.fingerprint.hex() in lines[0] for x in c[10:12]), f"log line about equal names: {lines}")
    lines = h.n.grep("Names are handed out")
    t.check(len(lines) == 1 and "level=INFO" in lines[0] and f"file={STATE}/names" in lines[0] and "subsystem=bok" in lines[0], f"log line at the start: {lines}")
    # The way out for a host with a new address: the old certificate goes to the block list.
    h.n.config["pki"]["blocklist"].append(c[10].fingerprint.hex())
    h.pool = Pool(cas, [blocked, c[10].fingerprint])
    h.n.write()
    t.equal(h.n.ctl("reload").returncode, 0, "reload with a longer block list")
    h.handed_out(p, "after the reload, without waiting for the next collection", 1.5)
    t.check(any(e["names"] == ["nas.bok"] and e["addrs"] == ["10.20.30.22"] for e in entries_of(h.n)), "the name is no longer ambiguous")


@test(secs=45)
def collecting(t):
    """New nodes appear within 10 seconds, renewals replace, a node that is switched off stays, also after a restart"""
    h = House(t).start()
    p = h.visit()
    begun = time.monotonic()
    h.handed_out(p, "lighthouse and visitor")
    t.check(time.monotonic() - begun < 11.5, "within 10 seconds")
    t.equal(stat.S_IMODE(os.stat(f"{STATE}/names").st_mode), 0o600, "mode of the file")
    issue = h.net.issue
    first = [issue("nas.bok", 5), issue("guest.bok", 6), issue("moved.bok", 7), issue("v1.bok", 8), issue("twice.bok", ["10.20.30.9/24", "10.20.30.19/24"])]
    first[3] = h.net.version1(first[3])
    peers = [h.visit(c) for c in first]
    h.known += first
    since = time.time()
    h.handed_out(p, "five new nodes")
    h.stores("five new nodes")
    t.check(time.time() - since < 13, "file and list within one collection")
    lines = h.n.grep("List of names changed")
    t.check(lines and "hosts=7" in lines[-1] and "level=INFO" in lines[-1], f"log line: {lines}")
    for x in peers:
        x.close()
    # A renewal in another way of writing, another address, fewer addresses, and an older certificate that comes later.
    second = [issue("NAS.bok", 5, (-1, 300)), issue("moved.bok", 17, (-1, 300)), issue("twice.bok", ["10.20.30.9/24"], (-1, 300)), issue("guest.bok", 6, (-50, 150))]
    for c in second:
        h.visit(c)
    h.known += second
    h.handed_out(p, "renewals")
    have = {c.raw for c in names.parse_list(names.fetch(p.ask)[0])[0]}
    t.equal([c.raw in have for c in (first[0], second[0], first[2], second[1], first[4], second[2], first[1], second[3])], [False, True, True, True, True, True, True, False], "which ones are left")
    h.stores("renewals")
    t.equal(sorted(os.listdir(STATE)), ["names"], "no other file is left")
    h.restart()
    p = h.visit()
    t.check(names.fetch(p.ask)[0] == pack_list(h.expected()), "directly after a restart, with all nodes switched off")
    # Killed, not stopped: the file was complete before.
    h.n.kill()
    h.start()
    h.handed_out(h.visit(), "after a crash", 1)


@test(secs=40, cost=2)
def storage(t):
    """The file is missing, damaged, too long, no file at all, not writable, or the disk is full. The node runs in all cases"""
    c = make("nas.bok", 5)
    h = House(t, [c])
    good, bad = names.FILE_HEAD + pack_list(h.known), f"{STATE}/names.bad"
    cases = [("empty", b""), ("another first line", b"boknames2\n" + good[10:]), ("no line break", good[:9] + good[10:]), ("cut off", good[:-1]), ("one byte behind it", good + b"\2"),
             ("text", b"hello\n"), ("garbage", os.urandom(5000)), ("too long", names.FILE_HEAD + names.entry(c) * (MAX_STORE // len(names.entry(c)) + 1)), ("length of 4097", good + b"\2\x10\1" + bytes(4097))]
    for what, content in cases:
        h.store(content=content)
        since = len(h.n.log())
        h.start()
        lines = h.n.grep("The stored names cannot be used", since)
        t.check(len(lines) == 1 and "level=WARN" in lines[0] and "error=" in lines[0] and f"{STATE}/names" in lines[0], f"{what}: log line {lines}")
        t.check(t.wait(lambda: os.path.exists(bad) and os.path.exists(f"{STATE}/names"), 3, f"{what}: the old file was renamed and a new one written"), what)
        with open(bad, "rb") as f:
            t.check(f.read() == content, f"{what}: names.bad has the old content")
        t.equal([x.name for x in h.stored()], ["node-lighthouse"], f"{what}: the new file")
        h.n.stop()
        os.unlink(bad)
    # One entry that cannot be read is no reason to give up the others.
    h.store(content=names.FILE_HEAD + SKIPPED(c)[0][1] + good[10:])
    h.start()
    shows(h.n, [["nas.bok"], ["node-lighthouse.bok"], ["visitor.bok"]], "one unusable entry between readable ones")
    t.check(not os.path.exists(bad), "the file is not put aside")
    h.n.stop()
    # Things that are no regular file must not block the start.
    for what, create in (("pipe", os.mkfifo), ("directory", os.mkdir)):
        os.unlink(f"{STATE}/names")
        create(f"{STATE}/names")
        h.start()
        shows(h.n, [["node-lighthouse.bok"]], f"a {what} instead of the file")
        h.n.stop()
        for f in os.listdir(STATE):
            shutil.rmtree(f"{STATE}/{f}") if os.path.isdir(f"{STATE}/{f}") else os.unlink(f"{STATE}/{f}")
        h.store(h.known)
    # A link is no regular file, even if it leads to a good one.
    t.write("elsewhere", good)
    os.unlink(f"{STATE}/names")
    os.symlink(t.path("elsewhere"), f"{STATE}/names")
    h.start()
    shows(h.n, [["node-lighthouse.bok"]], "a link to a good file is not followed")
    h.n.stop()
    with open(t.path("elsewhere"), "rb") as f:
        t.check(f.read() == good, "and the other file is unchanged")
    for f in os.listdir(STATE):
        os.unlink(f"{STATE}/{f}")
    h.store(h.known)
    # What an interrupted attempt has left, also a link to another file.
    t.write("other", "precious")
    os.symlink(t.path("other"), f"{STATE}/names.new")
    os.unlink(f"{STATE}/names")
    h.start()
    t.wait(lambda: os.path.exists(f"{STATE}/names"), 3, "the file is written")
    with open(t.path("other")) as f:
        t.equal(f.read(), "precious", "a link with the name of the temporary file is not followed")
    t.equal([x.name for x in h.stored()], ["node-lighthouse"], "the file is written nevertheless")
    h.n.stop()
    # STATE_DIRECTORY.
    os.mkdir("/run/second")
    for value, folder in (("/run/second:/run/state", "/run/second"), ("state", None), ("./state", None), ("", None), (None, None), ("state:/run/second", None)):
        for f in ("/run/second/names", f"{STATE}/names"):
            if os.path.exists(f):
                os.unlink(f)
        h.state, since = value, len(h.n.log())
        h.start()
        shows(h.n, [["node-lighthouse.bok"]], f"STATE_DIRECTORY {value!r}")
        time.sleep(0.3)
        t.equal([d for d in ("/run/second", STATE) if os.path.exists(f"{d}/names")], [folder] if folder else [], f"STATE_DIRECTORY {value!r}: directory with the file")
        first = h.n.ctl("bok-names").out.splitlines()[0]
        t.check(first.endswith(f"stored in {folder}/names" if folder else ", not stored"), f"STATE_DIRECTORY {value!r}: {first!r}")
        h.n.stop()


@test(secs=50)
def storage_errors(t):
    """A directory that cannot be written and a full disk: one log line, and the file is completed later"""
    program(t)
    h = House(t)
    cannot = "The names cannot be stored"
    # Root of a namespace ignores the mode of a directory, but not a file system that is read-only.
    remount = f"mount --options-mode ignore -o remount,{{}} {STATE}"
    sh(f"mount -t tmpfs -o size=64k,mode=700 tmpfs {STATE} && {remount.format('ro')}")
    h.start()
    p = h.visit()
    h.handed_out(p, "a directory that is read-only")
    time.sleep(1)
    lines = h.n.grep(cannot)
    t.check(len(lines) == 1 and "level=WARN" in lines[0] and "error=" in lines[0] and "file=" in lines[0], f"one log line after two attempts: {lines}")
    t.check(re.search(r"^list: .*, not stored$", h.n.ctl("bok-names").out.splitlines()[0]), "bok-names says that nothing is stored")
    # ip netns exec gave the node a view of the mounts of its own.
    sh(f"{remount.format('rw')} && nsenter -t {h.n.pid} -m {remount.format('rw')}")
    h.stores("it can be written again, without a new node")
    # Full disk, for a while.
    fd = os.open(f"{STATE}/filler", os.O_WRONLY | os.O_CREAT)
    with contextlib.suppress(OSError):
        while os.write(fd, bytes(4096)):
            pass
    os.close(fd)
    with open(f"{STATE}/names", "rb") as f:
        before = f.read()
    new = h.net.issue("late.bok", 33)
    h.visit(new)
    h.known.append(new)
    h.handed_out(p, "a full disk")
    t.wait(lambda: len(h.n.grep(cannot)) == 2, 12, "a second log line, because it had worked in between")
    with open(f"{STATE}/names", "rb") as f:
        t.check(f.read() == before, "the old file is untouched")
    t.check(not os.path.exists(f"{STATE}/names.new"), "nothing is left of the new file, because a full disk needs the space")
    t.check(h.n.ctl("bok-names").out.splitlines()[0].endswith("not stored"), "bok-names says that the names are not stored now")
    os.unlink(f"{STATE}/filler")
    h.stores("there is room again")
    t.check(h.n.ctl("bok-names").out.splitlines()[0].endswith(f"stored in {STATE}/names"), "and that they are again")
    t.equal(len(h.n.grep(cannot)), 2, "log lines")
    t.check(h.n.proc.poll() is None and p.alive(p.tunnel), "the node runs")


@test(secs=45)
def clock_and_ca(t):
    """A wrong clock, a CA that is missing and a wrong entry in the block list, each with a restart, lose nothing"""
    others = Authority("second-net", start=int(time.time()) - 400 * DAY)
    c = [make("nas.bok", 5, (-5, 200)), make("fresh.bok", 6, (-1, 30)), make("second.bok", 7, (-300, 200), ca=others), make("past.bok", 8, (-300, -10))]
    h = House(t, c)
    h.net.certify(h.n, "node-lighthouse", ["10.20.30.10/24"], days=(-300, 19 * 365))
    h.known[0], h.pool = h.n.cert, Pool([CA.cert, others.cert])
    both, one = CA.cert.pem + others.cert.pem, CA.cert.pem
    h.n.config["pki"]["ca"] = both
    h.store(h.known)
    h.n.offset = 0
    h.start()
    p = h.visit()
    first = h.handed_out(p, "the correct state")
    p.close()

    def correct(what):
        nonlocal p
        h.n.config["pki"].update(ca=both, blocklist=[])
        h.pool = Pool([CA.cert, others.cert])
        h.n.set_clock(0)
        h.restart()
        p = h.visit()
        t.check(names.fetch(p.ask)[0] == first, f"{what}: after the correction the list is the same")
        t.equal({x.raw for x in h.stored()}, {x.raw for x in h.known}, f"{what}: and the file")
        p.close()
    for what, change, want in (("200 hours behind", lambda: h.n.set_clock(-200 * 3600), ["fresh.bok", "nas.bok", "node-lighthouse", "past.bok", "second.bok", "visitor.bok"]),
                               ("10 years ahead", lambda: h.n.set_clock(3650 * DAY), ["node-lighthouse"]),
                               ("CA missing", lambda: h.n.config["pki"].update(ca=one), ["fresh.bok", "nas.bok", "node-lighthouse", "past.bok", "visitor.bok"]),
                               ("blocked by mistake", lambda: h.n.config["pki"].update(blocklist=[c[0].fingerprint.hex()]), ["fresh.bok", "node-lighthouse", "past.bok", "second.bok", "visitor.bok"])):
        h.restart(change)
        count = f"list: {len(want)} certificates, "
        t.check(t.wait(lambda: h.n.ctl("bok-names").out.startswith(count), 3, f"{what}: {count}"), f"{what}: the list has {len(want)} certificates")
        correct(what)
    # The same while the node runs. The next collection makes a new list from the same store.
    h.n.set_clock(3650 * DAY)
    t.check(t.wait(lambda: h.n.ctl("bok-names").out.startswith("list: 1 certificates, "), 13, "a clock step of 10 years"), "the list becomes shorter")
    h.n.set_clock(0)
    p = h.visit()
    t.check(t.wait(lambda: names.fetch(p.ask)[0] == first, 13, "the clock is right again", 0.5), "and complete again")


@test(secs=14, cost=2)
def largest_list(t):
    """More certificates than fit into 128 KiB: those that end first are left out, with one log line for each"""
    group = ["x" * 60 + f"{i:03}" for i in range(58)]
    c = [make(f"node{i}.bok", 20 + i, (-10, 100 + i), groups=group) for i in range(45)]
    t.need(3500 < len(c[0].raw) <= 4096 and MAX_LIST < sum(len(x.raw) for x in c) < MAX_STORE, f"precondition: certificates of {len(c[0].raw)} bytes")
    h = House(t, c).start()
    p = h.visit()
    want = h.expected()
    data, count = names.fetch(p.ask)
    t.check(data == pack_list(want), f"the {len(want)} certificates that end last, got {len(names.parse_list(data)[0])}")
    t.check(MAX_LIST - 4100 < len(data) <= MAX_LIST, f"size of the list: {len(data)}")
    t.equal(count, -(-len(data) // 1050), "number of requests")
    t.check(names.fetch(p.ask, size=460)[0] == data, "the same with small requests")
    out = {x.fingerprint.hex() for x in h.known} - {x.fingerprint.hex() for x in want}
    time.sleep(11)  # a second collection repeats nothing
    lines = h.n.grep("A certificate does not fit into the list of names")
    t.equal(sorted(re.search(r"fingerprint=([0-9a-f]{64})", x)[1] for x in lines), sorted(out), "one log line for each that is left out")
    t.equal(len(h.stored()), len(h.known), "all of them stay in the file")


@test(secs=12)
def change_during_transfer(t):
    """The list changes between two requests: the answer has the new hash and offset 0, and the phone begins again"""
    c = [make(f"node{i}.bok", 20 + i) for i in range(30)]
    h = House(t, c)
    h.n.config["pki"]["blocklist"] = []
    h.start()
    p = h.visit()
    before = h.handed_out(p, "the list")
    for changes, good in ((1, True), (3, False)):
        asked = []

        def ask(q):
            asked.append(q)
            if len(asked) in (2, 4, 6)[:changes]:
                h.n.config["pki"]["blocklist"].append(c[len(h.n.config["pki"]["blocklist"])].fingerprint.hex())
                h.pool = Pool([CA.cert], h.n.config["pki"]["blocklist"])
                h.n.write()
                t.equal(h.n.ctl("reload").returncode, 0, "reload")
                want = pack_list(h.expected())
                r = t.wait(lambda: (r := parse_message(p.ask(q))).digest == hashlib.sha256(want).digest() and r, 2, "the new list is there")
                t.check(r and r.offset == 0 and r.part == want[:len(q) - HEAD], "an answer from the beginning of the new list")
            return p.ask(q)
        try:
            data = names.fetch(ask, size=600)[0]
            t.check(good and data == pack_list(h.expected()) and data != before, f"{changes} change: the new list arrives")
        except names.FormatError as e:
            t.check(not good, f"{changes} changes: {e}")


@test(secs=16)
def who_answers(t):
    """Only a lighthouse with enabled names answers. No rule of the firewall, no tun device and no port is needed"""
    program(t)
    net = Net(t, "LA")
    lab = net.lab
    lab.L.config["firewall"]["inbound"] = []
    lab.A.config["firewall"]["inbound"] = []
    lab.start()
    h = House.__new__(House)
    h.t, h.net, h.lab, h.n, h.pool = t, net, lab, lab.L, Pool([CA.cert])
    p = net.peer("visitor.bok", 90)
    p.tunnel = p.connect(lab.L)
    t.need(p.tunnel, "a tunnel")
    p.ask = lambda m: h.ask(p, p.tunnel, m)
    h.known = [lab.L.cert, lab.A.cert, p.cert]
    h.handed_out(p, "a lighthouse without inbound rules")
    p.send(p.tunnel, wire.MESSAGE, names_packet(p.vpn, lab.L.vpn))
    p.send(p.tunnel, wire.MESSAGE, icmp_echo(p.vpn, lab.L.vpn, b"hello"))
    t.check(p.alive(p.tunnel) and not p.got(p.tunnel, wire.MESSAGE), "its firewall still drops everything else, also to port 53")
    t.check(not lab.L.sh("ss -lunH '( sport = :53 )'").strip(), "no listener on port 53")
    # A node that is no lighthouse.
    other = p.connect(lab.A)
    t.need(other, "a tunnel to an ordinary node")
    for q in (names.request(), names.request(size=50), b"", names.reply(b"12345678", 0, names.ZEROS, 0)):
        t.equal(h.ask(p, other, q), None, "an ordinary node does not answer")
    r = lab.A.ctl("bok-names")
    t.equal((r.returncode, r.out), (0, "names: this node is no lighthouse\n"), "bok-names on an ordinary node")
    t.equal(json.loads(lab.A.ctl("bok-names", "-json").out), {"hosts": []}, "bok-names -json there")
    # Switched off and on again.
    for enabled in (False, True, False):
        lab.L.config["bok_names"] = {"enabled": enabled}
        lab.L.write()
        t.equal(lab.L.ctl("reload").returncode, 0, "reload")
        r = t.wait(lambda: (p.ask(names.request()) is not None) == enabled, 2, f"enabled: {enabled}")
        t.check(r, f"enabled: {enabled} applies at once")
        if not enabled:
            t.equal((lab.L.ctl("bok-names").out, json.loads(lab.L.ctl("bok-names", "-json").out)), ("names: switched off\n", {"hosts": []}), "bok-names while it is switched off")
    # Without a tun device, and am_lighthouse only with the next start.
    lab.A.stop()
    lab.L.stop()
    lab.L.config["bok_names"] = {}
    lab.L.config["tun"] = {"disabled": True}
    lab.L.start()
    p.tunnel = p.connect(lab.L)
    h.known = [lab.L.cert, p.cert]
    h.handed_out(p, "a lighthouse without a tun device")


def names_packet(src, dst):
    from lookup import query
    return udp_packet(src, 40000, dst, 53, query("nas.bok"))


@test(secs=20)
def switched_off(t):
    """With enabled: false nothing is collected, and the file stays as it is"""
    h = House(t, [make("nas.bok", 5)], options={"bok_names": {"enabled": False}})
    with open(f"{STATE}/names", "rb") as f:
        before = f.read()
    h.start()
    new = h.net.issue("late.bok", 6)
    p = h.visit(new)
    t.equal(p.ask(names.request()), None, "no answer")
    time.sleep(11.5)
    with open(f"{STATE}/names", "rb") as f:
        t.check(f.read() == before and os.listdir(STATE) == ["names"], "the file stays as it is")
    h.n.config["bok_names"]["enabled"] = True
    h.n.write()
    h.n.ctl("reload")
    h.known.append(new)
    h.handed_out(p, "after a reload that switches it on, with the file from before")


@test(secs=14)
def through_a_relay(t):
    """The same message through a relay between ordinary nodes, as far as the relay can see only encrypted packets"""
    program(t)
    net = Net(t, "LRB", isolated="BX")
    lab = net.lab
    # B hands out names as well, but is not known to anybody as a lighthouse.
    lab.B.config["lighthouse"] = {"am_lighthouse": True, "hosts": []}
    lab.B.config["static_host_map"] = {}
    lab.R.config["static_host_map"][lab.B.vpn] = [f"{lab.B.addr}:23817"]
    lab.start()
    p = net.peer("visitor.bok", 90)
    t.equal(p.connect(lab.B, seconds=1), None, "precondition: no direct way")
    relay = p.connect(lab.R)
    t.need(relay, "a tunnel to the relay")
    tunnel = p.connect(lab.B, relay=(relay, lab.B.vpn))
    t.need(tunnel, "a tunnel through the relay")
    data = names.fetch(lambda q: p.exchange(tunnel, q))[0]
    got = {c.name for c in names.parse_list(data)[0]}
    t.check("node-bravo" in got, f"the list arrives: {got}")
    judge_exchange(t, lambda q: p.exchange(tunnel, q, 0.3), data)


def fingerprints(node, name):
    """The certificates that the node shows under a name."""
    return [e["fingerprint"] for e in entries_of(node) if e["names"] == [name]]


@test(secs=45)
def back_to_the_former(t):
    """A renewed certificate is blocked, or its CA removed, and the node uses the previous one again: the name comes back, also after a restart"""
    second = Authority("second-net", start=int(time.time()) - 400 * DAY, end=int(time.time()) + 3000 * DAY)
    h = House(t)
    both = CA.cert.pem + second.cert.pem
    h.n.config["pki"].update(ca=both, blocklist=[])
    h.start()
    hosts = {}
    for name, number, ca in (("nas.bok", 5, None), ("cam.bok", 6, second)):
        hosts[name] = h.net.issue(name, number), h.net.issue(name, number, (-1, 300), ca=ca)

    def use(which, what):
        """Both hosts contact the lighthouse with that certificate, and it is the one that belongs to the name."""
        peers = [h.visit(c[which]) for c in hosts.values()]
        want = {n: [c[which].fingerprint.hex()] for n, c in hosts.items()}
        t.wait(lambda: {n: fingerprints(h.n, n) for n in hosts} == want, 12, what, 0.3)
        for n in hosts:
            t.equal(fingerprints(h.n, n), want[n], f"{what}: {n}")
        return peers
    for p in use(0, "the first certificates"):
        p.close()
    for p in use(1, "the renewed ones"):
        p.close()
    h.n.config["pki"].update(ca=CA.cert.pem, blocklist=[hosts["nas.bok"][1].fingerprint.hex()])
    h.n.write()
    t.equal(h.n.ctl("reload").returncode, 0, "the reload that blocks one and removes the CA of the other")
    use(0, "back to the first ones")
    data = {c.raw for c in names.parse_list(names.fetch(h.visit().ask)[0])[0]}
    t.equal([[c.raw in data for c in x] for x in hosts.values()], [[True, False]] * 2, "what is handed out")
    h.restart()
    for n, c in hosts.items():
        t.equal(fingerprints(h.n, n), [c[0].fingerprint.hex()], f"after a restart, with both hosts switched off: {n}")
    # The CA comes back. Both certificates are still there, and the newest wins.
    h.n.config["pki"]["ca"] = both
    h.n.write()
    h.n.ctl("reload")
    t.wait(lambda: fingerprints(h.n, "cam.bok") == [hosts["cam.bok"][1].fingerprint.hex()], 2, "the CA is back")
    t.equal([fingerprints(h.n, n) for n in hosts], [[hosts["nas.bok"][0].fingerprint.hex()], [hosts["cam.bok"][1].fingerprint.hex()]], "with the CA, the renewed certificate counts again")


@test(secs=50)
def longer_again(t):
    """A node had a certificate for a short time and uses its longer one again after the end of the short one: the name stays"""
    h = House(t).start()
    long = h.net.issue("nas.bok", 5)
    h.visit(long).close()
    t.wait(lambda: fingerprints(h.n, "nas.bok") == [long.fingerprint.hex()], 12, "the long certificate", 0.3)
    short = h.net.issue("nas.bok", 5, (-0.5, 25 / DAY))
    h.visit(short).close()
    t.wait(lambda: fingerprints(h.n, "nas.bok") == [short.fingerprint.hex()], 12, "the short one", 0.3)
    t.equal(fingerprints(h.n, "nas.bok"), [short.fingerprint.hex()], "the newest valid certificate counts")
    time.sleep(max(0, short.not_after + 2 - time.time()))
    h.visit(long)
    t.wait(lambda: fingerprints(h.n, "nas.bok") == [long.fingerprint.hex()], 12, "the long one again", 0.3)
    t.equal(fingerprints(h.n, "nas.bok"), [long.fingerprint.hex()], "after the end of the short one, the long one counts again")
    h.restart()
    t.wait(lambda: fingerprints(h.n, "nas.bok"), 2, "the names after a restart")
    t.equal(fingerprints(h.n, "nas.bok"), [long.fingerprint.hex()], "after a restart")


@test(secs=16)
def full_store(t):
    """A store full of certificates of a CA that was removed: they make room for the nodes that are there"""
    stolen = Authority("stolen-net", start=int(time.time()) - 400 * DAY, end=int(time.time()) + 3000 * DAY)
    group = ["x" * 60 + f"{i:03}" for i in range(58)]
    old = [make(f"fake{i:03}.bok", 100 + i, (-10, 2000), ca=stolen, groups=group) for i in range(70)]
    old = old[:MAX_STORE // len(names.entry(old[0]))]
    filler = [make(f"small{i:03}.bok", 200, (-10, 2000), ca=stolen) for i in range((MAX_STORE - len(pack_list(old))) // 190)]
    t.need(0 <= MAX_STORE - len(pack_list(old + filler)) < 1000, "precondition: the file is full")
    h = House(t)
    h.store(content=names.FILE_HEAD + pack_list(old + filler))
    h.start()
    nodes = [h.visit(h.net.issue(f"node{i}.bok", 20 + i)) for i in range(4)]
    want = sorted(["node-lighthouse.bok", *(p.cert.name for p in nodes)])
    t.wait(lambda: sorted(n for e in entries_of(h.n) for n in e["names"]) == want, 12, "all nodes are in the list", 0.3)
    shows(h.n, [[n] for n in want], "nodes that are there", 1)
    t.check(os.path.getsize(f"{STATE}/names") <= MAX_STORE + 10, "size of the file")


@test(secs=16)
def stored_at_the_end(t):
    """A node that only a reload has collected is in the file if the lighthouse stops directly afterwards"""
    h = House(t).start()
    t.wait(lambda: os.path.exists(f"{STATE}/names"), 3, "the first file")
    for i, end in enumerate(("SIGTERM", "SIGTERM", "SIGINT")):
        new = h.net.issue(f"new{i}.bok", 20 + i)
        h.visit(new).close()
        t.equal(h.n.ctl("reload").returncode, 0, "reload")
        t.need([f"new{i}.bok"] in [e["names"] for e in entries_of(h.n)], "precondition: the reload has collected it")
        t.need(new.raw not in {c.raw for c in h.stored()}, "precondition: it is not in the file yet")
        t.equal(h.n.stop(getattr(signal, end)), 0, "exit code")
        t.check(new.raw in {c.raw for c in h.stored()}, f"new{i}.bok is in the file after {end}")
        h.start()
        t.check([f"new{i}.bok"] in [e["names"] for e in entries_of(h.n)], f"new{i}.bok is in the list after the start")


@test(secs=16)
def file_calls(t):
    """The system calls around the file: opened without following links or waiting, a new file, flushed before the rename, and the directory after it"""
    h = House(t, [make("nas.bok", 5)])
    trace = t.path("L.trace")
    h.recorder = [sys.executable, "-B", f"{os.path.dirname(os.path.abspath(names.__file__))}/trace.py", trace, t.path("L.control")]

    def calls():
        with open(trace) as f:
            return [json.loads(x) for x in f if x.endswith("\n")]
    os.symlink("/dev/null", f"{STATE}/names.new")  # the rest of an interrupted attempt
    h.start()
    h.visit(h.net.issue("late.bok", 6))
    t.wait(lambda: len(h.stored()) == 4, 13, "the file with the new node", 0.3)
    seen = calls()
    reads = [e for e in seen if e["name"] == "openat" and e.get("path") == f"{STATE}/names"]
    t.need(reads, "precondition: the recorder sees that the file is read")
    for flag, value in (("O_NOFOLLOW", os.O_NOFOLLOW), ("O_NONBLOCK", os.O_NONBLOCK)):
        t.check(all(e["args"][2] & value for e in reads), f"the file is read with {flag}")
    at = next((i for i, e in enumerate(seen) if e["name"] == "openat" and e.get("path") == f"{STATE}/names.new"), None)
    t.need(at is not None, "the new file is created")
    flags = seen[at]["args"][2]
    t.check(flags & os.O_CREAT and flags & os.O_EXCL and not flags & os.O_TRUNC, f"it is a new one: flags {flags:#x}")
    t.check(any(e["name"].startswith("unlink") and e.get("path") == f"{STATE}/names.new" for e in seen[:at]), "an old one is removed before")
    order = [(e["name"].removesuffix("at2").removesuffix("at"), e.get("path")) for e in seen[at:] if e["name"] in ("fsync", "fdatasync", "rename", "renameat", "renameat2") or e.get("path") == STATE]
    t.equal(order[:4], [("fsync", None), ("rename", f"{STATE}/names.new"), ("open", STATE), ("fsync", None)], "flushed, renamed, and the directory flushed")


@test(secs=14)
def too_large(t):
    """A node with a certificate above 4096 bytes is not in the list, and the log says so once"""
    h = House(t).start()
    large = h.net.issue("large.bok", 9, groups=["x" * 97 + f"{i:03}" for i in range(45)])
    t.need(len(large.raw) > 4500, "precondition: size of the certificate")
    p = h.net.peer(large)
    tunnel = p.connect(h.n)
    t.need(tunnel and p.alive(tunnel), "the node has a tunnel with its large certificate")
    time.sleep(11)
    t.check("large.bok" not in [n for e in entries_of(h.n) for n in e["names"]], "it is not in the list")
    time.sleep(10)  # one more collection
    lines = [x for x in h.n.grep("does not fit") if large.fingerprint.hex() in x]
    t.equal(len(lines), 1, "log lines about it")


@test(secs=6)
def ambiguous_names(t):
    """bok-names for ambiguous names: name in the zone, in the certificate, beginning and end, newest first and next to each other. The log names all of them"""
    def moment(seconds):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))
    cam = [make("cam", 22, (-3, 200)), make("cam.bok", 23, (-10, 200)), make("CAM.bok", 21, (-30, 200))]
    tv, past = [make("TV", 32, (-2, 200)), make("tv.bok", 31, (-20, 200))], make("Cam", 24, (-300, -5))
    others = [make("Living room", 40), make("desk.lab", 41), make("nas.bok", 5), make("Zoo", 42), make("bad_one", 44)]
    h = House(t, [*cam, *tv, past, *others])
    h.n.config["pki"]["blocklist"] = []
    h.start()
    shows(h.n, [["nas.bok"], ["node-lighthouse.bok"], ["visitor.bok"], ["zoo.bok"], *[[]] * 9], "names")
    lines = h.n.ctl("bok-names").out.splitlines()

    def place(c):
        return next((i for i, x in enumerate(lines) if c.fingerprint.hex() in x), None)
    for what, group in (("cam.bok", [*cam, past]), ("tv.bok", tv)):
        for c in group:
            want = f"-  {c.networks[0].split('/')[0]}  since {moment(c.not_before)}  until {moment(c.not_after)}  problem: {'expired' if c is past else 'ambiguous'}  name: {what}  {quoted(c.name)}  {c.fingerprint.hex()}"
            t.equal(next((x for x in lines if c.fingerprint.hex() in x), None), want, f"the line for {c.name!r}")
        at = [place(c) for c in group]
        t.equal(at, list(range(at[0] or 0, (at[0] or 0) + len(group))), f"{what}: next to each other, the newest first")
    first_other = min(place(c) for c in others if c.name in ("Living room", "desk.lab", "bad_one"))
    t.check(max(i for i, x in enumerate(lines) if x.startswith("zoo.bok")) < min(place(c) for c in (*cam, *tv)) and max(place(c) for c in (*cam, *tv, past)) < first_other,
            "first the entries with a name, then the ambiguous ones, then all others")
    t.equal(lines[-3:], ADVICE, "the advice at the end")

    def logged(full, since=0):
        return [x for x in h.n.grep("Two certificates have the same name, it is not answered", since) if full in x]
    found = logged("cam.bok")
    t.check(len(found) == 1 and all(c.fingerprint.hex() in found[0] for c in (*cam, past)), f"one line in the log with all four certificates of cam.bok, also the expired one: {found}")
    t.check(len(logged("tv.bok")) == 1 and "advice=" in logged("tv.bok")[0], "one line for tv.bok, with the advice")
    since = len(h.n.log())
    h.n.config["pki"]["blocklist"] = [cam[2].fingerprint.hex()]
    h.n.write()
    h.n.ctl("reload")
    t.wait(lambda: logged("cam.bok", since), 2, "another line after one of them was blocked")
    found = logged("cam.bok", since)
    t.check(len(found) == 1 and all(c.fingerprint.hex() in found[0] for c in (*cam[:2], past)) and cam[2].fingerprint.hex() not in found[0], f"a new line with the certificates that are left: {found}")
    t.equal(logged("tv.bok", since), [], "nothing new about tv.bok")


@test(secs=3)
def hidden_rest(t):
    """A name that looks like the beginning of a private key does not hide what comes behind it in the output of bok-names"""
    begin = "-----BEGIN NEBULA X25519 PRIVATE KEY-----"
    c = [make(begin, 43), make("cam.bok", 21), make("cam.bok", 22), make("desk.lab", 41)]
    h = House(t, c).start()
    t.wait(lambda: h.n.ctl("bok-names").returncode == 0, 2, "the command")
    out = h.n.ctl("bok-names").out
    t.equal([x.name for x in c if x.fingerprint.hex() not in out], [], "certificates that are missing in the text")
    t.equal(out.splitlines()[-3:], ADVICE, "the advice behind it")
    raw = h.n.ctl("bok-names", "-json").out
    try:
        shown = {e["fingerprint"] for e in json.loads(raw)["hosts"]}
    except ValueError as e:
        shown = set()
        t.check(False, f"-json gives JSON: {e}")
    t.equal([x.name for x in c if x.fingerprint.hex() not in shown], [], "certificates that are missing in the JSON form")


ADVICE = ["Ambiguous names:", "- If a host got a new address, put the fingerprint of its old certificate into pki.blocklist on every lighthouse.",
          "- If two hosts have the same name, sign a new certificate with another name for one of them, install it, and then block its old one in the same way."]


def judge_advice(t, where, text):
    """The two cases in README and manual: a host with a new address, and two hosts with one name."""
    text = one_line(text)
    t.check(re.search("(?i)(new|another|different) address", text) and re.search("(?i)block", text), f"{where}: a host with a new address: block its old certificate: {text[:400]!r}")
    t.check(re.search(r"(?i)(another|different|new|other) name\b", text) and re.search("(?i)new certificate|sign", text), f"{where}: two hosts with one name: a new certificate with another name: {text[:400]!r}")


@test(secs=40)
def advice(t):
    """Two real computers have the same name. After following the advice both are connected and both names are answered"""
    h = House(t, nodes="LAB")
    lab, nodes = h.lab, (h.lab.A, h.lab.B)
    old = [h.net.certify(n, "cam.bok", [f"{n.vpn}/24"], days=days) for n, days in zip(nodes, ((-30, 200), (-3, 200)))]
    h.start()
    for n in nodes:
        n.start()

    def of(n):
        return next((e for e in entries_of(h.n) if e["addrs"] == [n.vpn]), {})
    t.wait(lambda: [of(n).get("problem") for n in nodes] == ["ambiguous"] * 2, 13, "the name is ambiguous", 0.3)
    out = h.n.ctl("bok-names").out
    t.equal(out.splitlines()[-3:], ADVICE, "the advice of bok-names")
    for path in ("README.md", "doc/man/bok.1"):
        with open(f"{t.root}/{path}") as f:
            text = one_line(re.sub(r"(?m)^\.[A-Z][a-z] ", "", f.read()))
        # The place that names the block list next to equal names.
        found = [text[max(0, m.start() - 500):m.end() + 700] for m in re.finditer("ambiguous|same name|have this name", text) if "blocklist" in text[max(0, m.start() - 500):m.end() + 700]]
        t.need(found, f"{path} says what to do about equal names")
        judge_advice(t, path, " ".join(found))
    # Sign a new certificate with another name for one of them, install it, block its old one.
    new = h.net.certify(lab.A, "cam2.bok", [f"{lab.A.vpn}/24"], days=(-0.01, 200))
    lab.A.stop()
    lab.A.start()
    t.need(lab.connected(lab.A, h.n), "the computer with the new certificate is connected")
    h.n.config["pki"]["blocklist"] = [old[0].fingerprint.hex()]
    h.n.write()
    t.equal(h.n.ctl("reload").returncode, 0, "the old certificate is blocked")
    want = [(lab.A, "cam2.bok", new), (lab.B, "cam.bok", old[1])]
    t.wait(lambda: all(of(n).get("names") == [name] for n, name, _ in want), 13, "both names are answered", 0.3)
    for n, name, c in want:
        e = of(n)
        t.equal((e.get("names"), e.get("fingerprint"), e.get("problem"), e.get("connected")), ([name], c.fingerprint.hex(), None, True), f"{name}")
        t.check(lab.connected(h.n, n), f"{name} is connected")
    data = names.parse_list(names.fetch(h.visit().ask)[0])[0]
    found = Table(Settings(), ["10.20.30.7/24"], data)
    t.equal([[str(a) for a in found.lookup(name, time.time()).addrs] for _, name, _ in want], [[n.vpn] for n, _, _ in want], "addresses that a phone would answer")
    # What the advice prevents: blocking alone takes a computer off the network.
    h.n.config["pki"]["blocklist"].append(old[1].fingerprint.hex())
    h.n.write()
    h.n.ctl("reload")
    t.check(t.wait(lambda: not h.n.ping(lab.B, 1), 12, "the tunnel is closed", 0.2), "precondition: blocking the certificate in use disconnects a computer")


@test(secs=6)
def connected(t):
    """connected in bok-names -json: the lighthouse itself, hosts with and without a tunnel, by any address of the certificate"""
    h = House(t, [make("absent.bok", 50), make("part.bok", 19, (-50, 200))]).start()
    h.visit()
    twice = h.net.issue("twice.bok", ["10.20.30.9/24", "10.20.30.19/24"])
    h.visit(twice)
    h.n.ctl("reload")  # collects at once
    got = {e["certificate"]: e["connected"] for e in entries_of(h.n)}
    t.equal(got, {"node-lighthouse": True, "visitor.bok": True, "twice.bok": True, "part.bok": True, "absent.bok": False}, "connected. part.bok has the second address of twice.bok")


def quoted(name):
    """strconv.QuoteToASCII for the names of these tests."""
    return json.dumps(name)


def until(c):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(c.not_after))


@test(secs=6)
def command(t):
    """bok ctl bok-names: every line and field, as text and as JSON"""
    c = [make("nas.bok", 5), make("nas.bok", 7), make("web", 8), make("desk.lab", 9), make("gr\u00f6\u00dfe", 11), make("Living room", 12), make("wpad", 13), make("past.bok", 14, (-100, -5)),
         make("backup.bok", 15, (-100, 50)), make("guest.bok", 15), make("printer.bok", 16), make("far.bok", ["10.20.31.5/24"])]
    h = House(t, c, options={"bok_names": {"hosts": {"printer": "192.0.2.10", "a.b.bok": ["10.20.30.91", "2001:db8::10"], "bok": "192.0.2.1"}}}).start()
    data, table_ = pack_list(h.expected()), Table(Settings("bok", h.n.config["bok_names"]["hosts"]), ["10.20.30.10/24"], h.expected())
    want, unclear = [f"list: {len(h.known)} certificates, {len(data)} bytes, stored in {STATE}/names"], []
    entries = table_.hosts(time.time())
    for e in entries:
        if e.problem == "ambiguous":  # see ambiguous_names
            unclear.append(e.cert.fingerprint.hex())
            continue
        fields = [", ".join(e.names) or "-", ", ".join(map(str, e.addrs)) or "-"]
        if e.cert:
            fields.append(f"until {until(e.cert)}")
            fields += [f"problem: {e.problem}", quoted(e.cert.name), e.cert.fingerprint.hex()] if e.problem else []
        else:
            fields.append("fixed")
        want.append("  ".join(fields))
    r = h.n.ctl("bok-names")
    t.equal((r.returncode, r.err), (0, ""), "exit code and errors")
    lines = r.out.splitlines()
    t.equal([sum(x in line for line in lines) for x in unclear], [1, 1], "one line for each certificate of an ambiguous name")
    last = max(i for i, line in enumerate(lines) if line.startswith(("-  ", "nas.bok")) or "  until " in line)
    for got, line in itertools.zip_longest([x for x in lines[:last + 1] if not any(f in x for f in unclear)], want):
        t.equal(got, line, "line")
    t.equal(lines[last + 1:], ADVICE, "advice for ambiguous names at the end")
    t.check("web.bok  10.20.30.8  until " in r.out and "printer.bok  192.0.2.10  fixed" in r.out and "problem: replaced" in r.out and "\n-  -  until " in r.out and "gr\\u00f6\\u00dfe" in r.out, "literal parts of the output")
    raw = json.loads(h.n.ctl("bok-names", "-json").out)
    t.equal(list(raw), ["hosts"], "fields of the JSON form")
    got = [{k: v for k, v in without_groups(e).items() if k != "connected"} for e in raw["hosts"]]
    t.equal(in_order(got), in_order([entry_json(e) for e in entries]), "entries of the JSON form")
    # Without a problem of this kind, the last line is missing.
    h.n.config["pki"]["blocklist"] = [c[0].fingerprint.hex()]
    h.n.write()
    h.n.ctl("reload")
    t.check(t.wait(lambda: "ambiguous" not in h.n.ctl("bok-names").out, 2, "the old certificate is blocked"), "no line about ambiguous names")


def in_order(entries):
    """Entries with a name as they are, those without behind them in an order of the suite. Which of these comes first
    is a matter of the output for people, see ambiguous_names."""
    named = [e for e in entries if e["names"]]
    return named + sorted((e for e in entries if not e["names"]), key=lambda e: e["fingerprint"])


def without_groups(e):
    return {k: v for k, v in e.items() if k not in ("groups", "groups_cut")}


def entry_json(e):
    """An entry of bok_names without the field connected."""
    c = e.cert
    return {"names": e.names, "certificate": c and c.name, "fingerprint": c and c.fingerprint.hex(), "addrs": [str(a) for a in e.addrs], "expires": c and until(c), "problem": e.problem}


# --- bok invite and bok enroll, section 15.13 ---

def one_line(text):
    return " ".join(text.split())


def unwrapped(text):
    """Without any space, because a terminal also breaks lines inside of words."""
    return "".join(text.split())


def warning(name, full, c):
    """The text for a new certificate and a known one. full is the name of the new one in the zone."""
    address, fingerprint, zone = c.networks[0].split("/")[0], c.fingerprint.hex(), full.partition(".")[2]
    known = names.answered(c.name, zone)[0][0]
    if known != full:
        return f'"{name}" takes the address {address} from "{c.name}", fingerprint {fingerprint}. Phones do not find it as {known} any more.'
    return (f'"{name}" would be reached as {full}, like "{c.name}" at {address}, fingerprint {fingerprint}. Phones answer neither of them. '
            "If this host got a new address, block the old certificate. If they are two hosts, use another name.")


def judge_warnings(t, what, text, wanted):
    """wanted contains (new name, name in the zone, known certificate) for each warning about names."""
    text = unwrapped(text)
    found = re.findall('Warning:("[^"]*"(?:takestheaddress|wouldbereached).*?(?:anymore|useanothername)[.])', text)
    t.equal(found, [unwrapped(warning(*x)) for x in wanted], f"{what}: warnings")
    # The same without the exact text, so that no other form of it is overlooked.
    t.equal(sum(x.count("fingerprint") for x in text.split("Warning:")[1:]), len(wanted), f"{what}: warnings that contain a fingerprint")


def meaning(section):
    """Zone and complete names with addresses, however they are written."""
    s = Settings(names.lower(section.get("zone", "bok")), section.get("hosts") or {})
    return s.zone, s.fixed


@test(secs=3, namespace=False)
def invite_settings(t):
    """bok invite -settings copies the section without enabled and puts it before bok"""
    program(t)
    host, key, pki = library(t), t.add_key(wire.Key()).text, json.dumps(pki_texts(t, "node-alpha"))
    office, count = Office(t, nodes=False), 0

    def derive(section):
        nonlocal count
        count += 1
        config = {**base_config(), "bok": {"key_file": "/etc/bok/keys"}, "pki": {}, **({} if section is None else {"bok_names": section})}
        office.write(f"node{count}.yml", json.dumps(config))
        return office.command("-settings", "-config", f"node{count}.yml")
    hosts, results = {"printer": "192.0.2.10", "camera.bok": ["10.20.30.91", "2001:db8::10"], "bok": ["192.0.2.1"]}, []
    twin = {"hosts": {"bok.bok": "192.0.2.1", "bok": "192.0.2.7"}}  # a host with the name of the zone, and the zone itself
    for what, section, want in (("no section", None, None), ("empty section", {}, None), ("only enabled", {"enabled": True}, None), ("switched off on the node", {"enabled": False}, None),
                                ("hosts", {"hosts": hosts}, {"hosts": hosts}), ("everything", {"enabled": False, "zone": "bok.example.com", "hosts": {"printer": "192.0.2.10"}}, {"zone": "bok.example.com", "hosts": {"printer": "192.0.2.10"}}),
                                ("zone", {"enabled": True, "zone": "LAB"}, {"zone": "LAB"}), ("a host named like the zone", twin, twin),
                                ("the same in another zone", {"zone": "a.b.lab", "hosts": {"a.a.b.lab": "192.0.2.1", "lab.a.b.lab": "192.0.2.2", "a.b.lab": "192.0.2.3"}},
                                 {"zone": "a.b.lab", "hosts": {"a.a.b.lab": "192.0.2.1", "lab.a.b.lab": "192.0.2.2", "a.b.lab": "192.0.2.3"}})):
        r = derive(section)
        t.need(r.returncode == 0, f"{what}: {r.err!r}")
        got = simple_yaml.load(r.out)
        section = got.get("bok_names")
        t.equal(section and "enabled" in section, want and False, f"{what}: enabled is left out")
        t.equal(section and meaning(section), want and meaning(want), f"{what}: section")
        t.check(not want or list(got).index("bok_names") < list(got).index("bok"), f"{what}: it stands before bok: {list(got)}")
        results.append((what, r.out))
        if want:  # the same section by hand and by the program, on a phone
            by_hand, copied = (host.check(x, key, pki) for x in (yaml_head(base_config()) + f"bok_names: {json.dumps(want)}\n", r.out))
            t.equal(copied.get("names", copied)["hosts"], by_hand["names"]["hosts"], f"{what}: fixed names on a phone")
            t.equal(copied["names"]["zones"], by_hand["names"]["zones"], f"{what}: zone on a phone")
    # Names that YAML could take for a number or a date. They are names in the source, and must be so in the copy.
    odd = ["1e3", "0x10", "2026-12-30", "0o17", "1e-3", "0b11", "null", "true", "inf"]
    office.write("odd.yml", json.dumps({**base_config(), "pki": {}, "bok": {"key_file": "/etc/bok/keys"}})[:-1] + ', "bok_names": {"hosts": {' + ", ".join(f'"{n}": "10.20.30.{i + 100}"' for i, n in enumerate(odd)) + "}}}")
    plain = yaml_head({**base_config(), "pki": {}, "bok": {"key_file": "/etc/bok/keys"}}) + "bok_names:\n  hosts:\n" + "".join(f"    {n}: 10.20.30.{i + 100}\n" for i, n in enumerate(odd[:3]))
    office.write("plain.yml", plain)
    for file, count_ in (("odd.yml", len(odd)), ("plain.yml", 3)):
        r = office.command("-settings", "-config", file)
        t.need(r.returncode == 0, f"{file}: {r.err!r}")
        got = host.check(r.out, key, pki)
        t.equal((got.get("names") or got)["hosts"] if "error" not in got else got, sorted(({"names": [f"{n}.bok"], "addrs": [f"10.20.30.{i + 100}"]} for i, n in enumerate(odd[:count_])), key=lambda x: x["names"]),
                f"{file}: fixed names that look like numbers")
    for section, error in (({"zone": "local"}, "zone: reserved"), ({"zones": ["bok"]}, "zones: unknown option"), ({"hosts": {"a.lab": "192.0.2.1"}}, "hosts: the name is not in the zone")):
        r = derive(section)
        t.check(r.returncode == 1 and r.out == "" and f"bok_names.{error}" in r.err, f"{error}: {r.err!r}")
    # Each result is a template, and so is one with 64 names of 10 characters, which still fits into the QR codes.
    many = json.dumps({**base_config(), "bok_names": {"hosts": {f"device-{i:03}": f"10.20.30.{i + 100}" for i in range(64)}}})
    invalid = [(w, json.dumps({**base_config(), "bok_names": section})) for w, section in (("a reserved zone", {"zone": "local"}), ("an unknown option", {"zones": ["bok"]}))]
    rows = [(what, lambda o, text=text: o.write("phone.yml", text), ["tablet.bok", "-networks", "10.20.30.99/24"], {}) for what, text in (*results, ("64 names", many), *invalid)]
    for w in table(t, office, rows):
        if w.what in dict(invalid):
            t.check(w.code == 1 and not w.asked and "bok: template: config:" in w.err and "bok_names." in w.err, f"template with {w.what}: {w.err!r}")
        else:
            t.check(w.asked, f"template with {w.what}: accepted: {w.err!r}")
            t.equal(ZONE.format("lab") in one_line(w.plain), w.what == "zone", f"{w.what}: warning about the zone")


@test(secs=8, cost=3)
def equal_names(t):
    """bok invite and bok enroll warn about a name that would be ambiguous and about an address of another host, and only then"""
    program(t)
    sh("mount -t tmpfs tmpfs /var/lib && mkdir /var/lib/bok")
    office, now = Office(t, nodes=False), int(time.time())
    issue = office.ca.issue

    def known(name, number, days=(-10, 200)):
        return issue(name, os.urandom(32), now + int(days[0] * DAY), now + int(days[1] * DAY), [f"10.20.30.{number}/24"])
    nas = known("nas.bok", 5)
    stored = [nas, known("printer", 6), known("late.bok", 7, (-300, -29)), known("gone.bok", 8, (-300, -31)), known("desk.lab", 9), known("future.bok", 10, (5, 100)), known("web.lab", 11)]
    with open("/var/lib/bok/names", "wb") as f:
        f.write(names.FILE_HEAD + pack_list(stored))
    local = known("local.bok", 21)
    office.write("local.crt", local.pem)

    def zone(name):
        return lambda o: o.write("phone.yml", json.dumps({**base_config(), "bok_names": {"zone": name}}))

    def blocked(o):
        o.write("phone.yml", json.dumps({**base_config(), "pki": {"blocklist": [nas.fingerprint.hex(), local.fingerprint.hex()]}}))
    rows = [("NAS", 30, None, nas, "nas.bok"), ("nas.bok", 30, None, nas, "nas.bok"), ("nas", 30, None, nas, "nas.bok"), ("Printer.BOK", 30, None, stored[1], "printer.bok"), ("late.bok", 30, None, stored[2], "late.bok"),
            ("future", 30, None, stored[5], "future.bok"), ("local", 30, None, local, "local.bok"), ("web", 30, zone("lab"), stored[6], "web.lab"), ("nas.bok", 5, None, None, ""), ("NAS", 5, None, None, ""), ("gone.bok", 30, None, None, ""),
            ("desk", 30, None, None, ""), ("desk.lab", 30, None, None, ""), ("nas", 30, zone("lab"), None, ""), ("new.bok", 30, None, None, ""),
            # Blocked in the template: phones do not see it any more, so there is nothing to solve.
            ("nas", 30, blocked, None, ""), ("local", 30, blocked, None, ""), ("guest.bok", 5, blocked, None, ""),
            # The address of another host: the new certificate takes it over.
            ("guest.bok", 5, None, nas, "guest.bok"), ("Guest", 6, None, stored[1], "guest.bok")]
    how = {None: "", blocked: ", blocked in the template"}
    windows = table(t, office, [(f"{name} at {number}{how.get(change, ', other zone')}", change, [name, "-networks", f"10.20.30.{number}/24"], {}) for name, number, change, _, _ in rows])
    for w, (name, _, _, c, full) in zip(windows, rows):
        t.check(w.asked, f"bok invite {w.what}: the question appears: {w.err!r}")
        judge_warnings(t, f"bok invite {w.what}", w.plain.split("Type yes")[0], [(name, full, c)] if c else [])
    # A renewal of a phone, with the same address, is no collision, a new address is one.
    phone = known("phone.bok", 40)
    os.makedirs(f"{office.dir}/phones", mode=0o700)
    office.write(f"phones/{phone.fingerprint.hex()}.crt", phone.pem, 0o600)
    same, moved = table(t, office.copy("renewals"), [("renewal", None, ["phone.bok"], {}), ("renewal with another address", None, ["phone.bok", "-networks", "10.20.30.41/24"], {})])
    t.check(same.asked and moved.asked, "both renewals reach the question")
    judge_warnings(t, "a renewal", same.plain, [])
    judge_warnings(t, "a renewal with another address", moved.plain, [("phone.bok", "phone.bok", phone)])
    # bok enroll. The files in the directory and the stored names, with a new and with an existing certificate.
    with open("/var/lib/bok/names", "wb") as f:
        f.write(names.FILE_HEAD + pack_list([nas]))
    desk, phone = Desk(t), Phone("NAS")
    desk.write("local.crt", local.pem)
    desk.write("blocked.yml", json.dumps({**base_config(), "pki": {"blocklist": [nas.fingerprint.hex(), local.fingerprint.hex()]}}))
    os.mkdir(f"{desk.dir}/out")  # new certificates in the directory itself would count for the next one
    for i, (name, number, c, full, *more) in enumerate((("NAS", 30, nas, "nas.bok"), ("NAS", 5, None, ""), ("local.bok", 30, local, "local.bok"), ("local.bok", 21, None, ""), ("new.bok", 30, None, ""),
                                                       ("guest", 5, nas, "guest.bok"), ("NAS", 30, None, "", "-template", "blocked.yml"), ("local", 30, None, "", "-template", "blocked.yml"))):
        what = f"bok enroll {name} at {number}{', blocked in the template' if more else ''}"
        r = desk.run(phone.request.text, "-name", name, "-check", phone.request.code, *more, networks=f"10.20.30.{number}/24", out=f"out/{i}.reply")
        t.need(r.returncode == 0, f"{what}: {r.err!r}")
        judge_warnings(t, what, r.err, [(name, full, c)] if c else [])
        t.equal(phone.open(desk.read(f"out/{i}.reply")).cert.name, name, "the reply is made in any case")
    r = desk.run(phone.request.text, "-cert", "out/0.reply.crt", "-check", phone.request.code, networks=None, out="out/again.reply")
    t.equal(r.returncode, 0, "also with -cert")
    judge_warnings(t, "also with -cert", r.err, [("NAS", "nas.bok", nas)])
    desk.refused("existing errors come first", "duration: must be positive", phone.request.text, "-name", "nas.bok", "-check", phone.request.code, "-duration", "0s", networks="10.20.30.30/24")


@test(secs=6, cost=2)
def unreadable_names(t):
    """If the stored names cannot be read, bok invite and bok enroll say so in one line with the reason, and go on. A missing file is no error"""
    program(t)
    sh("mount -t tmpfs tmpfs /var/lib && mkdir /var/lib/bok")
    path, good = "/var/lib/bok/names", names.FILE_HEAD + pack_list([make("nas.bok", 5)])
    office, desk, phone = Office(t, nodes=False), Desk(t), Phone("tablet.bok")
    os.mkdir(f"{desk.dir}/out")
    # Root of a namespace reads every file, unless it gives up its rights.
    plain = ["setpriv", "--bounding-set", "-all", "--inh-caps", "-all"]

    def content(raw):
        def write():
            with open(path, "wb") as f:
                f.write(raw)
        return write

    def closed():
        content(good)()
        os.chmod(path, 0)

    def locked():
        """As the service creates it on every node: only for its own user."""
        os.chmod("/var/lib/bok", 0)
    for what, prepare, count, reason in (("missing", lambda: None, 0, ""), ("good", content(good), 0, ""), ("damaged", content(b"hello"), 1, "."), ("cut off", content(good[:-5]), 1, "."),
                                         ("not readable", closed, 1, "permission denied"), ("a directory that nobody may enter", locked, 1, "permission denied"), ("a directory", lambda: os.mkdir(path), 1, "."), ("a pipe", lambda: os.mkfifo(path), 1, "."), ("a link", lambda: os.symlink("/etc/passwd", path), 1, ".")):
        os.chmod("/var/lib/bok", 0o755)
        if os.path.lexists(path):
            os.rmdir(path) if os.path.isdir(path) and not os.path.islink(path) else os.unlink(path)
        prepare()
        w, = table(t, office.copy(f"office-{what.replace(' ', '-')}"), [(what, None, ["tablet.bok", "-networks", "10.20.30.30/24"], {"command": [*plain, t.bok, "invite"]})])
        t.check(w.asked, f"bok invite, {what}: the question appears: {w.err!r}")
        r = t.run(*plain, t.bok, *desk.arguments(phone.request.text, "-name", "tablet.bok", "-check", phone.request.code, networks="10.20.30.30/24", out=f"out/{what.replace(' ', '-')}.reply"), cwd=desk.dir, input=b"", start_new_session=True)
        t.check(r.returncode == 0, f"bok enroll, {what}: {r.err!r}")
        for program_, text in (("bok invite", w.plain.split("Type yes")[0]), ("bok enroll", r.err)):
            found = [x for x in re.split("(?=Warning:)", one_line(text))[1:] if "compared" in x or path in x]
            t.equal(len(found), count, f"{program_}, {what}: lines about names that could not be compared: {found}")
            t.check(all(re.match(f"Warning: names could not be compared with {path}: .*{reason}", x) for x in found), f"{program_}, {what}: text and reason {reason!r}: {found}")
            # The usual case of an ordinary user on a node that is no lighthouse.
            hint = "permission denied. If this node is a lighthouse, run the command as root."
            t.equal([hint in x or "as root" in x for x in found], [reason == "permission denied"] * count, f"{program_}, {what}: what to do: {found}")
            t.check(reason != "permission denied" or all(hint in x for x in found), f"{program_}, {what}: the exact text: {found}")


@test(secs=2)
def package(t):
    """The unit has a directory for the names, and removing the package with purge removes the files in it"""
    program(t)
    with open(f"{t.root}/debian/bok.service") as f:
        unit = f.read()
    for line in ("StateDirectory=bok", "StateDirectoryMode=0700", "ProtectSystem=strict"):
        t.check(re.search(f"(?m)^{line}$", unit), f"bok.service contains {line}")
    sh("mount -t tmpfs tmpfs /etc && mount -t tmpfs tmpfs /var/lib")
    script = f"{t.root}/debian/bok.postrm"

    def purge(files, action="purge"):
        shutil.rmtree("/var/lib/bok", ignore_errors=True)
        os.makedirs("/var/lib/bok", mode=0o700)
        for name in files:
            open(f"/var/lib/bok/{name}", "w").close()
        r = t.run("sh", script, action, env={"PATH": os.environ["PATH"], "DPKG_ROOT": ""})
        t.equal(r.returncode, 0, f"{action}: {r.err!r}")
        return sorted(os.listdir("/var/lib/bok")) if os.path.isdir("/var/lib/bok") else None
    ours = ["names", "names.bad", "names.new"]
    t.equal(purge(ours), None, "purge removes the files and the empty directory")
    t.equal(purge([]), None, "an empty directory")
    t.equal(purge([*ours, "mine"]), ["mine"], "purge keeps other files")
    for action in ("remove", "upgrade"):
        t.equal(purge(ours, action), ours, f"{action} keeps everything")
    shutil.rmtree("/var/lib/bok")
    t.equal(t.run("sh", script, "purge", env={"PATH": os.environ["PATH"], "DPKG_ROOT": ""}).returncode, 0, "purge without the directory")


# --- the library: bok_check, and bok_names with arguments, section 15.11 ---

def phone_pki(name="phone.bok", networks=("10.20.30.7/24",), days=(-10, 200), key=True, cas=None):
    """The argument pki for a phone of the network CA, and its certificate."""
    private, public = key_pair()
    now = int(time.time())
    c = CA.issue(name, public, now + int(days[0] * DAY), now + int(days[1] * DAY), list(networks))
    pki = {"ca": "".join(x.pem for x in cas or [CA.cert]), "cert": c.pem}
    return {**pki, "key": enroll.to_pem("NEBULA X25519 PRIVATE KEY", private)} if key else pki, c


@test(secs=3)
def check(t):
    """bok_check: names with zones, servers, search domains and fixed names, the fingerprint of the certificate, and all warnings"""
    host = library(t)
    key = t.add_key(wire.Key()).text
    pki, cert = phone_pki()
    t.add_pem("node key", pki["key"])

    def result(what, c, pki=pki):
        r = host.check(json.dumps(c), key, json.dumps(pki))
        t.need("error" not in r, f"{what} is valid: {r}")
        return r
    base = base_config()
    r = result("the base", base)
    t.equal(r["names"], {"zones": ["bok"], "servers": ["10.20.30.10"], "search_domains": ["bok"], "hosts": []}, "without the section")
    t.equal((r["certificate"]["fingerprint"], sorted(without_groups(r["certificate"]))), (cert.fingerprint.hex(), ["fingerprint", "name", "not_after", "not_before"]), "certificate")
    t.equal((r["dns"], r["warnings"]), (None, []), "dns and warnings stay as they are")
    t.write("p.crt", pki["cert"])
    shown = json.loads(t.run(t.bok_cert, "print", "-json", "-path", t.path("p.crt")).out)
    t.equal((shown[0] if isinstance(shown, list) else shown)["fingerprint"], r["certificate"]["fingerprint"], "fingerprint as shown by bok-cert")
    r = result("switched off", put(base, "bok_names", {"enabled": False, "hosts": {"printer": "192.0.2.10"}}))
    t.equal((r["names"], r["certificate"]["fingerprint"], r["warnings"]), (None, cert.fingerprint.hex(), []), "switched off")
    # Fixed names, sorted, complete, in lower case.
    r = result("fixed names", put(base, "bok_names", {"zone": "BOK.example.com", "hosts": {"Printer": "10.20.30.10", "bok.example.com": "10.20.30.1", "a.b.bok.example.com": ["::ffff:10.20.30.11", "10.20.30.12"]}}))
    t.equal(r["names"]["hosts"], [{"names": ["a.b.bok.example.com"], "addrs": ["10.20.30.11", "10.20.30.12"]}, {"names": ["bok.example.com"], "addrs": ["10.20.30.1"]}, {"names": ["printer.bok.example.com"], "addrs": ["10.20.30.10"]}], "fixed names")
    t.equal((r["names"]["zones"], r["names"]["search_domains"]), (["bok.example.com"],) * 2, "zone in lower case")
    # Servers without the section dns: the first lighthouse that is not the phone and lies in one of its networks.
    none = "bok_names: no lighthouse has an address in the VPN, lookups are off"
    both = phone_pki(networks=("10.20.30.7/24", "2001:db8:30::7/64"))[0]
    for hosts, servers, p in ((["10.20.30.10", "10.20.30.11"], ["10.20.30.10"], pki), (["10.20.30.7", "10.20.30.11"], ["10.20.30.11"], pki), (["10.20.31.1", "10.20.30.11"], ["10.20.30.11"], pki), (["10.20.30.7"], [], pki), ([], [], pki),
                              (["2001:db8:30::1", "10.20.30.10"], ["10.20.30.10"], pki), (["2001:db8:30::1", "10.20.30.10"], ["2001:db8:30::1"], both), (["2001:db8:30::7", "10.20.30.7", "10.20.30.10"], ["10.20.30.10"], both)):
        c = put(put(base, "lighthouse.hosts", hosts), "static_host_map", {x: ["192.0.2.10:23817"] for x in hosts})
        r = json.loads(host.call("bok_check", json.dumps(c), key, json.dumps(p)))
        if "error" in r:  # Nebula may refuse a lighthouse outside of the networks
            t.note(**{f"refused_{'_'.join(hosts) or 'none'}": r["error"][:80]})
            continue
        t.equal((r["names"]["servers"], none in r["warnings"]), (servers, not servers), f"servers for the lighthouses {hosts}")
    # With the section: its servers that can be reached through the VPN.
    routes = [{"route": "192.0.2.0/24", "via": "10.20.30.1"}, {"route": "198.51.100.0/24", "via": "10.20.30.1", "install": False}]
    dns, unreachable = {"enabled": True, "nameservers": [], "search_domains": ["example.com"]}, "bok_names: dns.nameservers cannot be reached through the VPN, lookups are off"
    for servers, want in ((["10.20.30.53"], ["10.20.30.53"]), (["203.0.113.1", "10.20.30.53", "192.0.2.53", "10.20.30.7", "198.51.100.53"], ["10.20.30.53", "192.0.2.53"]), (["203.0.113.1"], []), (["10.20.30.7"], [])):
        c = put(put(base, "tun.unsafe_routes", routes), "dns", {**dns, "nameservers": servers})
        r = result(f"nameservers {servers}", c)
        t.equal((r["names"]["servers"], unreachable in r["warnings"], none in r["warnings"]), (want, not want, False), f"servers for the nameservers {servers}")
        t.equal(r["dns"]["servers"], servers, "the field dns stays as it is")
    t.equal(result("dns not enabled", put(base, "dns", {**dns, "enabled": False, "nameservers": ["10.20.30.53"]}))["names"]["servers"], ["10.20.30.10"], "a section dns that is not enabled")
    # Search domains equal to, below and above the zone, and others.
    for zone, domains, want in (("bok", ["example.com", "bok", "a.bok", "example.net"], ["bok", "example.com", "example.net"]),
                                ("dev.example.com", ["example.com", "dev.example.com", "x.dev.example.com", "com", "prod.example.com", "ev.example.com"], ["dev.example.com", "prod.example.com", "ev.example.com"]), ("bok", [], ["bok"])):
        r = result("search domains", {**base, "bok_names": {"zone": zone}, "dns": {**dns, "nameservers": ["10.20.30.53"], "search_domains": domains, "match_domains": []}})
        t.equal(r["names"]["search_domains"], want, f"search domains {domains} with the zone {zone}")
    # Warnings.
    outside, everything = "bok_names.hosts: {} has an address outside of the VPN and its routes", "bok_names: all traffic goes through the VPN, but lookups of other names do not"
    hosts = {"printer": "192.0.2.10", "camera": ["10.20.30.91", "203.0.113.5"], "inside": "10.20.30.92", "nowhere": "198.51.100.1"}
    r = result("fixed names outside", {**base, "bok_names": {"hosts": hosts}, "tun": {"unsafe_routes": routes}})
    found = [w for w in r["warnings"] if w.startswith("bok_names")]
    t.equal(sorted(found), [outside.format(n) for n in ("camera.bok", "nowhere.bok")], "addresses outside")
    for route in ("0.0.0.0/0", "::/0"):
        c = put(base, "tun.unsafe_routes", [{"route": route, "via": "10.20.30.1"}])
        r = result(route, c)
        t.check(everything in r["warnings"], f"route {route}: {r['warnings']}")
        t.check(everything not in result(route, put(c, "dns", {**dns, "nameservers": ["10.20.30.53"]}))["warnings"], f"route {route} with a section dns")
        t.check(everything not in result(route, put(c, "tun.unsafe_routes", [{"route": route, "via": "10.20.30.1", "install": False}]))["warnings"], f"route {route} that is not installed")
        r = result(route, put(put(c, "bok_names", {"enabled": False, "hosts": hosts}), "lighthouse.hosts", []))
        t.equal([w for w in r["warnings"] if "bok_names" in w], [], "no such warning while it is switched off")


def bok_names(host, *args):
    """The result of bok_names without the groups of the entries, which 1.1.0 does not have. They are in test_groups.py."""
    r = host.json("bok_names", *args)
    return {**r, "hosts": [without_groups(e) for e in r["hosts"]]} if "hosts" in r else r


def names_json(table_, now, node, stored, lighthouses, connected=None):
    """The result of bok_names that the suite expects. connected says whether there is a tunnel to a certificate, None without a node."""
    return {"node": node, "zones": [table_.zone], "hosts": [{**entry_json(e), "connected": connected(e.cert) if connected and e.cert else None} for e in table_.hosts(now)],
            "lighthouses": [{"addr": a, "state": s, "certificates": n} for a, s, n in lighthouses], "stored": stored}


class Asking:
    """bok_names with arguments, compared with the suite's own rules."""

    def __init__(self, t, host, zone="bok", hosts=None, lighthouses=("10.20.30.10",), dns=None, blocked=(), networks=("10.20.30.7/24",)):
        self.t, self.host, self.lighthouses, self.networks = t, host, list(lighthouses), networks
        self.settings, self.pool = Settings(zone, hosts or {}), Pool([CA.cert], blocked)
        self.config = json.dumps({**base_config(), "static_host_map": {a: ["192.0.2.10:23817"] for a in lighthouses}, "lighthouse": {"hosts": self.lighthouses}, "pki": {"blocklist": list(blocked)},
                                  "bok_names": {"zone": zone, "hosts": hosts or {}}, **({"dns": dns} if dns else {})})
        pki, self.cert = phone_pki(networks=networks, key=False)
        self.pki = json.dumps(pki)

    def ask(self, lists, what, stored=None):
        """lists contains the certificates of each lighthouse, by address."""
        packed = [(a, pack_list(c) if isinstance(c, list) else c) for a, c in lists.items()]
        r = bok_names(self.host, self.config, self.pki, stored or stored_text(packed))
        self.t.need("error" not in r, f"{what}: {str(r)[:300]}")
        return r

    def expected(self, lists):
        packed = {a: pack_list(c) if isinstance(c, list) else c for a, c in lists.items()}
        seen = [c for a, x in packed.items() if a in self.lighthouses for c in names.parse_list(x)[0] if self.pool.accepts(c)]
        kept = [(a, packed[a]) for a in self.lighthouses if a in packed]
        return names_json(Table(self.settings, self.networks, seen), time.time(), self.cert.fingerprint.hex(), stored_text(kept),
                          [(a, "none", len(names.parse_list(packed.get(a, b""))[0])) for a in self.lighthouses if a not in {n.split("/")[0] for n in self.networks}])

    def same(self, lists, what):
        got, want = self.ask(lists, what), self.expected(lists)
        for k in want:
            if k != "hosts":
                self.t.check(got.get(k) == want[k], f"{what}: {k}: expected {str(want[k])[:300]}, got {str(got.get(k))[:300]}")
        self.t.equal(sorted(got), sorted(want), f"{what}: fields")
        self.t.equal(len(got["hosts"]), len(want["hosts"]), f"{what}: number of entries")
        for a, b in zip(in_order(got["hosts"]), in_order(want["hosts"])):
            self.t.equal(a, b, f"{what}: entry")
        return got


@test(secs=12, cost=2)
def hosts_rules(t):
    """bok_names with a stored text: every row of the table of cases, in many variants, and random sets of certificates"""
    host, rng = library(t), random.Random(22)
    for zone in ZONES:
        a = Asking(t, host, zone)

        def hosts_of(certs):
            r = a.ask({"10.20.30.10": certs}, what)
            by = {c.fingerprint.hex(): c.raw for c in certs}
            return [(by[e["fingerprint"]], e["names"], e["problem"]) for e in r["hosts"]]
        for what in CASES:
            for _ in range(12):
                judge_case(t, what, rng, zone, hosts_of, None)
    spellings = ("nas", "NAS.bok", "nas.bok", "guest.bok", "Guest", "a.b.bok", "x.lab", "com", "wpad.bok", "bok", "Living room", "gr\u00f6\u00dfe", "printer", "x.bok.example.com")
    pool = [make(rng.choice(spellings), rng.choice((5, 6, 7, 8, ["10.20.30.5/24", "10.20.30.6/24"], ["10.20.30.7/24", "2001:db8:30::7/64"], ["10.20.31.5/24"])), (-rng.uniform(1, 200), rng.uniform(-60, 90)),
                 version=1 + (i % 3 > 0)) if i % 3 else make(rng.choice(spellings), rng.randrange(5, 9), (-rng.uniform(1, 200), rng.uniform(-60, 90)), version=1) for i in range(140)]
    pool += [make("nas.bok", 30 + i, ca=Authority("other-net")) for i in range(3)] + [make("later.bok", 40, (3, 50))]
    fixed = {"printer": "192.0.2.10", "a.b.bok": ["10.20.30.5"], "bok": "10.20.30.10"}
    blocked = [c.fingerprint.hex() for c in pool[:4]]
    askers = [Asking(t, host), Asking(t, host, hosts=fixed, blocked=blocked), Asking(t, host, "bok.example.com", {"nas": "192.0.2.10"}), Asking(t, host, lighthouses=("10.20.30.10", "10.20.30.11", "10.20.30.7")),
              Asking(t, host, networks=("10.20.30.7/24", "2001:db8:30::1/64"), lighthouses=("10.20.30.10", "10.20.30.11"))]
    for i in range(150):
        a = askers[i % len(askers)]
        certs = rng.sample(pool, rng.randrange(1, 12))
        cut = rng.randrange(len(certs) + 1)
        got = a.same({"10.20.30.10": certs[:cut], "10.20.30.11": certs[cut // 2:], "10.20.30.77": pool[:3]}, f"set {i}")
        # The stored text of the result leads to the same result, and the order of a list has no effect.
        if i % 10 == 0:
            t.check(bok_names(host, a.config, a.pki, got["stored"]) == got, f"set {i}: the text of the result as argument")
            mixed = {"10.20.30.10": b"".join(names.entry(c) for c in certs[::-1] + certs[:2])}
            t.equal(a.ask(mixed, "another order")["hosts"], a.ask({"10.20.30.10": certs}, "sorted")["hosts"], f"set {i}: another order, and duplicates")


@test(secs=6)
def hosts_calls(t):
    """bok_names: stored texts that cannot be used, limits, codes, phones with an expired certificate, enabled false, and NULL"""
    host = library(t)
    a = Asking(t, host, hosts={"printer": "192.0.2.10"}, lighthouses=("10.20.30.10", "10.20.30.11"))
    c, node = make("nas.bok", 5), a.cert.fingerprint.hex()
    a.same({"10.20.30.10": [c], "10.20.30.11": []}, "one certificate, and an empty list")
    a.same({"10.20.30.11": [c]}, "only the second lighthouse")
    unusable = b"".join(raw for _, raw in SKIPPED(c)) + names.entry(c)
    a.same({"10.20.30.10": unusable}, "entries that cannot be read stay in the stored text")
    empty = a.expected({})
    # Without a text, stored is the text for no lighthouses. It is null only if a text was given that cannot be used.
    for text in (None, ""):
        t.equal(bok_names(host, a.config, a.pki, text), {**empty, "stored": "boknames1:AA"}, f"names is {text!r}")
    for what, text in BROKEN_TEXTS(names.entry(c)):
        got = bok_names(host, a.config, a.pki, text)
        t.check(got == {**empty, "stored": None}, f"stored text, {what}: only fixed names, stored is null: {str(got)[:200]}")
    # The largest text: two lists, the second of which just fits.
    group = ["x" * 60 + f"{i:03}" for i in range(58)]
    big = [make(f"node{i}.bok", 20 + i, groups=group) for i in range(64)]
    lists = {"10.20.30.10": big[:32], "10.20.30.11": big[32:]}
    t.need(max(len(pack_list(x)) for x in lists.values()) <= MAX_LIST, "precondition: both lists are allowed")
    t.check(len(a.same(lists, "two large lists")["hosts"]) == 65, "64 hosts and the printer")
    exact = [("10.20.30.10", names.entry(big[0]) + bytes_of(MAX_LIST - len(names.entry(big[0])))), ("10.20.30.11", bytes_of(names.MAX_STORED - 1 - 18 - MAX_LIST))]
    t.need(len(to_text(pack_lists(exact))) == names.MAX_TEXT, "precondition: the longest text")
    got = bok_names(host, a.config, a.pki, to_text(pack_lists(exact)))
    t.check(got["stored"] == to_text(pack_lists(exact)) and len(got["hosts"]) == 2, "the longest text can be read and is returned")
    # Codes of bok_check, without network keys, private key and routes.
    config, pki = json.loads(a.config), json.loads(a.pki)

    def bad(what, code, config=config, pki=pki):
        r = bok_names(host, config if isinstance(config, str) else json.dumps(config), pki if isinstance(pki, str) else json.dumps(pki), None)
        t.check(sorted(r) == ["code", "error"] and r["code"] == code, f"{what}: expected the code {code}, got {str(r)[:200]}")
    bad("YAML", "config", "a: [")
    bad("no section bok", "config", "a: 1")
    bad("wrong zone", "config", put(config, "bok_names.zone", "local"))
    bad("value that Nebula cannot use", "config", put(config, "listen.batch", 5000))
    bad("no CA", "ca", pki={**pki, "ca": ""})
    bad("no certificate", "cert", pki={"ca": pki["ca"]})
    bad("certificate of another CA", "cert", pki={**pki, "ca": Authority().cert.pem})
    bad("blocked phone", "cert", put(config, "pki.blocklist", [node]))
    bad("pki is no object", "internal", pki="[]")
    bad("unknown field in pki", "internal", pki={**pki, "x": "y"})
    for what, more in (("with a key", {"key": phone_pki()[0]["key"]}), ("key null", {"key": None})):
        t.equal(bok_names(host, a.config, json.dumps({**pki, **more}), None)["node"], node, f"pki {what}")
    # The certificate of the phone has expired.
    old, cert = phone_pki(days=(-300, -40), key=False)
    got = bok_names(host, a.config, json.dumps(old), stored_text([("10.20.30.10", pack_list([c]))]))
    t.equal((got.get("node"), [e["names"] for e in got.get("hosts", [])]), (cert.fingerprint.hex(), [["printer.bok"], ["nas.bok"]]), f"an expired phone still shows the hosts: {str(got)[:200]}")
    # Both versions for one key: the one that bok_check describes.
    first = names.issue_v1(CA, "phone.bok", a.cert.public, a.cert.not_before, a.cert.not_after, a.cert.networks)
    both = json.dumps({"ca": pki["ca"], "cert": first.pem + pki["cert"]})
    t.equal(bok_names(host, a.config, both, None)["node"], node, "certificates of both versions")
    # Clocks differ: a certificate counts from two minutes before its beginning.
    ahead = [make(f"in{s}.bok", 60 + i, (s / DAY, 100)) for i, s in enumerate((60, 110, 140, 600))]
    got = a.ask({"10.20.30.10": ahead}, "certificates that begin soon")
    t.equal([e["names"] for e in got["hosts"]], [["printer.bok"], ["in110.bok"], ["in60.bok"]], "certificates that begin in 60, 110, 140 and 600 seconds")
    # Switched off, and calls without arguments.
    off = bok_names(host, json.dumps(put(config, "bok_names", {"enabled": False, "zone": "bok"})), a.pki, stored_text([("10.20.30.10", pack_list([c]))]))
    t.equal(off, {"node": node, "zones": ["bok"], "hosts": [], "lighthouses": [], "stored": None}, "switched off")
    for args in ((None, None, None), ("", "", ""), (None, "", None)):
        t.equal(bok_names(host, *args), {"code": "no_names", "error": "no node with names"}, f"arguments {args}")
    many = [f"10.20.30.{i}" for i in (7, *range(20, 35))]
    b = Asking(t, host, lighthouses=many)
    t.equal([x["addr"] for x in b.same({}, "16 lighthouses, one of them the phone")["lighthouses"]], many[1:], "the order of lighthouse.hosts, without the phone")
    hostile = make('a\x1b[2J\u202eb"\\', 55)
    got = a.ask({"10.20.30.10": [hostile]}, "a hostile name")["hosts"][-1]
    t.equal((got["certificate"], got["problem"]), ('a\ufffd[2J\ufffdb"\\', "characters"), "control characters in the name of a certificate are replaced")


def bytes_of(count):
    """Unusable entries with exactly that many bytes together."""
    out = b""
    while count - len(out) > 4099:
        out += b"\xff\x0f\x00" + bytes(3840)
    rest = count - len(out)
    return out + struct.pack("!BH", 255, rest - 3) + bytes(rest - 3)
