"""Names of hosts (DESIGN 15.9 to 15.12), step 2 of section 15.16: a phone that fetches the list and answers
lookups. The library has a real tun device, programs on the phone send real DNS queries, and the app is at the
other end of the socket. Most lighthouses are the suite's own (lib/peer.py), so they can also be hostile.

names.own_phone runs some of these tests with a model of a phone (lib/model_phone.py) and with mistakes in it."""
import contextlib
import faulthandler
import functools
import io
import json
import math
import os
import random
import re
import signal
import socket
import struct
import sys
import threading
import time

import lookup
import names
import observer
import wire
from enroll import Authority
from harness import Abort, T, test
from lab import Background, udp_packet
from library import Host, put
from lookup import (A, AAAA, ANY, FORMERR, HTTPS, MX, NOERROR, NOTIMP, NXDOMAIN, OPT, PTR, REFUSED, SERVFAIL, SOA, SVCB, TXT, message, opt, parse, parse_packet, query, question, record,
                    reverse)
from names import MAX_LIST, pack_list, parse_message, stored_text
from phone import App, Beacon, Phone, Tap, digest, more_nodes
from test_lib_node import closed_once
from test_names import CA, Net, bytes_of, make

BOTH = ("10.20.30.1/24", "2001:db8:30::1/64")


def supported(t, host):
    """bok_version says whether the library has all of step 2."""
    if "names" not in host.json("bok_version"):
        t.skip("the library neither fetches nor answers names yet")


def prepare(t, certs=(), lighthouses=1, networks=("10.20.30.1/24",), trace=False, beacons=None, **config):
    """A phone that is not started yet, with lighthouses of the suite that hand out certs."""
    net = Net(t, "A", library="A")
    net.certify(net.lab.A, "phone.bok", list(networks))
    net.lab.A.trace = trace
    supported(t, net.lab.A.launch())
    return Phone(t, net, beacons or [Beacon(net, 10 + i, certs) for i in range(lighthouses)], **config)


HOSTS = {"nas.bok": 5, "web": 9, "Desk.BOK": 8}  # name in the certificate, end of the address


@functools.lru_cache
def hosts():
    """Hosts for lookups: several forms of names, both IP versions, ten addresses, and an ambiguous name."""
    return (*(make(n, i) for n, i in HOSTS.items()), make("six.bok", ["10.20.30.23/24", "2001:db8:30::23/64"]), make("desk.lab", 20), make("google.com.bok", 21), make("twice.bok", 41), make("twice.bok", 42),
            make("many.bok", [f"10.20.30.{i}/24" for i in range(200, 210)]))


KNOWN = 6  # names that a phone knows with this list and one lighthouse. desk.lab and the two of twice.bok have none


# --- own answers, section 15.10 ---

def judge_own(t, what, q, a, code, answers=(), zone=None):
    """Every field of an answer that the phone makes itself. zone is the owner of the SOA record, None means none."""
    if not t.check(a is not None, f"{what}: an answer"):
        return
    asked = parse(q) if code not in (FORMERR, NOTIMP) else None
    t.check(len(a.raw) <= 512, f"{what}: {len(a.raw)} bytes")
    t.equal((a.number, a.bit(15), a.code), (int.from_bytes(q[:2], "big"), 1, code), f"{what}: number, QR and code")
    if not asked:
        t.equal(len(a.raw), 12, f"{what}: only the header")
        return
    t.equal((a.bit(10), a.bit(9), a.bit(8), a.bit(7)), (0, 0, asked.bit(8), 1), f"{what}: AA, TC, RD, RA")
    t.check(a.raw[12:a.after_question] == q[12:asked.after_question], f"{what}: the question is repeated without a change")
    t.equal([r.cls for r in a.additional if r.kind == OPT], [8192] if asked.opt else [], f"{what}: OPT record")
    t.equal(len(a.additional), int(bool(asked.opt)), f"{what}: additional records")
    got = [(r.name.lower(), r.kind, r.cls, r.ttl, lookup.read_name(a.raw, r.at + 6)[0] if r.kind == PTR else str(lookup.ipaddress.ip_address(r.data))) for r in a.answers]
    name, kind, _ = asked.questions[0]
    t.equal(sorted(got), sorted((name.lower(), kind, 1, 60, x) for x in answers), f"{what}: records")
    if zone is None:
        t.equal(a.authority, [], f"{what}: authority")
        if answers and kind != PTR:
            size = (4 if kind == A else 16) + 12
            t.equal(len(a.raw), a.after_question + size * len(answers) + (11 if asked.opt else 0), f"{what}: size with compressed names")
        return
    if t.check([r.kind for r in a.authority] == [SOA], f"{what}: one SOA record"):
        r = a.authority[0]
        first, second, numbers = lookup.read_soa(a.raw, r)
        t.equal((r.name.lower(), r.cls, r.ttl, first.lower(), second.lower(), numbers), (zone, 1, 10, zone, zone, (1, 3600, 3600, 3600, 10)), f"{what}: SOA record")


# Name, type, code, records, owner of the SOA record. In the zone, all types of an unknown name have the same answer.
QUERIES = [
    ("nas.bok", A, NOERROR, ["10.20.30.5"], None), ("web.bok", A, NOERROR, ["10.20.30.9"], None), ("desk.bok", A, NOERROR, ["10.20.30.8"], None), ("nas.bok", AAAA, NOERROR, [], "bok"),
    ("six.bok", A, NOERROR, ["10.20.30.23"], None), ("six.bok", AAAA, NOERROR, ["2001:db8:30::23"], None),
    *[("six.bok", k, NOERROR, [], "bok") for k in (HTTPS, SVCB, ANY, MX, TXT, SOA, PTR, 2, 999)],
    ("printer.bok", A, NOERROR, ["192.0.2.10"], None), ("a.b.bok", AAAA, NOERROR, ["2001:db8::10"], None), ("a.b.bok", A, NOERROR, [], "bok"),
    ("bok", A, NOERROR, [], "bok"), ("bok", SOA, NOERROR, [], "bok"), ("bok", 2, NOERROR, [], "bok"),
    ("unknown.bok", A, NXDOMAIN, [], "bok"), ("unknown.bok", AAAA, NXDOMAIN, [], "bok"), ("unknown.bok", HTTPS, NXDOMAIN, [], "bok"), ("twice.bok", A, NXDOMAIN, [], "bok"),
    ("desk.lab.bok", A, NXDOMAIN, [], "bok"), ("google.com.bok", A, NXDOMAIN, [], "bok"), ("wpad.bok", A, NXDOMAIN, [], "bok"), ("x.nas.bok", A, NXDOMAIN, [], "bok"), ("_ldap._tcp.bok", 33, NXDOMAIN, [], "bok"),
    ("b" * 63 + ".bok", A, NXDOMAIN, [], "bok"), (".".join(["c" * 60] * 4) + ".bok", A, NXDOMAIN, [], "bok"),
    (reverse("10.20.30.5"), PTR, NOERROR, ["nas.bok"], None), (reverse("10.20.30.9"), PTR, NOERROR, ["web.bok"], None), (reverse("192.0.2.10"), PTR, NOERROR, ["printer.bok"], None),
    (reverse("2001:db8:30::23"), PTR, NOERROR, ["six.bok"], None), (reverse("2001:db8::10"), PTR, NOERROR, ["a.b.bok"], None),
    *[(reverse("10.20.30.5"), k, NOERROR, [], "") for k in (A, AAAA, ANY, TXT, SOA)],
    *[(n, PTR, NXDOMAIN, [], "") for n in (reverse("10.20.30.77"), reverse("10.20.30.20"), reverse("10.20.30.41"), reverse("2001:db8:30::77"), "30.20.10.in-addr.arpa", "x." + reverse("10.20.30.5"),
                                           "b._dns-sd._udp.0.30.20.10.in-addr.arpa", "0.0.0.0.0.3.0.0.8.b.d.0.1.0.0.2.ip6.arpa")],
    ("30.20.10.in-addr.arpa", SOA, NXDOMAIN, [], ""),
]
FOREIGN = ["www.example.com", "nas", "web", "printer", "NAS", "desk.lab", "desk", "localhost", "wpad", "nas.bok.example.com", "xbok", "nas.notbok", "bok.lab", "printer.local", "20.10.in-addr.arpa", reverse("192.0.2.77"),
           reverse("10.20.31.5"), "0.3.0.0.8.b.d.0.1.0.0.2.ip6.arpa", "arpa", "a-very-long-name." * 14 + "example"]
FIXED = {"printer": "192.0.2.10", "a.b.bok": "2001:db8::10"}


def judge_queries(t, p):
    """The rows of the table in section 15.10, without the section dns. p is a phone that knows hosts() and FIXED."""
    rng, since = random.Random(6), time.time()

    def mixed(name):
        return "".join(c.upper() if rng.random() < 0.4 else c for c in name)
    for name, kind, code, answers, zone in QUERIES:
        for size in (None, rng.choice((512, 1232, 4096))):
            n = rng.choice((name, mixed(name)))
            a = p.ask(n, kind, size=size, rd=rng.random() < 0.8)
            judge_own(t, f"{n[:60]} type {kind}{', OPT' if size else ''}", p.asked, a, code, answers, zone)
    a = p.ask("many.bok")
    t.check(a and len(set(a.addrs)) == 8 and set(a.addrs) <= {f"10.20.30.{i}" for i in range(200, 210)}, f"8 of 10 addresses: {a and a.addrs}")
    # The rows before those about names.
    good = query("nas.bok")
    for what, raw in (("an answer", good[:2] + b"\x81" + good[3:]), ("11 bytes", good[:11]), ("1 byte", b"x"), ("empty", b"")):
        t.equal(p.ask("", raw=raw, seconds=0.15), None, f"{what}: no answer")
    for what, raw in (("opcode 1", query("nas.bok", opcode=1)), ("opcode 4 with a foreign name", query("www.example.com", opcode=4)), ("opcode 5 without a question", message(7, 5 << 11))):
        judge_own(t, what, raw, p.ask("", raw=raw), NOTIMP)
    q = question("nas.bok")
    for what, raw in (("no question", message(7, 0x100)), ("two questions", message(7, 0x100, [q, q])), ("cut off in the name", good[:15]), ("without type", good[:-4]), ("half of the class", good[:-1]),
                      ("a label of 64 bytes", message(7, 0x100, [b"\x40" + b"a" * 64 + b"\0\0\1\0\1"])), ("a name that points to itself", message(7, 0x100, [b"\xc0\x0c\0\1\0\1"])),
                      ("a name of more than 255 bytes", message(7, 0x100, [(b"\x3f" + b"a" * 63) * 4 + b"\3bok\0\0\1\0\1"]))):
        judge_own(t, what, raw, p.ask("", raw=raw), FORMERR)
    for name in ("nas.bok", "unknown.bok", "bok", reverse("10.20.30.5"), reverse("10.20.30.77")):
        for cls in (3, 255, 0):
            a = p.ask(name, cls=cls, size=1232)
            judge_own(t, f"{name}, class {cls}", p.asked, a, REFUSED)
    # Everything else goes to the app, whatever its type or class.
    t.equal(p.app.names(since), [], "names that the app has seen so far")
    for name in FOREIGN:
        a = p.ask(name)
        t.check(a is not None and a.addrs == ["203.0.113.80"], f"{name[:60]}: the answer of the app: {a}")
        t.check(p.took < 0.5, f"{name[:60]}: without a wait, took {p.took:.1f} s")
    p.ask("www.example.com", HTTPS)
    p.ask("nas", cls=3)
    t.equal(p.app.names(since), [*(n.rstrip(".") for n in FOREIGN), "www.example.com", "nas"], "names that the app has seen, in this order")
    t.equal(p.app.strange, [], "other messages to the app")


@test(secs=12, library=True)
def lookups(t):
    """Every kind of query: known, unknown and foreign names, reverse lookups, types, classes, OPT, damaged ones, and the packets"""
    p = prepare(t, hosts(), networks=BOTH, bok_names={"hosts": FIXED}, logging={"level": "debug"}).start()
    p.arrives(KNOWN + 2)
    judge_queries(t, p)
    # The packets around the answers.
    packets = [x for x in p.tap.to_phone() if x.protocol == 17]
    t.need(len(packets) > 100, "precondition: the answers were recorded")
    for x in packets:
        ok = (x.src, x.dst, x.ports[0], x.ttl, x.ident, x.flags, x.fragment, x.good) == (p.server, "10.20.30.1", 53, 64, 0, 0, 0, True)
        if not t.check(ok, f"packet of an answer: {x.src} {x.dst} ports {x.ports} TTL {x.ttl} id {x.ident} flags {x.flags} checksums {x.good}"):
            break
    # Random damage: no panic, no answer that is no DNS message, and nothing about it in the log.
    rng, good = random.Random(9), [query("nas.bok", size=1232), query("x.y.bok", AAAA), query(reverse("10.20.30.5"), PTR), query("www.example.com")]
    for i in range(4000):
        raw = bytearray(rng.choice(good))
        for _ in range(rng.randrange(1, 5)):
            raw[rng.randrange(2, len(raw))] = rng.choice((0, 255, 0xC0, rng.randrange(256)))
        p.send(bytes(raw[:rng.choice((len(raw), rng.randrange(len(raw) + 1)))]))
        if i % 100 == 0:
            time.sleep(0.02)
    while raw := p.receive(1):
        t.check(len(raw) >= 12 and raw[2] & 0x80, "answers to damaged queries have a header")
    a = p.ask("nas.bok")
    t.check(a and a.addrs == ["10.20.30.5"], "a lookup after 4000 damaged queries")
    log = p.node.log()
    t.check("A lookup has failed" not in log and "A message about names cannot be handled" not in log, "no panic")
    t.equal([n for n in ("unknown.bok", "www.example.com", "google.com.bok") if n in log], [], "names that were looked up in the log")
    t.equal([x.ports for b in p.beacons for x in b.packets()], [], "packets that reached the lighthouse")


# --- answers of the app ---

def limited(raw, number):
    """The answer as it must arrive: another number, and at most 60 in each TTL except that of the OPT record."""
    out = bytearray(raw)
    out[:2] = number
    m = parse(raw)
    for r in (*m.answers, *m.authority, *m.additional):
        if r.kind != OPT:
            out[r.at:r.at + 4] = min(r.ttl, 60).to_bytes(4, "big")
    return bytes(out)


def filled(q, size):
    """An answer of exactly that size: one TXT record without a meaning."""
    m = parse(q)
    head = m.raw[12:m.after_question]
    rest = size - 12 - len(head) - 12
    return message(m.number, 0x8180, [head], [record(b"\xc0\x0c", TXT, 5, bytes(rest))])


def judge_foreign(t, p):
    """What the phone does with an answer of the app: number, TTL, size, and wrong ones."""
    def exchange(answer, **options):
        """answer is made from the query. Returns the query, what the app sent, and what arrived."""
        sent = []

        def policy(raw):
            sent.append(answer(raw))
            return sent[-1]
        p.app.policy = policy
        p.ask("www.Example.com", **options)
        return p.asked, sent, p.answer
    keep, p.answer = p.receive, None

    def receive(*args):
        p.answer = keep(*args)
        return p.answer
    p.receive = receive
    times = (0, 1, 60, 61, 604800, 2**31, 2**32 - 1)
    rows = [record(b"\xc0\x0c", A, x, bytes([203, 0, 113, i])) for i, x in enumerate(times)]
    others = [record("ns.example.com", 2, x, lookup.pack_name("a.example.com")) for x in times]
    more = [record("a.example.com", AAAA, x, bytes(15) + bytes([i])) for i, x in enumerate(times)]
    for what, extra in (("without OPT", []), ("OPT last", [opt(1232, 0x00008000)]), ("OPT with a large field", [opt(4096, 0xFFFFFFFF, b"\0\x0a\0\2ab")])):
        for order in (more + extra, extra + more):
            q, sent, got = exchange(lambda raw: message(parse(raw).number, 0x8583, [raw[12:parse(raw).after_question]], rows, others, order), size=4096)
            t.check(sent and got == limited(sent[0], q[:2]), f"TTL in all sections, {what}")
    q, sent, got = exchange(lambda raw: message(0, 0x8180, [question("WWW.eXample.COM")], [record("www.example.com", A, 99, b"abcd")]))
    t.check(sent and got == limited(sent[0], q[:2]), "another number and another way of writing the question")
    # Sizes: 8192 without OPT, otherwise what the program offers, at least 512.
    for offered, limit in ((None, 8192), (0, 512), (100, 512), (512, 512), (1232, 1232), (4096, 4096), (65535, 8192)):
        for size in {500, limit, min(limit + 1, 8192)}:
            q, sent, got = exchange(lambda raw: filled(raw, size), size=offered)
            what = f"an answer of {size} bytes, the program offers {offered}"
            if size <= limit:
                t.check(got == limited(sent[0], q[:2]), f"{what}: arrives, got {got and len(got)} bytes")
                continue
            a = parse(got) if got else None
            if t.check(a, f"{what}: an answer"):
                t.equal((a.bit(9), a.code, a.bit(15), a.answers, a.authority, [r.kind for r in a.additional]), (1, NOERROR, 1, [], [], [OPT]), f"{what}: TC and the question only")
                t.check(got[12:a.after_question] == q[12:parse(q).after_question], f"{what}: question")
    # Everything wrong becomes SERVFAIL.
    good = lambda raw, *rest, name="www.example.com", kind=A, flags=0x8180: message(int.from_bytes(raw[:2], "big"), flags, [question(name, kind)], *rest)  # noqa: E731
    broken = record("x", A, 5, b"abcd")

    def into_ttl(raw):
        """The name of the second record points to the last byte of the first TTL. That is a zero, the root, until
        the TTL becomes 60, which would be a label of 60 bytes."""
        at = len(good(raw)) + 2 + 4 + 3
        return good(raw, [record(b"\xc0\x0c", A, 0x7FFFFF00, b"abcd"), record((0xC000 | at).to_bytes(2, "big"), A, 5, b"abcd")])

    def ahead(raw):
        """The first name points to the TTL of the second record."""
        at = len(good(raw)) + 16 + 2 + 4 + 3
        return good(raw, [record((0xC000 | at).to_bytes(2, "big"), A, 5, b"abcd"), record(b"\xc0\x0c", A, 0x7FFFFF00, b"abcd")])
    for what, answer in (("no content", lambda raw: None), ("11 bytes", lambda raw: good(raw)[:11]), ("the query itself", lambda raw: raw), ("another name", lambda raw: good(raw, name="www.example.net")),
                         ("another type", lambda raw: good(raw, kind=AAAA)), ("no question", lambda raw: message(1, 0x8180)), ("two questions", lambda raw: message(1, 0x8180, [question("www.example.com")] * 2)),
                         ("8193 bytes", lambda raw: filled(raw, 8193)), ("a record that is cut off", lambda raw: good(raw, [broken])[:-1]), ("more records than there are", lambda raw: good(raw, [broken, b""])),
                         ("a record with a damaged name", lambda raw: good(raw, [b"\xc0\xff" + broken])), ("data beyond the end", lambda raw: good(raw, [broken[:-6] + b"\xff\xff" + broken[-4:]])), ("garbage", lambda raw: os.urandom(300)), ("a name that points into a TTL", into_ttl), ("a name that points into a TTL behind it", ahead)):
        for size in (None, 1232):
            q, sent, got = exchange(answer, size=size)
            t.need(sent, f"{what}: the app was asked")
            try:
                got = got and parse(got)
            except lookup.DNSError:
                got = None  # ask has reported it
            judge_own(t, f"answer with {what}", q, got, SERVFAIL)
    p.receive = keep


@test(secs=14, library=True)
def app_answers(t):
    """Foreign names: numbers, TTL of at most 60, sizes, wrong answers, 256 places, a full socket and an app that has gone"""
    p = prepare(t, hosts(), bok_names={"hosts": FIXED}, tun={"mtu": 2000}).start()
    p.lab.ip("A", ["link set tun0 mtu 2000"])  # so that a query of 1501 bytes is one packet
    p.arrives(KNOWN + 2)
    judge_foreign(t, p)
    numbers = [n for _, n, _ in p.app.queries]
    t.equal(numbers, list(range(len(numbers))), "the queries are numbered from 0 on")
    # Large queries.
    p.app.policy = App.normal
    for size, want in ((1500, True), (1501, False)):
        base = query("www.example.com", size=1232)
        raw = base[:-2] + struct.pack("!HHH", size - len(base), 12, size - len(base) - 4) + bytes(size - len(base) - 4)
        t.need(len(raw) == size, "precondition: size of the query")
        since = time.time()
        a = p.ask("", raw=raw)
        t.equal((a and a.code, len(p.app.names(since))), (NOERROR, 1) if want else (SERVFAIL, 0), f"a query of {size} bytes")
    t.check([len(q) for _, _, q in p.app.queries if len(q) >= 1500] == [1500], "the app gets the query unchanged")
    # Answers in another order, for a number twice, for unknown numbers, and messages of other kinds.
    p.app.policy, s, since = (lambda raw: "nothing"), p.udp(), time.time()
    for i in range(20):
        p.send(query(f"h{i}.example.com", number=1000 + i), s=s)
    t.need(t.wait(lambda: len(p.app.names(since)) == 20, 3, "20 queries reach the app"), "20 queries")
    waiting = [(n, q) for at, n, q in p.app.queries if at >= since]
    for n, _ in waiting:
        p.app.send(n, App.normal(query("x.example.com")), kind=1)
        p.app.send(n, App.normal(query("x.example.com")), kind=9)
        p.app.send(n + 256, App.normal(query("x.example.com")))
        p.app.send(n + (1 << 31), b"")
    for raw in (b"\2", b"\2\0\0\0", b"\3\0\0\0\0"):
        p.app.socket.send(raw)
    t.equal(p.receive(0.3, s), None, "none of these is taken for an answer")
    for n, q in reversed(waiting):
        p.app.send(n, App.normal(q))
        p.app.send(n, b"")
    got = [parse(r) for _ in range(20) if (r := p.receive(1, s))]
    t.equal([(m.number, m.questions[0][0], m.code) for m in got], [(1000 + i, f"h{i}.example.com", NOERROR) for i in reversed(range(20))], "answers in the order of the app, each once")
    t.equal(p.receive(0.3, s), None, "no second answer")
    # 256 queries without an answer: the oldest one gives way.
    for i in range(257):
        p.send(query(f"p{i}.example.com", number=i), s=s)
        time.sleep(0.0005)
    first = p.receive(2, s)
    judge_own(t, "the oldest of 257", query("p0.example.com", number=0), first and parse(first), SERVFAIL)
    t.equal(p.receive(0.3, s), None, "all others go on waiting")
    n, _, q = next((n, at, q) for at, n, q in reversed(p.app.queries) if b"\x04p256" in q)
    p.app.send(n - 256, App.normal(query("p0.example.com")))
    p.app.send(n, App.normal(q))
    a = p.receive(1, s)
    t.equal(a and parse(a).number, 256, "the last one is answered, the first one is no longer accepted")
    # The app does not read: what does not fit gets SERVFAIL at once, and known names work.
    p.app.reading = False
    time.sleep(0.2)
    codes = []
    for i in range(1500):
        p.send(query(f"f{i}.example.com", number=i, size=1400), s=s)
        if i % 50 == 0:
            time.sleep(0.01)
    while raw := p.receive(1, s):
        codes.append(parse(raw).code)
    t.note(refused_with_a_full_socket=len(codes))
    t.check(1500 - 256 <= len(codes) and set(codes) == {SERVFAIL}, f"answers while the app does not read: {len(codes)} {set(codes)}")
    a = p.ask("nas.bok")
    t.check(a and a.addrs == ["10.20.30.5"] and p.took < 0.5, "a known name at the same time")
    p.app.reading, p.app.policy = True, App.normal
    time.sleep(1)
    a = p.ask("www.example.com")
    t.check(a and a.code == NOERROR, "the app reads again")
    p.app.close()
    time.sleep(0.2)
    for _ in range(3):
        a = p.ask("www.example.com")
        judge_own(t, "the app has closed its end", p.asked, a, SERVFAIL)
        t.check(p.took < 0.5, "at once")
    a = p.ask("nas.bok")
    t.check(a and a.addrs == ["10.20.30.5"] and p.host.status()["state"] == "running", "the node continues")


# --- other packets ---

def rejected(t, p, what, raw):
    """The answer to a refused packet, exactly one."""
    since = time.time()
    p.raw(raw)
    time.sleep(0.15)
    sent, got = parse_packet(raw), p.tap.to_phone(since)
    if not t.check(len(got) == 1, f"{what}: one packet comes back: {got}"):
        return
    x = got[0]
    t.equal((x.src, x.dst, x.good), (sent.dst, sent.src, True), f"{what}: addresses and checksums")
    if sent.protocol == 6:
        ports, ack, flags = x.ports, *struct.unpack_from("!8xIxB", x.content)
        t.equal((x.protocol, ports, bool(flags & 4)), (6, sent.ports[::-1], True), f"{what}: an RST")
        if not sent.content[13] & 16:
            t.equal((bool(flags & 16), ack), (True, 1001), f"{what}: it belongs to the SYN")
    else:
        v6 = ":" in sent.src
        t.equal((x.protocol, x.content[0], x.content[1]), (58, 1, 1) if v6 else (1, 3, 13), f"{what}: ICMP")
        t.check(raw[:28] in x.content or raw[12:20] in x.content, f"{what}: it quotes the packet")


def reaches(p, beacon, raw, seconds=1.0):
    """Whether exactly this content arrives at a lighthouse."""
    want = parse_packet(raw)
    before = len(beacon.packets())
    p.raw(raw)
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if any((x.src, x.dst, x.protocol, x.content) == (want.src, want.dst, want.protocol, want.content) for x in beacon.packets()[before:]):
            return True
        time.sleep(0.01)
    return False


@test(secs=16, library=True)
def other_packets(t):
    """Ports 53 and 853 with TCP and UDP, fragments, everything else, and forged answers, without and with the section dns"""
    p = prepare(t, hosts(), lighthouses=2).start()
    p.arrives(KNOWN + 1)
    one, two = p.beacons
    me, server = "10.20.30.1", one.vpn

    def tunnel(b):
        return b.peer.of(me)

    def incoming(b, sport, dport=40404):
        """Whether a datagram that a lighthouse sends arrives in a program."""
        s = p.udp()
        s.bind(("", dport))
        content = os.urandom(12)
        b.peer.send(tunnel(b), wire.MESSAGE, udp_packet(b.vpn, sport, me, dport, content))
        got = p.receive(0.4, s)
        s.close()
        return got == content
    t.need(t.wait(lambda: tunnel(one) and tunnel(two), 5, "tunnels"), "tunnels to both lighthouses")
    for port in (53, 853):
        rejected(t, p, f"TCP to port {port}", lookup.tcp_packet(me, 5000, server, port))
        rejected(t, p, f"TCP to port {port} with an ACK", lookup.tcp_packet(me, 5000, server, port, 16, ack=77))
        since = time.time()
        p.raw(lookup.tcp_packet(me, 5000, server, port, 4))
        time.sleep(0.1)
        t.equal(p.tap.to_phone(since), [], f"nothing is sent in reply to an RST to port {port}")
        s = p.lab.inside("A", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        s.settimeout(3)
        begun = time.monotonic()
        try:
            s.connect((server, port))
            t.check(False, f"a connection to port {port}")
        except OSError as e:
            t.check(isinstance(e, ConnectionRefusedError) and time.monotonic() - begun < 0.5, f"a program sees at once that port {port} is refused: {e!r}")
        s.close()
    rejected(t, p, "UDP to port 853", udp_packet(me, 5001, server, 853, query("nas.bok")))
    # Parts of datagrams, and datagrams with a wrong length.
    whole = udp_packet(me, 5002, server, 53, query("nas.bok"))[20:]
    since = time.time()
    p.raw(lookup.ip_packet(me, server, 17, whole[:24], 7, 1, 0), lookup.ip_packet(me, server, 17, whole[24:], 7, 0, 3), lookup.ip_packet(me, server, 17, whole[:4] + b"\0\xff" + whole[6:]), lookup.ip_packet(me, server, 17, whole[:5]))
    time.sleep(0.3)
    t.equal(p.tap.to_phone(since), [], "fragments and damaged datagrams are dropped")
    # Everything else passes, also port 53 of other hosts.
    q = query("nas.bok")
    for what, b, raw in (("UDP to port 54", one, udp_packet(me, 5003, server, 54, q)), ("TCP to port 80", one, lookup.tcp_packet(me, 5003, server, 80)), ("a ping", one, lookup.ip_packet(me, server, 1, b"\x08\0\xf7\xff\0\0\0\0")),
                         ("UDP to port 53 of another host", two, udp_packet(me, 5003, two.vpn, 53, q)), ("TCP to port 853 of another host", two, lookup.tcp_packet(me, 5003, two.vpn, 853))):
        t.check(reaches(p, b, raw), f"{what} passes through the tunnel unchanged")
    t.equal([x for x in one.packets() if 53 in x.ports[1:] or 853 in x.ports[1:]], [], "queries and other packets for the two ports that reached the lighthouse")
    # Forged answers. The firewall of the phone allows everything.
    t.check(not incoming(one, 53), "a datagram from port 53 of the server does not reach the phone")
    t.check(incoming(one, 54) and incoming(two, 53), "from other ports and hosts it does")
    p.stop()
    # With the section dns, a server in the VPN is used on purpose.
    p.node.config["dns"] = {"enabled": True, "nameservers": [two.vpn], "search_domains": ["example.com"]}
    p.server = two.vpn
    p.start()
    t.need(t.wait(lambda: tunnel(two) and p.known(), 5, "tunnel"), "tunnel to the server")
    t.check(reaches(p, two, lookup.tcp_packet(me, 5004, two.vpn, 53)), "TCP to port 53 passes")
    rejected(t, p, "TCP to port 853, with the section dns", lookup.tcp_packet(me, 5005, two.vpn, 853))
    rejected(t, p, "UDP to port 853, with the section dns", udp_packet(me, 5005, two.vpn, 853, q))
    t.check(incoming(two, 53), "a datagram from port 53 arrives")
    t.check(reaches(p, one, udp_packet(me, 5006, one.vpn, 53, q)), "the lighthouse is no server now")


@test(secs=16, library=True)
def dns_section(t):
    """The section dns: which foreign names go to its server unchanged, which to the app, with match_domains missing, empty and set"""
    p = prepare(t, hosts(), lighthouses=2, bok_names={"hosts": FIXED})
    server = p.beacons[1]
    p.server = server.vpn

    def answer(_, raw):
        x = parse_packet(raw)
        if x.protocol == 17 and x.ports[1] == 53:
            return [udp_packet(x.dst, 53, x.src, x.ports[0], message(int.from_bytes(x.data[:2], "big"), 0x8580, [question(parse(x.data).questions[0][0])], [record(b"\xc0\x0c", A, 7777, bytes([198, 51, 100, 1]))]))]
        return []
    server.peer.packet = answer
    for what, match, inside, outside in (("missing", None, ["example.com", "www.example.com", "WWW.Example.COM"], ["www.example.net", "nas", "badexample.com", "lab"]),
                                         ("empty", [], ["www.example.com", "www.example.net", "nas", "lab"], []), ("set", ["example.com", "example.net", "corp"], ["a.example.net", "x.corp", "CORP", "www.example.com"], ["www.example.org", "nas", "xcorp"])):
        p.node.config["dns"] = {"enabled": True, "nameservers": [server.vpn], "search_domains": ["example.com"], **({} if match is None else {"match_domains": match})}
        p.start()
        p.arrives(KNOWN + 1 + 2)
        t.need(t.wait(lambda: server.peer.of("10.20.30.1"), 5, "tunnel"), "tunnel to the server")
        since, before = time.time(), len(server.packets())
        for name in inside:
            a = p.ask(name)
            t.check(a and a.addrs == ["198.51.100.1"] and a.answers[0].ttl == 7777, f"match_domains {what}: {name} is answered by the server, unchanged: {a}")
        t.equal([parse(x.data).questions[0][0] for x in server.packets()[before:]], inside, f"match_domains {what}: queries that reached the server")
        t.equal(p.app.names(since), [], f"match_domains {what}: queries to the app")
        for name in outside:
            a = p.ask(name)
            t.check(a and a.addrs == ["203.0.113.80"], f"match_domains {what}: {name} is answered by the app: {a}")
        t.equal(p.app.names(since), outside, f"match_domains {what}: queries to the app")
        for name, code, zone in (("nas.bok", NOERROR, None), ("unknown.bok", NXDOMAIN, "bok"), ("nas.bok.example.com", NXDOMAIN, "")):
            a = p.ask(name)
            judge_own(t, f"match_domains {what}: {name}", p.asked, a, code, ["10.20.30.5"] if zone is None else [], zone)
        t.equal(len(server.packets()) - before, len(inside), f"match_domains {what}: nothing else reached the server")
        p.stop()


@test(secs=12, library=True)
def over_ipv6(t):
    """A server with an IPv6 address: lookups, large answers, refused ports, reverse names"""
    net = Net(t, "A", library="A")
    supported(t, net.lab.A.launch())
    net.certify(net.lab.A, "phone.bok", BOTH[::-1])
    b = Beacon(net, 10, hosts(), networks=["2001:db8:30::10/64", "10.20.30.10/24"])
    b.vpn = "2001:db8:30::10"
    p = Phone(t, net, [b]).start()
    p.arrives(KNOWN)
    for name, kind, code, answers, zone in (("nas.bok", A, NOERROR, ["10.20.30.5"], None), ("six.bok", AAAA, NOERROR, ["2001:db8:30::23"], None), ("unknown.bok", A, NXDOMAIN, [], "bok"),
                                            (reverse("2001:db8:30::23"), PTR, NOERROR, ["six.bok"], None), (reverse("2001:db8:30::24"), PTR, NXDOMAIN, [], "")):
        a = p.ask(name, kind)
        judge_own(t, f"{name} over IPv6", p.asked, a, code, answers, zone)
    p.app.policy = lambda raw: filled(raw, 8192)
    a = p.ask("www.example.com")
    t.check(a and len(a.raw) == 8192, "8192 bytes with an MTU of 1300")
    packets = [x for x in p.tap.to_phone() if x.protocol == 17]
    t.check(packets and all((x.src, x.dst, x.ports[0], x.ttl, x.good) == (b.vpn, "2001:db8:30::1", 53, 64, True) for x in packets), "packets of the answers")
    me = "2001:db8:30::1"
    for port in (53, 853):
        rejected(t, p, f"TCP to port {port} over IPv6", lookup.tcp_packet(me, 5000, b.vpn, port))
    rejected(t, p, "UDP to port 853 over IPv6", udp_packet(me, 5000, b.vpn, 853, query("nas.bok")))
    t.check(reaches(p, b, udp_packet(me, 5000, b.vpn, 54, b"hello")), "other ports pass")


# --- fetching, section 15.9 ---

def judge_requests(t, p, largest=1100, stored=False):
    """The form of all requests that lighthouses have received: fields, and the length within its limits. A repetition is the same
    message. stored says whether the phone had a list from each of them at the start."""
    seen = {}
    for b in p.beacons:
        for _, raw in list(b.requests):
            m = parse_message(raw)
            if not t.check(m and (m.version, m.kind) == (1, 1), f"request: {raw[:2].hex()}, {len(raw)} bytes"):
                return
            low, high = names.request_range(largest, stored, m.offset == 0)
            t.check(low <= m.size <= high, f"a request with offset {m.offset} has {m.size} bytes, {low} to {high} are allowed, {'with' if stored else 'without'} a stored list")
            t.check(raw[46:] == bytes(m.size - 46), "ignored bytes of a request are zeros")
            t.check(seen.setdefault(m.number, raw) == raw, "a number belongs to one request only")


def follow(messages, first=0):
    """Whether each request of a transfer begins where the reply to the one before ended."""
    at = first
    for m in messages:
        if m.offset != at:
            return False
        at += m.size - names.HEAD
    return True


@test(secs=26, library=True)
def fetching(t):
    """The list arrives: form of the requests, state, stored text, message to the app, repetitions, and a change during the transfer"""
    p = prepare(t, hosts())
    b = p.beacons[0]
    p.start()
    p.arrives(KNOWN)
    r = p.result()
    t.equal(r["lighthouses"], [{"addr": b.vpn, "state": "current", "certificates": len(hosts()) + 1}], "state of the lighthouse")
    t.check(r["stored"] == stored_text([(b.vpn, b.data)]), "the text to store")
    t.equal(p.host.status()["names"], {"hosts": KNOWN, "changed": 1}, "names in bok_status")
    t.check(t.wait(lambda: len(p.app.news) == 1, 1, "message of kind 3"), "the app was told once")
    m = [x for _, x in p.inputs()]
    t.equal((m[0].digest, len(m) > 1), (names.ZEROS, True), "first request, and a list of several parts")
    t.check({x.digest for x in m[1:]} == {digest(b.data)} and follow(m) and m[-1].offset + m[-1].size - names.HEAD >= len(b.data) > m[-1].offset, "the following ones continue where the one before ended")
    lines = p.node.grep("List of names changed")
    t.check(len(lines) == 1 and f"hosts={len(hosts()) + 1}" in lines[0] and f"lighthouse={b.vpn}" in lines[0], f"log line: {lines}")
    stored, addrs = r["stored"], p.ask("nas.bok").addrs
    p.stop()
    judge_requests(t, p)
    # The stored text: one request, unchanged, no message to the app.
    b.requests.clear()
    p.app.news.clear()
    p.start(stored)
    t.equal((p.known() != [], p.ask("nas.bok").addrs), (True, addrs), "names are known directly after the start")
    t.wait(lambda: p.states() == ["current"], 5, "the list is confirmed")
    time.sleep(0.3)
    m = [x for _, x in p.inputs()]
    t.equal([(x.offset, x.digest) for x in m], [(0, digest(b.data))], "one request with the hash of the stored list")
    judge_requests(t, p, stored=True)
    t.equal((p.app.news, p.host.status()["names"]["changed"], p.result()["stored"] == stored), ([], 0, True), "nothing has changed")
    p.stop()
    # Another list, small datagrams, and a list that changes once during the transfer.
    b.serve(*hosts(), make("new.bok", 77))
    p.node.config["bok"]["max_datagram"] = 576
    b.requests.clear()
    first, served = b.data, []

    def changing(raw, out):
        served.append(raw)
        if len(served) == 3:
            b.serve(*hosts(), make("newer.bok", 78))
            out = names.answer(b.data, raw)
        return [out]
    b.change = changing
    p.start(stored)
    t.check(t.wait(lambda: "newer.bok" in p.known(), 5, "the list after a change"), "a change during the transfer")
    t.check("new.bok" not in p.known() and b.data != first and p.result()["stored"] == stored_text([(b.vpn, b.data)]), "only the later list counts")
    judge_requests(t, p, 460, stored=True)
    p.stop()
    # Replies that are lost: the same request after 1 and 3 seconds.
    del p.node.config["bok"]["max_datagram"]
    # The first part arrives, so that the time of the handshake does not matter.
    b.requests.clear()
    later = []

    def forgetful(raw, out):
        if parse_message(raw).offset:
            later.append((time.monotonic(), raw))
        return [out] if len(later) not in (1, 2) else []
    b.change = forgetful
    p.start()
    p.arrives(KNOWN + 1, 8)
    at, raw = zip(*later[:3])
    t.check(len(set(raw)) == 1 and abs(at[1] - at[0] - 1) < 0.4 and abs(at[2] - at[0] - 3) < 0.4, f"repeated after {at[1] - at[0]:.1f} and {at[2] - at[0]:.1f} s")
    p.stop()
    b.requests.clear()
    b.change = lambda raw, out: []
    p.start(stored)
    time.sleep(6)
    t.equal((p.states(), len(b.requests)), (["asking"], 3), "after 6 seconds without a reply")
    t.check(t.wait(lambda: p.states() == ["silent"], 2.5, "silent after 7 seconds", 0.05), "the attempt has ended")
    t.check("nas.bok" in p.known() and p.result()["stored"] == stored and len(b.requests) == 3, "the old list stays")


@test(secs=16, library=True)
def hostile_lighthouses(t):
    """Fourteen lighthouses, each with another mistake in its replies: which attempts fail, and that the old list stays"""
    net = Net(t, "A", library="A")
    supported(t, net.lab.A.launch())
    net.certify(net.lab.A, "phone.bok", ["10.20.30.1/24"])
    wide = [f"x{i}.bok" for i in range(12)]

    def head(raw, out, **change):
        m = parse_message(out)
        values = {"number": m.number, "offset": m.offset, "digest": m.digest, "length": m.length, "part": m.part, **change}
        return names.reply(**values)
    again = {}

    def another(raw, out):
        """Another list with each reply, always from its beginning."""
        again["n"] = again.get("n", 0) + 1
        data = pack_list([make(f"y{again['n']}.bok", 99)] * 12)
        return [names.answer(data, names.request(0, names.ZEROS, len(raw), raw[2:10]))]
    damaged = b"\2\0\5hello\2\0"
    rows = [("another number", lambda raw, out: [head(raw, out, number=b"12345678")], "silent"), ("version 2", lambda raw, out: [head(raw, out, version=2)], "silent"), ("kind 1", lambda raw, out: [head(raw, out, kind=1)], "silent"),
            ("49 bytes", lambda raw, out: [out[:49]], "silent"), ("one byte too short", lambda raw, out: [out[:-1]], "failed"), ("one byte too long", lambda raw, out: [out + b"\0"], "failed"),
            ("offset 1", lambda raw, out: [head(raw, out, offset=1)], "failed"), ("too large a length", lambda raw, out: [head(raw, out, length=MAX_LIST + 1)], "failed"), ("length 0xffffffff", lambda raw, out: [head(raw, out, length=0xFFFFFFFF)], "failed"),
            ("a hash that does not fit", lambda raw, out: [head(raw, out, digest=b"\1" * 32)], "failed"), ("a hash of zeros", lambda raw, out: [head(raw, out, digest=names.ZEROS, length=0, part=b"")], "failed"),
            ("a damaged list", lambda raw, out: [names.reply(raw[2:10], 0, digest(damaged), len(damaged), damaged)], "failed"), ("four beginnings", another, "failed"),
            ("a wrong reply, the right one twice, and garbage", lambda raw, out: [head(raw, out, number=bytes(8)), b"", os.urandom(200), out, out], "current")]
    beacons = [Beacon(net, 10 + i, [make(n, 100) for n in wide] + [make(f"fresh{i}.bok", 120 + i)]) for i in range(len(rows))]
    stored = []
    for b, (_, change, _) in zip(beacons, rows):
        b.change = change
        stored.append((b.vpn, pack_list([make(f"old{b.vpn[9:]}.bok", 140 + len(stored))])))
    p = Phone(t, net, beacons).start(stored_text(stored))
    t.wait(lambda: "asking" not in p.states(), 10, "all attempts have ended", 0.2)
    r = p.result()
    good = {b.vpn: b for b, row in zip(beacons, rows) if row[2] == "current"}
    for (what, _, want), x in zip(rows, r["lighthouses"]):
        t.equal((x["state"], x["certificates"]), (want, len(wide) + 2 if want == "current" else 1), f"{what}: state, certificates")
    t.check(r["stored"] == stored_text([(a, good[a].data if a in good else data) for a, data in stored]), "the old lists stay in the stored text")
    known = set(p.known())
    t.equal({n for n in known if n.startswith(("old", "fresh"))}, {f"old{10 + i}.bok" for i in range(13)} | {"fresh13.bok"}, "names from the old lists and the new one")
    t.check(p.host.status()["names"]["changed"] == 1 and p.ask("old10.bok").addrs, "the node works")
    t.equal(p.node.grep("A message about names cannot be handled|Names are no longer renewed"), [], "log lines about a panic")
    p.stop()
    # A certificate of a foreign CA and one that a lighthouse has changed are ignored, the rest of its list counts.
    one, nas = beacons[0], make("nas.bok", 5)
    forged = nas.raw.replace(b"nas.bok", b"bank.bok"[:7])
    entry = b"\2" + len(forged).to_bytes(2, "big") + forged
    one.data, one.change = b"".join(sorted([entry, *map(names.entry, [nas, one.cert, make("bank.bok", 6, ca=Authority())])])), None
    p.beacons = beacons[:2]
    p.node.config["lighthouse"]["hosts"] = [b.vpn for b in p.beacons]
    # A reply that comes from another lighthouse than the one that was asked.
    other = beacons[1]
    other.change = lambda raw, out: [one.peer.send_names(one.peer.of("10.20.30.1"), out)] and []
    p.start()
    p.arrives(2)
    t.equal(p.known(), sorted(["nas.bok", "lighthouse10.bok"]), "forged entries do not appear")
    t.wait(lambda: "asking" not in p.states(), 9, "both attempts have ended", 0.2)
    t.check(other.requests and p.states() == ["current", "silent"], f"a reply through the tunnel of another lighthouse: {p.states()}")


@test(secs=45, library=True)
def silent_lighthouse(t):
    """Only lighthouses without names, as 1.0.0: nobody waits after they were silent in two rounds, and no further round begins by itself"""
    p = prepare(t, lighthouses=2, bok_names={"hosts": FIXED})
    p.beacons[0].old = p.beacons[1].old = True
    p.start()
    a = p.ask("x.bok")
    judge_own(t, "x.bok without any list", p.asked, a, SERVFAIL)
    t.check(1 < p.took < 2.5, f"the first lookup waits for the first round: {p.took:.1f} s")
    a = p.ask("x.bok")
    t.check(a and a.code == SERVFAIL and p.took < 0.5, f"repeated: {p.took:.1f} s")
    for name, code in (("x.y.bok", SERVFAIL), (reverse("10.20.30.5"), SERVFAIL), ("bok", NOERROR), ("printer.bok", NOERROR), ("nas", NOERROR)):
        a = p.ask(name)
        t.check(a and a.code == code and p.took < 0.5, f"{name}: {a and a.code} after {p.took:.1f} s")
    t.wait(lambda: p.states() == ["silent"] * 2, 9, "both are silent", 0.2)
    t.equal((p.result()["stored"], p.host.status()["names"]), ("boknames1:AA", {"hosts": 2, "changed": 0}), "only the fixed names are known")
    # Both have a tunnel and are silent. The next round comes after 30 seconds, also if somebody looks up names.
    while time.time() < p.started + 28:
        p.ask("x.bok")
        if not t.check(p.took < 0.5, f"nobody waits: {p.took:.1f} s"):
            break
        time.sleep(1)
    t.equal(len(p.inputs()), 2, "different requests in the first 28 seconds, one for each lighthouse")
    # In the second round they can still answer, so lookups may wait for its first 2 seconds. Then they are old.
    time.sleep(max(0, p.started + 30.5 - time.time()))
    a = p.ask("x.bok")
    t.check(a and a.code == SERVFAIL and p.took < 2.5, f"an unknown name in the second round: {p.took:.1f} s")
    time.sleep(max(0, p.started + 40 - time.time()))
    t.equal((p.states(), len(p.inputs())), (["silent"] * 2, 4), "both were silent in two rounds")
    time.sleep(max(0, p.started + 62.5 - time.time()))
    before = len(p.beacons[0].requests)
    t.equal(len(p.inputs()), 4, "no round has begun by itself since then")
    a = p.ask("x.bok")
    t.check(a and a.code == SERVFAIL and p.took < 0.5, f"nobody waits in the third round, which this lookup begins: {p.took:.1f} s")
    t.check(t.wait(lambda: len(p.beacons[0].requests) > before, 2, "the third round"), "precondition: it has begun")
    t.equal(p.app.names(), ["nas"], "names that the app has seen")
    # The lighthouse is upgraded during the round.
    p.beacons[0].serve(*hosts())
    p.beacons[0].old = False
    p.arrives(KNOWN + 2, 4)
    t.check(p.ask("nas.bok").addrs == ["10.20.30.5"], "the list arrives with the next repetition")


@test(secs=40, library=True)
def short_pause(t):
    """No lighthouse could be reached in the first round, as at the start in a dead zone: the next round comes after 8 seconds, not 30"""
    p = prepare(t, hosts(), bok_names={"hosts": FIXED})
    b, text = p.beacons[0], stored_text([(p.beacons[0].vpn, pack_list([make("old.bok", 60)]))])
    for what, stored, name in (("an unknown name", None, "x.bok"), ("a known name", text, "old.bok")):
        b.silent = True
        b.requests.clear()
        p.start(stored)
        while time.time() < p.started + 7.4:
            p.ask(name)
            time.sleep(0.4)
        t.equal((p.states(), b.requests), (["silent"], []), f"{what}: the first round has ended without a tunnel")
        b.silent = False
        while time.time() < p.started + 16 and "nas.bok" not in p.known():
            p.ask(name)
            time.sleep(0.2)
        took = time.time() - p.started
        t.check("nas.bok" in p.known(), f"{what}: the list arrives within 16 seconds after the start")
        t.check(not b.requests or b.requests[0][0] - p.started > 7.5, f"{what}: no round before the 8 seconds are over")
        t.note(**{f"seconds_with_{what.replace(' ', '_')}": round(took, 1)})
        # A reply was accepted, so from now on it is 30 seconds.
        count = len(p.inputs())
        end = time.time() + 10
        while time.time() < end:
            p.ask("y.bok")
            time.sleep(0.5)
        t.equal(len(p.inputs()), count, f"{what}: no further round within 10 seconds after a reply")
        p.stop()


def waits_for_list(t, p, name, seconds):
    """Waits until a name is known, without a lookup. Returns the time since the start."""
    t.check(t.wait(lambda: name in p.known(), max(1, round(p.started + seconds - time.time())), f"{name} is known {seconds} s after the start", 0.1), "the list arrives by itself")
    return time.time() - p.started


@test(secs=45, cost=0, library=True)
def by_itself(t):
    """names_fd -1 and no lookups: the lighthouse becomes reachable 10 seconds after the start, and the list arrives by itself"""
    p = prepare(t, hosts())
    b = p.beacons[0]
    b.silent = True
    p.start(app=False)
    time.sleep(max(0, p.started + 10 - time.time()))
    t.equal((p.states()[0] in ("silent", "asking"), p.known()), (True, []), "nothing is known after 10 seconds")
    b.silent = False
    t.note(seconds=round(waits_for_list(t, p, "nas.bok", 42), 1))
    # From now on there is no round without a cause.
    count = len(p.inputs())
    time.sleep(10)
    t.equal(len(p.inputs()), count, "requests in the 10 seconds after the reply")


@test(secs=45, cost=0, library=True)
def old_and_late(t):
    """A lighthouse of 1.0.0 with a tunnel does not end the search for one of 1.1.0 that becomes reachable 10 seconds after the start"""
    p = prepare(t, hosts(), lighthouses=2)
    old, late = p.beacons
    old.old, late.silent = True, True
    p.start(app=False)
    time.sleep(max(0, p.started + 10 - time.time()))
    t.need(old.requests and p.known() == [], "precondition: the old one was asked and nothing is known")
    late.silent = False
    t.note(seconds=round(waits_for_list(t, p, "nas.bok", 42), 1))
    t.equal(p.states()[1], "current", "state of the late one")


def rounds(p, beacon):
    """Seconds after the start at which each different request reached a lighthouse for the first time."""
    first = {}
    for at, raw in list(beacon.requests):
        first.setdefault(raw, at - p.started)
    return [round(x, 1) for x in first.values()]


@test(secs=80, cost=0, library=True)
def only_old(t):
    """Only lighthouses of 1.0.0: two silent attempts through a tunnel show it, and the rounds without a cause end"""
    p = prepare(t, lighthouses=2)
    for b in p.beacons:
        b.old = True
    p.start(app=False)
    time.sleep(75)
    # The next round would come after 60 seconds, or after 68 if the first tunnel was late.
    for b in p.beacons:
        at = rounds(p, b)
        t.check(len(at) in (2, 3) and at[-1] < 45, f"seconds of the rounds for {b.vpn}: {at}, expected two, or three if the tunnel was not there in the first one")
    t.equal(p.states(), ["silent"] * 2, "states")


@test(secs=80, cost=0, library=True)
def rebind_forgives(t):
    """bok_rebind forgets what was counted: the next round comes at the end of the short pause, and a lighthouse has two attempts again"""
    p = prepare(t)
    b = p.beacons[0]
    b.old = True
    p.start(app=False)
    t.wait(lambda: p.states() == ["silent"], 9, "the first attempt")
    p.host.call("bok_rebind")
    time.sleep(max(0, p.started + 75 - time.time()))
    at = rounds(p, b)
    # Rounds begin at 0, at 8, because it is also forgotten that a request went through a tunnel, and 30 later. Then two attempts
    # were silent. If the first one still counted, there would be none at 38. The first request can be late with its tunnel.
    t.check(len(at) == 3 and 7 < at[1] < 12 and 36 < at[2] < 42, f"seconds of the rounds: {at}, expected about 0, 8 and 38")


@test(secs=45, cost=0, library=True)
def lost_at_the_start(t):
    """There is a tunnel, but all packets of the first seconds are lost, and nobody looks up a name: the list still arrives"""
    p = prepare(t, hosts())
    b = p.beacons[0]
    b.old = True  # what comes together with the tunnel is lost as well
    p.start(app=False)
    t.need(t.wait(lambda: (x := b.peer.of("10.20.30.1")) and b.peer.alive(x, 0.3), 5, "the tunnel"), "a tunnel")
    b.silent = True
    t.wait(lambda: p.states() == ["silent"], 9, "the first attempt has failed", 0.1)
    b.old = b.silent = False
    t.note(seconds=round(waits_for_list(t, p, "nas.bok", 40), 1))


def fleet(t, letters, beacons, **options):
    """Several phones that are not started yet, each in a network of its own. beacons is called with the network and gives the
    lighthouses of the next phone."""
    net = Net(t, more_nodes(letters), library=letters, **options)
    for i, n in enumerate(net.lab.nodes.values()):
        net.certify(n, f"phone{i}.bok", [f"{n.vpn}/24"])
    first = next(iter(net.lab.nodes.values()))
    supported(t, first.launch())
    return [Phone(t, net, beacons(net), node=n) for n in net.lab.nodes.values()]


@test(secs=50, library=True)
def outage(t):
    """The network ends when the tunnel has just come up, and returns after 4, 10, 20 and 35 seconds together with bok_rebind. No lookups"""
    number = iter(range(10, 60))
    phones = fleet(t, "abcd", lambda net: [Beacon(net, next(number), hosts())])

    def journey(p, seconds):
        b, what = p.beacons[0], f"network back after {seconds} s"
        b.old = True  # the request that comes together with the tunnel is lost as well
        p.start(app=False)
        t.need(t.wait(lambda: (x := b.peer.of(p.node.vpn)) and b.peer.alive(x, 0.3), 5, f"{what}: the tunnel"), "a tunnel")
        b.silent, b.old = True, False
        time.sleep(seconds)
        b.silent = False
        p.host.call("bok_rebind")
        back = time.time() - p.started
        # bok_rebind forgets that a request went through a tunnel, so the pause is 8 seconds. Rounds began at 0 and, if nothing
        # else happened, at 30. The next one begins at once or at the end of this pause. Its requests come within 3 seconds, and 2
        # more are for a new handshake.
        last = 30 if back >= 30 else 0
        limit = max(back, last + 8) + 5
        found = t.wait(lambda: "nas.bok" in p.known(), limit - back, f"{what}: the list, {limit:.0f} s after the start", 0.1)
        took = time.time() - p.started - back
        t.check(found, f"{what}: the list arrives, limit {limit - back:.0f} s after the network")
        return f"{took:.1f} s" if found else "none"
    running = [(s, Background(lambda p=p, s=s: journey(p, s))) for p, s in zip(phones, (4, 10, 20, 35))]
    t.note(**{f"back_after_{s}": r.join() for s, r in running})


@test(secs=70, cost=3, library=True)
def lossy_network(t):
    """24 phones without lookups, 30% of the datagrams are lost in each direction: each one without a list asks again, and nearly all get it"""
    letters, loss = "DEFGHIJKMNOPQSTUVWYZbdeg", 0.3
    shared = []

    def beacon(net):
        if not shared:
            shared.append(Beacon(net, 10))
            shared[0].data = pack_list([make("nas.bok", 5)])
        return shared
    phones = fleet(t, letters, beacon)
    b, lab = shared[0], phones[0].lab
    t.need(len(b.data) <= 300 - names.HEAD, "precondition: a list of one part, whatever the length of the request")
    b.peer.loss = loss
    # A phone is unlucky in the first round if one of two datagrams is lost three times: at least 13%. That nobody is among 24
    # happens in at most 3% of all runs, and then they start again. Six times in a row have a probability of 2 in a thousand million.
    for turn in range(6):
        [s.join() for s in [Background(lambda p=p: p.start(app=False)) for p in phones]]
        begun = max(p.started for p in phones)
        time.sleep(max(0, begun + 9 - time.time()))
        if empty := [p for p in phones if p.known() == []]:
            break
        [s.join() for s in [Background(p.stop) for p in phones]]
    t.need(empty, "precondition: at least one phone was unlucky in the first round")
    without_tunnel = [p for p in empty if not b.peer.of(p.node.vpn)]
    time.sleep(max(0, begun + 46 - time.time()))
    # The recorder sees what the phones send, before anything is lost.
    asked = {}
    for d, x in lab.decode(lab.capture.select(src=[p.node.addr for p in empty])):
        if x.plain[:1] == b"\x16" and x.plain[1] == 0xB0:
            asked.setdefault(d.src, []).append(d.time)
    for p in empty:
        later = [x - p.started for x in asked.get(p.node.addr, []) if x > p.started + 7.5]
        t.check(later or p.known(), f"{p.node.name}: no list after the first round, and no further request in 46 seconds")
    missing = [p.node.name for p in phones if p.known() == []]
    # Two unlucky rounds in a row are 2 to 3% for each phone. The limit is far above that: with 5%, 1 run in a million reaches it.
    limit = tail(len(phones), 0.05)
    t.note(phones=len(phones), without_a_list_after_9_s=len(empty), of_them_without_a_tunnel=len(without_tunnel), without_a_list_after_46_s=len(missing), limit=limit)
    t.check(len(missing) < limit, f"{len(missing)} of {len(phones)} phones have no list after 46 seconds, the limit is {limit}")


@test(secs=60, library=True)
def late_replacement(t):
    """A reload brings a lighthouse that can be reached only 10 seconds later, in place of the only one or next to it: the list arrives without lookups"""
    number = iter(range(10, 60))
    phones = fleet(t, "ab", lambda net: [Beacon(net, next(number), [make("first.bok", 60)]), Beacon(net, next(number), [make("second.bok", 61)])])

    def journey(p, what, together):
        one, two = p.beacons
        p.node.config["lighthouse"]["hosts"] = [one.vpn]
        two.silent = True
        p.start(app=False)
        t.need(t.wait(lambda: "first.bok" in p.known(), 6, f"{what}: the list of the first one", 0.1), "the first list")
        p.node.config["lighthouse"]["hosts"] = [one.vpn, two.vpn] if together else [two.vpn]
        p.reload()
        begun = time.monotonic()
        time.sleep(10)
        t.equal("second.bok" in p.known(), False, f"{what}: precondition: the new one cannot be reached yet")
        two.silent = False
        # Rounds without a cause: at once, after 8 and after 38 seconds, and 5 for requests and handshake.
        found = t.wait(lambda: "second.bok" in p.known(), 33, f"{what}: the list of the new one", 0.1)
        t.check(found, f"{what}: the list of the new lighthouse arrives by itself")
        t.equal("first.bok" in p.known(), together, f"{what}: the list of the first one")
        return f"{time.monotonic() - begun:.1f} s" if found else "none"
    running = [(w, Background(lambda p=p, w=w, x=x: journey(p, w, x))) for p, w, x in zip(phones, ("replaced", "added"), (False, True))]
    t.note(**{w: r.join() for w, r in running})


@test(secs=45, cost=0, library=True)
def greedy_lighthouse(t):
    """A lighthouse with another list of 60 KiB in every round makes only its own pause longer, not that of the others"""
    p = prepare(t, lighthouses=3)
    greedy, steady, late = p.beacons
    group = ["x" * 60 + f"{i:03}" for i in range(58)]
    big = [make(f"node{i}.bok", 20 + i, groups=group) for i in range(15)]

    def renew(number):
        greedy.serve(*big, make(f"new{number}.bok", 100 + number))
    renew(1)
    t.need(49152 < len(greedy.data) < 65536 - 4000, f"precondition: a list of {len(greedy.data)} bytes")
    late.serve(*hosts())
    late.silent = True
    p.start()
    t.wait(lambda: "new1.bok" in p.known() and p.states()[1] == "current", 6, "the lists of two lighthouses")
    renew(2)
    count = {b: len(rounds(p, b)) for b in (greedy, steady)}
    time.sleep(max(0, p.started + 10 - time.time()))
    late.silent = False
    while time.time() < p.started + 27.5:
        p.ask("nas.bok")
        time.sleep(1)
    t.equal((len(rounds(p, steady)), p.ask("nas.bok").code), (count[steady], NXDOMAIN), "the usual pause of 30 seconds is not shorter")
    while time.time() < p.started + 40 and not (a := p.ask("nas.bok")).addrs:
        time.sleep(0.5)
    t.note(seconds=round(time.time() - p.started, 1))
    t.check(p.ask("nas.bok").addrs == ["10.20.30.5"], "the host that only the late lighthouse knows is found after the usual pause")
    t.equal((len(rounds(p, steady)), len(rounds(p, greedy))), (count[steady] + 1, count[greedy]), "the others are asked, the greedy one is left out")


def tail(n, chance):
    """The smallest number that n attempts with this chance reach with a probability below 1 in a million."""
    left, k = 1.0, 0
    while left > 1e-6:
        left -= math.comb(n, k) * chance ** k * (1 - chance) ** (n - k)
        k += 1
    return k


def judge_sizes(t, what, sizes, low, high, minimum):
    """The lengths of requests are drawn evenly from low to high. A correct phone fails with a probability of 1 in a million."""
    t.need(len(sizes) >= minimum, f"precondition: {what}: {len(sizes)} requests")
    outside = [n for n in sizes if not low <= n <= high]
    t.equal(outside, [], f"{what}: lengths outside of {low} to {high}")
    value = observer.ks_uniform([(min(max(n, low), high) - low, high - low) for n in sizes])
    t.check(value < observer.KS_LIMIT, f"{what}: the lengths of {len(sizes)} requests are not spread evenly over {low} to {high}: {value:.1f}, {len(set(sizes))} different ones, for example {sizes[:8]}")
    return round(value, 2)


def large_chance(n, bound=1232):
    """The chance that the datagram with a request of n bytes has 1184 bytes or more: the padding is even up to 512, or to what fits."""
    room = min(512, bound - 84 - n)
    return max(0, room - max(0, 1184 - 84 - n) + 1) / (room + 1)


@test(secs=6, namespace=False)
def own_sizes(t):
    """The check for random lengths accepts 3000 correct phones and finds lengths that are fixed, too narrow, or of a few kinds"""
    rng = random.Random(8)

    def failures(sizes, low, high):
        j = Judge(t)
        with contextlib.redirect_stdout(io.StringIO()):
            judge_sizes(j, "sizes", sizes, low, high, 40)
        return len(j.failures)
    for low, high, n in ((300, 1100, 56), (50, 350, 56), (600, 1100, 110), (230, 460, 200)):
        t.equal(sum(failures([rng.randint(low, high) for _ in range(n)], low, high) for _ in range(750)), 0, f"correct lengths from {low} to {high}, {n} in each run")
        for what, draw in (("one size", lambda: high), ("half of the range", lambda: rng.randint(low, (low + high) // 2)), ("mostly the largest", lambda: high if rng.random() < 0.6 else rng.randint(low, high)),
                           ("two sizes", lambda: rng.choice((low, high)))):
            t.equal(sum(failures([draw() for _ in range(n)], low, high) > 0 for _ in range(50)), 50, f"{what}, {low} to {high}: found in each of 50 runs")
    expected = sum(large_chance(n) for n in range(300, 1101)) / 801
    limit = tail(56, expected)
    t.check(all(sum(rng.random() < large_chance(rng.randint(300, 1100)) for _ in range(56)) < limit for _ in range(3000)), f"large datagrams of correct phones stay below {limit} of 56")


@test(secs=40, library=True)
def request_sizes(t):
    """Recorded datagrams of many starts: requests have random lengths within their limits, and no size stands out in the first seconds"""
    certs = [make(f"node{i}.bok", 20 + i, groups=["x" * 60 + f"{j:03}" for j in range(58)]) for i in range(24)]
    p = prepare(t, lighthouses=14)  # so many first requests in each start
    lab = p.lab
    values = {}

    def run(starts, stored=None):
        """The different requests of some starts, by the kind of request, and all datagrams that carried them."""
        first, further, datagrams = [], [], []
        for _ in range(starts):
            since, seen = time.time(), set()
            p.start(stored, app=False, log=False)
            t.need(t.wait(lambda: p.states() == ["current"] * len(p.beacons), 25, "all lists", 0.05), "all lists have arrived")
            p.stop()
            time.sleep(0.05)
            # On a busy computer the recording comes later than the requests.
            arrived = {parse_message(raw).size for b in p.beacons for _, raw in b.requests}
            t.wait(lambda: arrived <= {len(x.plain) - 32 for _, x in lab.decode(lab.capture.select(src=[p.node.addr], since=since))}, 5, "the recording", 0.1)
            for d, x in lab.decode(lab.capture.select(src=[p.node.addr], since=since)):
                if x.plain[:1] != b"\x16" or x.plain[1] != 0xB0:
                    continue
                # A repetition follows its request, so only the first datagram of each counts for the statistics.
                again = (x.plain[4:8], len(x.plain)) in seen
                seen.add((x.plain[4:8], len(x.plain)))
                datagrams.append((d.data, len(x.plain) - 32, again))
                key = x.plain[4:8], x.plain[8:16]  # tunnel and number of the packet
                t.check(key not in seen, "precondition: each packet is recorded once")
                seen.add(key)
            for b in p.beacons:
                known = set()
                for _, raw in b.requests:
                    m = parse_message(raw)
                    if m.number not in known:
                        known.add(m.number)
                        (further if m.offset else first).append(m.size)
            judge_requests(t, p, largest, stored is not None)
            [b.requests.clear() for b in p.beacons]
        # Header and tag of Nebula around the request. A repetition has the same length inside, only the padding differs.
        recorded, arrived = {n for _, n, _ in datagrams}, {*first, *further}
        t.check(recorded == arrived, f"the recorded datagrams contain requests of these lengths and no others: only recorded {sorted(recorded - arrived)}, only arrived {sorted(arrived - recorded)}")
        return first, further, [len(d) for d, _, again in datagrams if not again]
    for bound, largest in ((1232, 1100), (576, 460)):
        what = f"max_datagram {bound}"
        p.node.config["bok"]["max_datagram"] = bound
        for b in p.beacons:
            b.serve()
        low, high = names.request_range(largest, False, True)
        first, _, new = run(4)
        values[f"first_{bound}"] = judge_sizes(t, f"{what}, first requests without a list", first, low, high, 56)
        first, _, known = run(4, p_stored := stored_text([(b.vpn, b.data) for b in p.beacons]))
        values[f"stored_{bound}"] = judge_sizes(t, f"{what}, first requests with a stored list", first, 50, 350, 56)
        for b in p.beacons[:2]:
            b.serve(*certs)
        _, further, _ = run(1, p_stored)
        low, high = names.request_range(largest, False, False)
        values[f"further_{bound}"] = judge_sizes(t, f"{what}, further requests of a transfer", further, low, high, 100)
        if bound == 1232:
            # With requests of one size, every start had datagrams of 1184 to 1232 bytes.
            expected = sum(large_chance(n) for n in range(300, 1101)) / 801
            large, limit = sum(n >= 1184 for n in new), tail(len(new), expected)
            t.check(large < limit, f"{large} of {len(new)} datagrams with a first request have 1184 bytes or more, {expected * len(new):.0f} are normal, the limit is {limit}")
            t.check(max(known) <= 350 + 84 + 512, f"with a stored list, the largest datagram with a request has {max(known)} bytes")
            values["large"] = f"{large} of {len(new)}, limit {limit}"
    t.note(**values)


@test(secs=24, cost=0, library=True)
def rebind_without_network(t):
    """bok_rebind 9 seconds after a start without a network is not lost: the next round comes at the end of the pause, not half a minute later"""
    p = prepare(t, hosts())
    b = p.beacons[0]
    b.silent = True
    p.start(app=False)
    time.sleep(max(0, p.started + 9 - time.time()))
    p.host.call("bok_rebind")
    # Reachable only when the round that began by itself after 8 seconds is over. The next one of these would come after 38.
    time.sleep(max(0, p.started + 15.5 - time.time()))
    b.silent = False
    t.note(seconds=round(waits_for_list(t, p, "nas.bok", 22), 1))


@test(secs=12, library=True)
def another_lighthouse(t):
    """A reload with another lighthouse: it is asked at once, without a lookup"""
    p = prepare(t, lighthouses=2)
    one, two = p.beacons
    one.serve(make("first.bok", 60))
    two.serve(make("second.bok", 61))
    p.node.config["lighthouse"]["hosts"] = [one.vpn]
    p.start()
    t.wait(lambda: "first.bok" in p.known(), 5, "the list of the first one")
    t.equal(two.requests, [], "precondition: the second one was not asked")
    p.node.config["lighthouse"]["hosts"] = [two.vpn]
    p.reload()
    begun = time.monotonic()
    t.check(t.wait(lambda: "second.bok" in p.known(), 4, "the list of the second one"), "the new lighthouse is asked at once")
    t.note(seconds=round(time.monotonic() - begun, 1))
    t.check("first.bok" not in p.known() and [x["addr"] for x in p.result()["lighthouses"]] == [two.vpn], "the list of the former one is dropped")
    count = len(p.inputs())
    p.reload()
    time.sleep(1)
    t.equal(len(p.inputs()), count, "a reload without a new address begins no round")


@test(secs=20, cost=0, library=True)
def waiting_later(t):
    """Lookups wait for the answer in later rounds as well, as long as a lighthouse can still answer, and at most 2 seconds"""
    p = prepare(t, hosts())
    b = p.beacons[0]
    b.silent = True
    p.start()
    time.sleep(max(0, p.started + 8.3 - time.time()))
    a = p.ask("nas.bok", seconds=5)
    t.check(a and a.code == SERVFAIL and 0.8 < p.took < 2.3, f"a lookup in the second round waits for its first 2 seconds: {a and a.code} after {p.took:.1f} s")
    a = p.ask("nas.bok", seconds=5)
    t.check(a and a.code == SERVFAIL and p.took < 0.5, f"behind them, nobody waits: {p.took:.1f} s")
    # The third round: lookups begin it after a pause of 8 seconds. The lighthouse is there now, but slow.
    p.stop()
    b.delay = 0.6
    p.start()
    time.sleep(max(0, p.started + 7.5 - time.time()))
    b.silent = False
    t.need(p.known() == [], "precondition: nothing is known before the second round")
    time.sleep(max(0, p.started + 8.2 - time.time()))
    a = p.ask("nas.bok", seconds=5)
    took = p.took
    if not a.addrs:  # the handshake can take longer than the 2 seconds
        t.check(0.8 < took < 2.3, f"the lookup has waited: {took:.1f} s")
        t.check(t.wait(lambda: p.ask("nas.bok").addrs, 12, "the name is known a little later"), "the list arrives")
    else:
        t.check(took < 2.3, f"the lookup gets the address in the second round after {took:.1f} s")
    t.note(answer="address" if a.addrs else a.code, seconds=round(took, 1))


@test(secs=14, cost=0, library=True)
def after_a_sleep(t):
    """The phone sleeps for 10 minutes in the middle of the first round: after that the lighthouse is asked at once"""
    net = Net(t, "A", library="A")
    net.certify(net.lab.A, "phone.bok", ["10.20.30.1/24"])
    net.lab.A.offset = 0
    supported(t, net.lab.A.launch())
    b = Beacon(net, 10, hosts())
    b.silent = True
    p = Phone(t, net, [b]).start()
    time.sleep(max(0, p.started + 1.5 - time.time()))
    p.node.set_clock(600, 600)
    b.peer.offset, b.silent = 600, False
    begun = time.monotonic()
    while time.monotonic() < begun + 5 and "nas.bok" not in p.known():
        p.ask("nas.bok")
        time.sleep(0.3)
    took = time.monotonic() - begun
    t.note(seconds=round(took, 1))
    t.check("nas.bok" in p.known(), f"the list arrives within 5 seconds after waking up, and not only after the next pause: {took:.1f} s")


@test(secs=50, library=True)
def new_host(t):
    """Rounds are 30 seconds apart. An unknown name begins one and waits for it, at most 2 seconds, a known one does not"""
    p = prepare(t, hosts()).start()
    b = p.beacons[0]
    p.arrives(KNOWN)
    first = len(b.requests)
    # Nothing is looked up: no request, and no timer that would send one.
    time.sleep(12)
    t.equal(len(b.requests), first, "requests while nothing is looked up")
    b.serve(*hosts(), make("new.bok", 77))
    while time.time() < p.started + 28:
        a = p.ask("new.bok")
        if not t.check(a and a.code == NXDOMAIN and p.took < 0.5, f"new.bok before the 30 seconds are over: {a and a.code} after {p.took:.1f} s"):
            break
        p.ask("nas.bok")
        time.sleep(1)
    t.equal(len(b.requests), first, "requests in the first 28 seconds")
    time.sleep(max(0, p.started + 31 - time.time()))
    for name in ("nas.bok", "bok", "x.y.bok", "nas", "www.example.com", reverse("10.20.30.5"), reverse("10.20.30.99")):
        p.ask(name)
        t.check(p.took < 0.5, f"{name}: no wait")
    p.host.call("bok_rebind")
    time.sleep(0.3)
    t.equal(len(b.requests), first, "names that cannot be new, and bok_rebind, begin no round within the hour")
    b.delay = 0.3
    a = p.ask("new.bok")
    t.check(a and a.addrs == ["10.20.30.77"] and 0.3 < p.took < 2.5, f"the lookup that begins the round gets the address: {a and a.addrs} after {p.took:.1f} s")
    t.equal(p.host.status()["names"]["changed"], 2, "number of new lists")
    p.stop()
    # A lighthouse that has answered before and is silent now. All lookups together wait 2 seconds.
    b.delay = 0
    p.start()
    p.arrives(KNOWN + 1)
    b.old = True
    time.sleep(max(0, p.started + 31 - time.time()))
    begun = time.monotonic()
    waits = [Background(lambda i=i: p.ask(f"q{i}.bok", seconds=5)) for i in range(5)]
    outside = p.ask("nas")
    t.check(outside and p.app.names()[-1:] == ["nas"], "a name without a dot goes to the app at the same time")
    codes = [w.join().code for w in waits] + [p.ask("x.bok").code for _ in range(5)]
    took = time.monotonic() - begun
    t.check(codes == [NXDOMAIN] * 10 and 1.5 < took < 2.7, f"five lookups at once and five repetitions: {took:.1f} s, {codes}")
    t.check(p.ask("nas.bok").addrs == ["10.20.30.5"], "known names are answered")


@test(secs=12, library=True)
def waiting_queries(t):
    """Lookups directly after the start wait for the first list, at most 32 of them and at most 2 seconds after the beginning of the round"""
    p = prepare(t)
    b = p.beacons[0]
    # One certificate fits into the reply to the shortest first request of 300 bytes. With two of them, a short request needs a
    # second one, and with a late tunnel the list then comes after the 2 seconds.
    b.data = pack_list([make("n.bok", 100)])
    t.need(len(b.data) <= 300 - names.HEAD, "precondition: a list of one part")

    def attempt(delay):
        """Starts the phone and sends 40 queries at once. Returns the times of the last query and of the list, seconds since the
        start, and the answers with their times."""
        b.delay = delay
        b.requests.clear()
        # The phone refuses every packet from the second of its start, so a start at the end of one brings the tunnel sooner.
        time.sleep((0.85 - time.time()) % 1)
        p.start()
        s = p.udp()
        for i in range(40):
            p.send(query("n.bok", number=i), s=s)
        sent, got = time.time() - p.started, []
        while raw := p.receive(2.5, s):
            got.append((time.time() - p.started, parse(raw)))
        s.close()
        p.stop()
        t.equal(sorted(m.number for _, m in got), list(range(40)), "each query has one answer")
        return sent, b.requests[0][0] - p.started + delay if b.requests else 99, got
    for turn in range(1, 6):
        sent, arrives, got = attempt(0.5)
        if sent < arrives - 0.2 and arrives < 1.7:
            break
        # On a busy computer the queries or the tunnel can be too late. Then this start says nothing.
    t.need(sent < arrives - 0.2 and arrives < 1.7, f"precondition: the queries are sent {sent:.1f} s and the list {arrives:.1f} s after the start, in one of 5 starts")
    failed, found = [at for at, m in got if m.code == SERVFAIL], [at for at, m in got if m.addrs == ["10.20.30.100"]]
    t.note(starts=turn, list=round(arrives, 2), refused=round(max(failed, default=0), 2), found=round(max(found, default=0), 2))
    t.equal((len(failed), len(found)), (8, 32), "8 queries for which there was no place, and 32 that get the address")
    t.check(max(failed, default=99) < arrives, "the 8 do not wait")
    t.check(min(found, default=0) > arrives - 0.05 and max(found, default=99) < arrives + 0.5, "the others get their answer when the list arrives")
    # A list that comes too late: nobody waits longer than 2 seconds.
    _, arrives, got = attempt(2.6)
    failed = sorted(at for at, m in got if m.code == SERVFAIL)
    t.note(late_list=round(arrives, 2), given_up=round(max(failed, default=0), 2))
    t.equal(len(failed), 40, "queries without an answer in time")
    t.check(failed and failed[7] < 1.5 < failed[8] and failed[-1] < 2.4, f"8 at once, the others after 2 seconds: {failed and [round(failed[i], 1) for i in (0, 7, 8, -1)]}")


@test(secs=14, library=True)
def without_lighthouse(t):
    """No lighthouse can be reached: names from the stored text, SERVFAIL without one, and no change of the stored text"""
    p = prepare(t, lighthouses=2, bok_names={"hosts": FIXED})
    for b in p.beacons:
        b.silent = True
    first, second = p.beacons
    text = stored_text([(first.vpn, pack_list(hosts())), ("10.20.30.99", pack_list([make("gone.bok", 60)])), (second.vpn, b"")])
    p.start(text)
    t.check(p.ask("nas.bok").addrs == ["10.20.30.5"] and p.took < 0.5, "a stored name at once")
    a = p.ask("unknown.bok")
    judge_own(t, "an unknown name with a stored list", p.asked, a, NXDOMAIN, [], "bok")
    t.check(p.took < 2.5, f"after {p.took:.1f} s")
    judge_own(t, "a host that only an unknown lighthouse knew", query("gone.bok"), p.ask("", raw=query("gone.bok")), NXDOMAIN, [], "bok")
    t.check(p.result()["stored"] == stored_text([(first.vpn, pack_list(hosts())), (second.vpn, b"")]), "lists of other addresses are not returned")
    p.stop()
    # An empty list is a list, a damaged text is none.
    p.start(stored_text([(second.vpn, b"")]))
    t.equal(p.ask("unknown.bok").code, NXDOMAIN, "with an empty list")
    p.stop()
    for stored in (text[:-2], "nonsense"):
        since = len(p.node.log())
        p.start(stored)
        t.check(len(p.node.grep("The stored names cannot be used", since)) == 1, "a damaged text is logged")
        t.equal((p.ask("unknown.bok").code, p.ask("printer.bok").addrs), (SERVFAIL, ["192.0.2.10"]), "and the node starts without a list")
        p.stop()
    t.equal(p.app.names(), [], "names that the app has seen")


@test(secs=52, library=True)
def largest_fetch(t):
    """A list of exactly 128 KiB arrives with a delay of 250 ms for each part, one of 128 KiB and a byte does not"""
    group = ["x" * 60 + f"{i:03}" for i in range(58)]
    certs = [make(f"node{i}.bok", 20 + i, groups=group) for i in range(30)]
    p = prepare(t)
    b = p.beacons[0]
    b.data = pack_list(certs)
    b.data += bytes_of(MAX_LIST - len(b.data))
    t.need(len(names.parse_list(b.data)[0]) == 30 and len(b.data) == MAX_LIST, "precondition: the largest list")
    b.delay = 0.25
    p.start()
    p.arrives(30, 60)
    t.note(seconds=round(time.time() - p.started, 1), requests=len(b.requests))
    count = len(p.inputs())
    t.check(125 <= count <= 239, f"number of requests: {count}")
    t.check(p.result()["stored"] == stored_text([(b.vpn, b.data)]), "the list is unchanged")
    lines = p.node.grep("Certificates in the list of names cannot be read")
    t.check(len(lines) == 1 and "level=WARN" in lines[0] and "count=" in lines[0] and f"lighthouse={b.vpn}" in lines[0], f"log line about unusable entries: {lines}")
    t.equal(p.ask("node7.bok").addrs, ["10.20.30.27"], "a name from it")


# --- calls, reloads, end ---

@test(secs=20, library=True)
def calls(t):
    """bok_names without arguments, and names in bok_status, in every state of the table in section 15.11"""
    p = prepare(t, hosts(), trace=True, bok_names={"hosts": FIXED})
    host, none = p.host, {"code": "no_names", "error": "no node with names"}

    def ask():
        r = host.json("bok_names", None, None, None)
        t.check(r == none or len(r["zones"]) == 1, f"exactly one zone: {r.get('zones')}")
        return r
    t.equal((ask(), host.status()["names"]), (none, None), "before any start")
    host.delay({"bind family 2": 1.5})
    call, fds = p.begin()
    time.sleep(0.5)
    t.equal((host.status()["state"], ask()), ("starting", none), "while the node starts")
    t.equal(call.get(10), None, "bok_start_names")
    host.delay({})
    p.arrives(KNOWN + 2)
    r = ask()
    fingerprint = host.check(*p.node.arguments())["certificate"]["fingerprint"]
    t.equal((r["node"], fingerprint, r["zones"]), (p.node.cert.fingerprint.hex(), fingerprint, ["bok"]), "node and zone")
    by = {tuple(e["names"]) or e["certificate"]: e["connected"] for e in r["hosts"]}
    t.equal((by[("lighthouse10.bok",)], by[("nas.bok",)], by["desk.lab"], by[("printer.bok",)]), (True, False, False, None), "connected")
    t.equal(sorted(set(r["hosts"][-1]) - {"groups", "groups_cut"}), ["addrs", "certificate", "connected", "expires", "fingerprint", "names", "problem"], "fields of an entry")
    t.equal([{"names": e["names"], "addrs": e["addrs"]} for e in r["hosts"] if e["certificate"] is None], host.check(*p.node.arguments())["names"]["hosts"], "fixed names as in bok_check")
    # Stopping: closing the device takes a while.
    host.delay({f"close {fds[0]}": 1.5})
    stop = host.begin_call("bok_stop")
    time.sleep(0.5)
    s = host.status()
    during = ask()
    t.equal((s["state"], during.get("node"), len(during.get("hosts", []))), ("stopping", fingerprint, len(r["hosts"])), "while the node stops")
    host.delay({})
    stop.get(15)
    after = ask()
    t.equal((after["node"], after["stored"] == r["stored"], {e["connected"] for e in after["hosts"]}, len(after["hosts"])), (fingerprint, True, {None}, len(r["hosts"])), "after the end")
    t.equal([x["state"] for x in after["lighthouses"]], ["current"], "the last state of the lighthouse stays")
    t.check(host.json("bok_names", *[p.node.arguments()[i] for i in (0, 2)], after["stored"])["hosts"] == after["hosts"], "the stored text as an argument gives the same hosts")
    # A start that fails, and one with bok_start.
    call, _ = p.begin(keys="nonsense")
    t.check(call.get() is not None, "a start that fails")
    t.equal(ask(), none, "after a failed start")
    p.start()
    p.stop()
    t.check("node" in ask(), "after another run")
    call, _ = p.begin(function="bok_start", app=False)
    t.equal(call.get(), None, "bok_start")
    before = len(p.beacons[0].requests)
    t.equal((ask(), host.status()["names"]), (none, None), "a node that was started with bok_start")
    time.sleep(1.5)
    t.equal(len(p.beacons[0].requests), before, "it fetches nothing")
    host.call("bok_stop")
    t.equal(ask(), none, "after its end")


@test(secs=14, library=True)
def without_socket(t):
    """names_fd -1: the list arrives and is shown, and no packet is examined"""
    p = prepare(t, hosts()).start(app=False)
    b = p.beacons[0]
    p.arrives(KNOWN)
    t.equal((p.states(), p.host.status()["names"]), (["current"], {"hosts": KNOWN, "changed": 1}), "state")
    me = "10.20.30.1"
    for what, raw in (("a query", udp_packet(me, 5000, b.vpn, 53, query("nas.bok"))), ("UDP to port 853", udp_packet(me, 5000, b.vpn, 853, b"x")), ("TCP to port 53", lookup.tcp_packet(me, 5000, b.vpn, 53)),
                      ("TCP to port 853", lookup.tcp_packet(me, 5000, b.vpn, 853)), ("a fragment", lookup.ip_packet(me, b.vpn, 17, bytes(16), 5, 1))):
        since = time.time()
        t.check(reaches(p, b, raw), f"{what} passes through the tunnel")
        t.equal(p.tap.to_phone(since), [], f"{what}: nobody answers")
    s = p.udp()
    s.bind(("", 40404))
    b.peer.send(b.peer.of(me), wire.MESSAGE, udp_packet(b.vpn, 53, me, 40404, b"an answer"))
    t.equal(p.receive(1, s), b"an answer", "a datagram from port 53 arrives")
    p.stop()
    # Switched off at the start. A reload switches it on, but lookups need a new start.
    p.node.config["bok_names"] = {"enabled": False}
    before = len(b.requests)
    p.start()
    off = p.host.json("bok_names", None, None, None)
    t.equal(off, {"node": p.node.cert.fingerprint.hex(), "zones": ["bok"], "hosts": [], "lighthouses": [], "stored": None}, "bok_names while it is switched off")
    t.need(t.wait(lambda: (x := b.peer.of(me)) and b.peer.alive(x, 0.5), 8, "tunnel"), "tunnel")  # not that of the former run
    t.check(reaches(p, b, udp_packet(me, 5000, b.vpn, 53, query("nas.bok"))) and p.host.status()["restart_required"] is False, "a query passes through the tunnel")
    t.equal(len(b.requests), before, "no request")
    p.node.config["bok_names"] = {}
    p.reload()
    p.arrives(KNOWN)
    t.equal(p.host.status()["restart_required"], True, "restart_required after it was switched on")
    t.check(reaches(p, b, udp_packet(me, 5000, b.vpn, 53, query("nas.bok"))), "a query still passes through the tunnel")
    p.stop()
    p.start()
    p.arrives(KNOWN)
    t.equal(p.ask("nas.bok").addrs, ["10.20.30.5"], "after a new start it is answered")


@test(secs=16, library=True)
def reloads(t):
    """Reloads that change the zone, fixed names, enabled, lighthouses, CAs, the block list and the certificate, and restart_required"""
    other = Authority("second-net", start=int(time.time()) - 86400)
    p = prepare(t, [*hosts(), make("second.bok", 50, (-0.5, 100), ca=other)], lighthouses=2, bok_names={"hosts": FIXED})
    one, two = p.beacons
    two.serve(make("only-two.bok", 51))
    ca = p.node.pki["ca"]
    p.node.pki["ca"] = ca + other.cert.pem
    p.start()
    p.arrives(KNOWN + 2 + 1 + 2)
    requests = len(one.requests)

    def change(what, restart, section=None, **config):
        if section is not None:
            p.node.config["bok_names"] = section
        p.node.config.update(config)
        p.reload()
        t.equal(p.host.status()["restart_required"], restart, f"{what}: restart_required")

    def code(name):
        a = p.ask(name)
        return a and (a.addrs or a.code)
    p.reload()
    t.equal(p.host.status()["restart_required"], False, "nothing changed")
    change("another fixed name", False, {"hosts": {"printer": "192.0.2.11", "camera": "10.20.30.91"}})
    t.equal((code("printer.bok"), code("camera.bok"), code("a.b.bok")), (["192.0.2.11"], ["10.20.30.91"], NXDOMAIN), "fixed names apply at once")
    change("another zone", True, {"zone": "lab"})
    # The device still has the old search domain, so names in the old zone must not go outside.
    seen = len(p.app.names())
    t.equal((code("nas.bok"), code("x.bok"), code("bok"), code("NAS.Bok"), p.result()["zones"]), (SERVFAIL, SERVFAIL, SERVFAIL, SERVFAIL, ["lab"]), "the zone of the start stays closed")
    t.equal(p.app.names()[seen:], [], "names of the old zone that the app has seen")
    change("the former zone", False, {"hosts": FIXED})
    t.equal((code("nas.bok"), code("x.lab"), code("bok")), (["10.20.30.5"], ["203.0.113.80"], NOERROR), "back again")
    r = p.host.call("bok_reload", json.dumps(put(p.node.config, "bok_names", {"zone": "local"})), *p.node.arguments()[1:])
    t.check(r and re.fullmatch(r"config:\d+: bok_names\.zone: reserved", r), f"an invalid section is refused: {r!r}")
    t.equal((code("nas.bok"), p.result()["zones"]), (["10.20.30.5"], ["bok"]), "and changes nothing")
    # Switched off: no request, the lists stay in memory, and the zone stays closed as well.
    change("switched off", True, {"enabled": False})
    seen = len(p.app.names())
    t.equal([code(n) for n in ("nas.bok", "x.bok", "printer.bok", reverse("10.20.30.5"), reverse("10.20.30.77"))], [SERVFAIL] * 5, "names of the zone and reverse names of the VPN get SERVFAIL")
    t.equal((code("www.example.com"), p.app.names()[seen:]), (["203.0.113.80"], ["www.example.com"]), "other names go to the app, those of the zone do not")
    t.equal(len(one.requests), requests, "no request so far")
    since = len(p.app.names())
    one.old = True
    change("switched on", False, {"hosts": FIXED})
    t.equal((code("nas.bok"), len(p.app.names()) - since), (["10.20.30.5"], 0), "the lists are still there")
    t.check(t.wait(lambda: len(one.requests) > requests, 2, "a round"), "a round begins")
    one.old = False
    # CAs and block list.
    t.equal(code("second.bok"), ["10.20.30.50"], "precondition: a host of the second CA")
    p.node.pki["ca"] = ca
    change("a CA removed", False)
    t.equal(code("second.bok"), NXDOMAIN, "its hosts disappear")
    nas = next(c for c in names.parse_list(one.data)[0] if c.name == "nas.bok")
    change("a longer block list", False, pki={"blocklist": [nas.fingerprint.hex()]})
    t.equal((code("nas.bok"), code("web.bok")), (NXDOMAIN, ["10.20.30.9"]), "a blocked host disappears")
    # A lighthouse is removed: its list is dropped. The first one is the server.
    change("the second lighthouse removed", False, lighthouse={"hosts": [one.vpn], "interval": 5})
    t.equal((code("only-two.bok"), [x["addr"] for x in p.result()["lighthouses"]], code("web.bok")), (NXDOMAIN, [one.vpn], ["10.20.30.9"]), "only the first list counts")
    change("the first one removed", True, lighthouse={"hosts": [two.vpn], "interval": 5})
    change("both again", False, lighthouse={"hosts": [one.vpn, two.vpn], "interval": 5})
    change("another search domain has no effect without the section dns", False)
    # A renewed certificate for the same key.
    public, now = p.node.cert.public, int(time.time())
    new = CA.issue("phone.bok", public, now - 100, now + 86400, ["10.20.30.1/24"])
    p.node.pki["cert"] = new.pem
    p.reload()
    t.equal((p.result()["node"], p.host.check(*p.node.arguments())["certificate"]["fingerprint"]), (new.fingerprint.hex(),) * 2, "node after a renewal")
    t.equal([x.ports for b in p.beacons for x in b.packets()], [], "packets that reached a lighthouse")
    p.stop()
    p.node.config["bok_names"] = {"zone": "lab"}
    p.start()
    t.wait(lambda: "web.lab" in p.known(), 5, "the names with the new zone")
    t.equal((code("web.lab"), code("desk.lab"), code("x.lab"), code("nas.bok")), (["10.20.30.9"], ["10.20.30.20"], NXDOMAIN, ["203.0.113.80"]), "after a new start the new zone applies, and the old one is foreign")


@test(secs=12, library=True)
def reloads_of_dns(t):
    """The section dns in a reload: servers, match_domains and the filter for forged answers stay those of the start, and restart_required is true"""
    p = prepare(t, hosts(), lighthouses=2)
    one, two = p.beacons
    me, section = "10.20.30.1", {"enabled": True, "nameservers": [two.vpn], "search_domains": ["example.com"]}

    def answer(vpn):
        """Every lighthouse has a DNS server here, also the one that nobody should ask."""
        def reply(_, raw):
            x = parse_packet(raw)
            if x.protocol != 17 or x.ports[1] != 53:
                return []
            return [udp_packet(vpn, 53, x.src, x.ports[0], message(int.from_bytes(x.data[:2], "big"), 0x8580, [question(parse(x.data).questions[0][0])], [record(b"\xc0\x0c", A, 7, bytes([198, 51, 100, int(vpn[9:])]))]))]
        return reply
    for b in (one, two):
        b.peer.packet = answer(b.vpn)
    outside, by_two = ["203.0.113.80"], ["198.51.100.11"]

    def begin(server, dns):
        p.server = server.vpn
        p.node.config["dns"] = dns
        p.start()
        p.arrives(KNOWN + 1)
        t.need(t.wait(lambda: all(b.peer.of(me) for b in p.beacons), 5, "tunnels"), "tunnels to both lighthouses")
        t.equal(p.host.status()["restart_required"], False, "restart_required after the start")

    def change(what, dns, restart=True):
        p.node.config["dns"] = dns
        p.reload()
        t.equal(p.host.status()["restart_required"], restart, f"{what}: restart_required")

    seen = {one: 0, two: 0}

    def queries(b):
        """Names in queries that reached a lighthouse since the last call."""
        found = [parse(x.data).questions[0][0] for x in b.packets() if x.protocol == 17 and x.ports[1] == 53]
        seen[b], new = len(found), found[seen[b]:]
        return new

    def asked(name):
        a = p.ask(name, seconds=1)
        return a and a.addrs
    # Added: the server of the start is a lighthouse that is no DNS server of the new section.
    begin(one, None)
    for what, dns in (("with match_domains empty", {**section, "match_domains": []}), ("with the default of match_domains", section)):
        change(f"a section dns added, {what}", dns)
        t.equal([asked(n) for n in ("www.example.com", "www.example.net", "nas")], [outside] * 3, f"{what}: foreign names still go to the app")
        t.equal((queries(one), queries(two)), ([], []), f"{what}: queries that went through the tunnel")
        t.equal(asked("nas.bok"), ["10.20.30.5"], f"{what}: known names")
    s = p.udp()
    s.bind(("", 40404))
    one.peer.send(one.peer.of(me), wire.MESSAGE, udp_packet(one.vpn, 53, me, 40404, b"forged"))
    t.equal(p.receive(0.5, s), None, "a datagram from port 53 of the lighthouse still does not reach the phone")
    s.close()
    rejected(t, p, "TCP to port 53 after the reload", lookup.tcp_packet(me, 5000, one.vpn, 53))
    change("the section removed again", None, False)
    change("the section once more", {**section, "match_domains": []})
    p.stop()
    # After a new start it applies.
    begin(two, {**section, "match_domains": []})
    t.equal([asked(n) for n in ("www.example.com", "nas")], [by_two] * 2, "after a new start the server of the section is asked")
    t.equal((queries(one), queries(two)), ([], ["www.example.com", "nas"]), "queries that went through the tunnel then")
    # Only match_domains differs.
    change("only match_domains", {**section, "match_domains": ["example.com"]})
    t.equal([asked(n) for n in ("www.example.net", "www.example.com")], [by_two] * 2, "the former match_domains still count")
    change("match_domains as before", {**section, "match_domains": []}, False)
    # Another zone, and names switched off: names in the zone of the start stay closed, also below its search domain, and so do
    # addresses of the VPN. The search domain itself does not.
    for what, names_, closed in (("another zone", {"zone": "lab"}, ("nas.bok", "nas.bok.example.com", "x.BOK.Example.com")),
                                 ("switched off", {"enabled": False}, ("nas.bok", "nas.bok.example.com", reverse("10.20.30.5"), reverse("10.20.30.77")))):
        p.node.config["bok_names"] = names_
        change(what, {**section, "match_domains": []})
        queries(two)
        count = len(p.app.names())
        t.equal([(a := p.ask(n, seconds=1)) and a.code for n in closed], [SERVFAIL] * len(closed), f"{what}: {closed}")
        t.equal((queries(two), p.app.names()[count:]), ([], []), f"{what}: none of them has left the phone")
        t.equal([asked(n) for n in ("www.example.com", "bok.example.net")], [by_two] * 2, f"{what}: other names, also below the search domain, are foreign")
    p.node.config["bok_names"] = {}
    # Removed: the device still sends all queries to that server.
    count = len(p.app.names())
    change("the section removed", None)
    t.equal((asked("www.example.org"), p.app.names()[count:]), (by_two, []), "foreign names still go to the server of the start")
    p.stop()


@test(secs=16, library=True)
def two_addresses(t):
    """One lighthouse with an IPv4 and an IPv6 address in lighthouse.hosts and a list of several parts: both attempts succeed"""
    net = Net(t, "A", library="A")
    supported(t, net.lab.A.launch())
    net.certify(net.lab.A, "phone.bok", BOTH)
    b = Beacon(net, 10, [make(f"node{i}.bok", 20 + i) for i in range(60)], networks=["10.20.30.10/24", "2001:db8:30::10/64"])
    b.delay = 0.4  # one transfer takes longer than the repetitions of the other one
    p = Phone(t, net, [b])
    six = "2001:db8:30::10"
    p.node.config["static_host_map"][six] = p.node.config["static_host_map"][b.vpn]
    for order in ([b.vpn, six], [six, b.vpn]):
        p.node.config["lighthouse"]["hosts"] = order
        p.server = order[0]
        b.requests.clear()
        p.start()
        t.wait(lambda: "asking" not in p.states(), 12, "both attempts have ended", 0.1)
        r = p.result()["lighthouses"]
        t.equal([(x["addr"], x["state"], x["certificates"]) for x in r], [(a, "current", 61) for a in order], f"states with the order {order}")
        t.need(len(b.data) > 9000, "precondition: a list of many parts")
        t.equal(p.ask("node7.bok").addrs, ["10.20.30.27"], "a name")
        p.stop()


@test(secs=75, cost=0, library=True)
def always_new(t):
    """A lighthouse whose list of 24 KiB is new in every round: the next round comes after 60 seconds instead of 30"""
    p = prepare(t)
    b, group = p.beacons[0], ["x" * 60 + f"{i:03}" for i in range(58)]
    big, count = [make(f"node{i}.bok", 20 + i, groups=group) for i in range(6)], 0

    def renew():
        nonlocal count
        count += 1
        b.serve(*big, make(f"new{count}.bok", 100 + count))
    renew()
    t.need(16384 < len(b.data) < 32768 - 2000, f"precondition: a list of {len(b.data)} bytes")
    p.start()
    p.arrives(8)
    first = b.requests[0][0]
    renew()
    seen = len(p.inputs())
    while time.time() < first + 57:
        p.ask("unknown.bok")
        time.sleep(1)
    early = [round(at - first) for at, _ in p.inputs()[seen:]]
    t.equal(early, [], "seconds at which requests came before 57 seconds were over")
    while time.time() < first + 66 and "new2.bok" not in p.known():
        p.ask("unknown.bok")
        time.sleep(0.5)
    t.check("new2.bok" in p.known(), "the next round comes after 60 seconds")


@test(secs=75, cost=0, library=True)
def useless_lists(t):
    """A lighthouse that sends 24 KiB in every round and then a list that cannot be used: the pause is 60 seconds as well"""
    p = prepare(t)
    b = p.beacons[0]
    b.data = pack_list([b.cert, *(make(f"node{i}.bok", 20 + i, groups=["x" * 60 + f"{j:03}" for j in range(58)]) for i in range(6))])

    def damaged(raw, out):
        """The last part has another byte, so the hash is wrong."""
        m = parse_message(out)
        return [out[:-1] + bytes([out[-1] ^ 1])] if m.offset + len(m.part) == len(b.data) else [out]
    b.change = damaged
    p.start()
    t.wait(lambda: p.states() == ["failed"], 5, "the first transfer has failed")
    first, seen = b.requests[0][0], len(p.inputs())
    t.need(seen > 16, "precondition: more than 16 KiB were received")
    while time.time() < first + 57:
        p.ask("unknown.bok")
        time.sleep(1)
    t.equal([round(at - first) for at, _ in p.inputs()[seen:]], [], "seconds at which requests came before 57 seconds were over")
    while time.time() < first + 66 and len(p.inputs()) == seen:
        p.ask("unknown.bok")
        time.sleep(0.5)
    t.check(len(p.inputs()) > seen, "the next round comes after 60 seconds")


@test(secs=24, library=True)
def descriptors(t):
    """names_fd: every row of the table in section 15.12, closed exactly once, and the order of the checks"""
    p = prepare(t, hosts(), trace=True)
    host, n = p.host, p.node
    bad, wrong = "names descriptor: bad file descriptor", "names descriptor: not a socket for packets"

    def high(fd):
        return host.do("lift", fd)

    def refused(what, error, make_fd, tun=None, log=False, **change):
        since, fd = time.time(), make_fd()
        device = n.tun() if tun is None else tun
        call, _ = p.begin(fds=(device, fd), log=log, **change)
        got = call.get()
        if got is None:
            host.call("bok_stop")
        t.check(got and re.fullmatch(f"(?s){error}", got), f"{what}: expected {error!r}, got {got!r}")
        if fd >= 0 and error != bad:
            closed_once(n, fd, since, f"{what}, names")
        if tun is None:
            closed_once(n, device, since, f"{what}, device")
    for number in (-2, -100, 999, 2**31 - 1):
        refused(f"number {number}", bad, lambda number=number: number)
    r, w = host.do("pipe")
    a, b = host.do("socketpair")
    t.write("file", "x")
    udp = host.do("app_socket", p.app.path)
    p.app.listener.accept()[0].close()
    host.do("close", udp)
    for what, make_fd in (("a file", lambda: high(host.do("open", t.path("file"), os.O_RDWR))), ("a pipe", lambda: high(r)), ("a socket for a stream", lambda: high(a)), ("/dev/null", lambda: high(host.do("open", "/dev/null", os.O_RDWR)))):
        refused(what, wrong, make_fd)

    def pair():
        return p.app.connect(host)
    # The order: state, device, log, names, configuration.
    refused("a wrong configuration", r"config:\d+: bok\.x: unknown option", pair, config=json.dumps(put(p.node.config, "bok.x", 1)))
    refused("a wrong section", r"config:\d+: bok_names\.zone: reserved", pair, config=json.dumps(put(p.node.config, "bok_names.zone", "local")))
    refused("wrong keys", "keys: .+", pair, keys="nonsense")
    refused("a firewall that Nebula refuses", ".+", pair, config=json.dumps(put(p.node.config, "firewall.inbound", [{"port": "x"}])))
    refused("no device", "tun descriptor: bad file descriptor", pair, tun=999)
    refused("no device and a wrong socket", "tun descriptor: bad file descriptor", lambda: high(host.do("open", "/dev/null", os.O_RDWR)), tun=999)
    refused("a wrong socket and a wrong configuration", wrong, lambda: high(host.do("open", "/dev/null", os.O_RDWR)), config="a: [")
    # Running: a second start closes only its own ones. The descriptor is non-blocking and close-on-exec.
    since = time.time()
    p.start()
    p.arrives(KNOWN)
    t.equal(host.do("blocking", p.fds[1]), False, "the library makes it non-blocking")
    device = high(host.do("open", "/dev/null", os.O_RDWR))
    again = time.time()
    refused("a node is running", "a node is already running", pair, tun=device)
    closed_once(n, device, again, "a node is running, device")
    t.check(p.ask("nas.bok").addrs == ["10.20.30.5"], "the running node was not affected")
    p.stop()
    closed_once(n, p.fds[1], since, "a normal stop, names")
    closed_once(n, p.fds[0], since, "a normal stop, device")
    # The device disappears, and the app has closed its end before.
    since = time.time()
    p.start()
    p.arrives(KNOWN)
    p.app.close()
    waiting = host.begin_call("bok_wait")
    p.lab.ip("A", ["link del tun0"])
    t.check(waiting.get(10), "the node ends by itself")
    closed_once(n, p.fds[1], since, "end by itself, names")
    host.do("close", b)
    host.do("close", w)


@test(secs=40, cost=2, library=True)
def stopping(t):
    """Stops during a round, a waiting lookup, open queries and with a full socket, and 15 more starts that leave nothing behind"""
    p = prepare(t, hosts(), lighthouses=3)
    seen, slowest = [], 0
    states = [("ordinary", None), ("round", lambda: [setattr(b, "delay", 0.5) for b in p.beacons]), ("waiting", lambda: [setattr(b, "old", True) for b in p.beacons]),
              ("open queries", lambda: setattr(p.app, "policy", lambda raw: "nothing")), ("full socket", lambda: setattr(p.app, "reading", False))]
    for i in range(20):
        what, setup = states[i % len(states)]
        for b in p.beacons:
            b.delay, b.old = 0, False
        p.app.policy, p.app.reading = App.normal, True
        if setup:
            setup()
        p.start()
        s = p.udp()
        if what in ("ordinary", "open queries", "full socket"):
            p.arrives(KNOWN + 2)
        for j in range(600 if what == "full socket" else 40):
            p.send(query(f"x{j}.example.com" if what in ("open queries", "full socket") else f"x{j}.bok", number=j, size=1400), s=s)
        time.sleep(0.2)
        took = p.stop()
        slowest = max(slowest, took)
        t.check(took < 2, f"stop {i + 1}, {what}: {took:.1f} s")
        t.equal([host_fd for host_fd in p.fds if p.host.do("valid", host_fd)], [], f"stop {i + 1}, {what}: open descriptors")
        s.close()
        seen.append(p.host.do("resources"))
    first, last = seen[4], seen[-1]
    t.note(slowest_stop=round(slowest, 2), fifth=first, last=last)
    t.equal(last["descriptors"], first["descriptors"], "open descriptors after 5 and after 20 runs")
    t.check(last["threads"] <= first["threads"] + 4, f"threads: {first['threads']} and {last['threads']}")
    t.check(last["memory"] < first["memory"] + 15, f"memory: {first['memory']:.0f} and {last['memory']:.0f} MiB")
    p.app.policy, p.app.reading = App.normal, True
    for b in p.beacons:
        b.delay, b.old = 0, False
    p.start()
    p.arrives(KNOWN + 2)
    t.equal((p.ask("nas.bok").addrs, p.ask("www.example.com").addrs), (["10.20.30.5"], ["203.0.113.80"]), "the last node works")


@test(secs=16, cost=3, library=True)
def flood(t):
    """10000 lookups in a second, foreign and unknown: every one gets an answer, memory is bounded, known names work"""
    p = prepare(t, hosts()).start()
    p.arrives(KNOWN)
    p.lab.ip("A", ["link set tun0 txqueuelen 20000"])
    before = p.host.do("resources")["memory"]

    def dropped():
        return int(p.node.sh("cat /sys/class/net/tun0/statistics/tx_dropped").strip() or 0)
    for what, name, code in (("foreign", "example.com", None), ("unknown", "bok", NXDOMAIN)):
        lost, s, got, known = dropped(), p.udp(), {}, []

        def collect():
            while raw := p.receive(3, s):
                m = parse(raw)
                got[m.number] = got.get(m.number, 0) + 1
                if code is not None and m.code != code:
                    got[-1] = m.code
        reader = Background(collect)
        begun = time.monotonic()
        for i in range(10000):
            p.send(query(f"n{i}.{name}", number=i), s=s)
            if i % 100 == 99:
                time.sleep(max(0, begun + i / 10000 - time.monotonic()))
            if i % 2500 == 1000:
                known.append(Background(lambda: p.ask("nas.bok", seconds=5)))
        sent = time.monotonic() - begun
        reader.join()
        lost = dropped() - lost
        t.note(**{f"{what}_seconds": round(sent, 1), f"{what}_lost_by_the_kernel": lost})
        t.equal(got.get(-1), None, f"{what}: another code")
        t.check(len([k for k in got if k >= 0]) >= 10000 - lost and set(got.values()) == {1}, f"{what}: {len(got)} of 10000 lookups have an answer, {lost} were lost by the kernel")
        t.check(all((a := k.join()) and a.addrs == ["10.20.30.5"] for k in known), f"{what}: a known name in between")
    after = p.host.do("resources")["memory"]
    t.note(memory_before=round(before), memory_after=round(after))
    t.check(after - before < 40, f"memory grew by {after - before:.0f} MiB")
    t.equal(p.host.status()["state"], "running", "the node runs")


# --- everything together ---

RESOLVE = """import socket, sys, json
def ask(f, *a):
    try: return f(*a)
    except OSError as e: return type(e).__name__
print(json.dumps([sorted({x[4][0] for x in r}) if isinstance(r := ask(socket.getaddrinfo, n, 80), list) else r for n in sys.argv[2:]] + [ask(socket.gethostbyaddr, sys.argv[1])]))"""


@test(secs=14, library=True)
def resolver(t):
    """getaddrinfo of the system on the phone: known, unknown and foreign names, names without a dot with the zone as search domain, reverse lookup"""
    p = prepare(t, hosts(), networks=BOTH).start()
    p.arrives(KNOWN)
    from lab import sh
    sh(f"mount -t tmpfs tmpfs /etc && echo 'hosts: dns' >/etc/nsswitch.conf && printf 'nameserver {p.server}\\nsearch bok\\n' >/etc/resolv.conf")

    def answer(raw):
        """The network below knows two names."""
        m = parse(raw)
        name, kind, _ = m.questions[0]
        head = raw[12:m.after_question]
        if name not in ("printer", "www.example.com"):
            return message(m.number, 0x8183, [head])
        return message(m.number, 0x8180, [head], [record(b"\xc0\x0c", A, 5, bytes([203, 0, 113, 80]))] if kind == A else [])
    p.app.policy = answer
    r = p.node.sh(f"{sys.executable} -c '{RESOLVE}' 10.20.30.5 nas.bok six.bok nas web printer www.example.com unknown.bok unknown twice twice.bok")
    fails = "gaierror"
    want = [["10.20.30.5"], ["10.20.30.23", "2001:db8:30::23"], ["10.20.30.5"], ["10.20.30.9"], ["203.0.113.80"], ["203.0.113.80"], fails, fails, fails, fails, ["nas.bok", [], ["10.20.30.5"]]]
    for name, a, b in zip("nas.bok six.bok nas web printer www.example.com unknown.bok unknown twice twice.bok reverse".split(), json.loads(r), want):
        t.equal(a, b, f"getaddrinfo of {name}")
    t.equal([n for n in p.app.names() if n.endswith("bok") or n in ("nas", "web") or "arpa" in n], [], "names of the VPN that the app has seen")
    t.check({"printer", "unknown", "twice", "www.example.com"} <= set(p.app.names()), f"names without a dot that are not in the zone go to the app: {p.app.names()}")
    p.app.policy = lambda raw: filled(raw, 8192)
    a = p.ask("www.example.com")
    t.check(a and len(a.raw) == 8192, "8192 bytes with an MTU of 1300")


@test(secs=50, library=True)
def first_list(t):
    """20 starts of a phone with a real lighthouse: the time until the tunnel and until the first list, as measured values"""
    net = Net(t, "LA", library="A")
    lab, rng = net.lab, random.Random(5)
    lab.L.start()
    p = Phone(t, net)
    p.node.config.update(static_host_map={lab.L.vpn: [f"{lab.L.addr}:23817"]}, lighthouse={"hosts": [lab.L.vpn], "interval": 5})
    fetches = "names" in p.host.json("bok_version")
    times = {"tunnel": [], **({"list": []} if fetches else {})}
    for i in range(20):
        time.sleep(rng.random())  # what counts is where in a second the start is
        call, _ = p.begin(log=False, app=False, function="bok_start_names" if fetches else "bok_start")
        begun = time.monotonic()
        t.need(call.get() is None, f"start {i + 1}")
        for what, ready in (("tunnel", lambda: any(not x["pending"] for x in p.node.peers())), ("list", lambda: p.states() == ["current"])):
            if what in times:
                t.need(t.wait(ready, 5, f"start {i + 1}: {what}", 0.005), f"start {i + 1}: {what}")
                times[what].append(time.monotonic() - begun)
        p.host.call("bok_stop")
    for what, x in times.items():
        x.sort()
        t.note(**{f"{what}_seconds": f"median {x[10]:.2f}, {x[0]:.2f} to {x[-1]:.2f}, above 1 s: {sum(y > 1 for y in x)} of 20"})
    supported(t, p.host)


@test(secs=55, library=True)
def together(t):
    """Real program and library: lighthouse, node and phone. A new host is known after 45 seconds, no query reaches the lighthouse"""
    from test_names import program
    program(t)
    net = Net(t, "LBA", library="A")
    lab = net.lab
    net.certify(lab.L, "lighthouse.bok", ["10.20.30.10/24"])
    net.certify(lab.B, "nas.bok", [lab.B.vpn + "/24"])
    net.certify(lab.A, "phone.bok", ["10.20.30.1/24"])
    supported(t, lab.A.launch())
    lab.L.config["firewall"]["inbound"] = []
    lab.L.start()
    lab.B.start()
    time.sleep(1)
    p = Phone(t, net)
    p.node.config.update(static_host_map={lab.L.vpn: [f"{lab.L.addr}:23817"]}, lighthouse={"hosts": [lab.L.vpn], "interval": 5})
    seen = Tap(lab, "L", "vpn0")
    p.start()
    t.wait(lambda: p.states() == ["current"], 5, "the list of the lighthouse")
    end = time.monotonic() + 45

    def until(name, address):
        while time.monotonic() < end:
            if (a := p.ask(name)) and a.addrs == [address]:
                return True
            time.sleep(1)
        return False
    t.check(until("nas.bok", lab.B.vpn) and until("phone.bok", "10.20.30.1"), "both nodes are known within 45 seconds")
    t.check(lab.connected(p.node, lab.B), "the phone reaches the node")
    connected = {tuple(e["names"]): e["connected"] for e in p.result()["hosts"]}
    t.equal((connected[("nas.bok",)], connected[("lighthouse.bok",)]), (True, True), "connected")
    new = net.peer("late.bok", 77)
    t.need(new.connect(lab.L), "a new host contacts the lighthouse")
    end = time.monotonic() + 45
    t.check(until("late.bok", "10.20.30.77"), "it is known within 45 seconds")
    t.equal([x for *_, x in seen.packets if (y := parse_packet(x)).protocol in (6, 17) and {53, 853} & set(y.ports)], [], "packets for port 53 or 853 at the lighthouse")
    stored = p.result()["stored"]
    p.stop()
    lab.L.stop()
    p.start(stored)
    t.check(p.ask("late.bok").addrs == ["10.20.30.77"], "without the lighthouse, from the stored text")


@test(secs=20, library=True, previous=True)
def previous_library(t):
    """bok_start of 1.0.0 with the section bok_names and a lighthouse that hands out names: nothing changes for old phones"""
    if not t.previous:
        t.skip("there is no tag v1.0.0 to build the previous version from")
    net = Net(t, "A", library="A")
    supported(t, Host(t, "present"))
    b = Beacon(net, 10, hosts())
    t.libbok = f"{t.previous}/libbok/libbok.so"
    p = Phone(t, net, [b], bok_names={"zone": "lab"})
    call, _ = p.begin(function="bok_start", app=False)
    t.equal(call.get(), None, "bok_start of 1.0.0")
    t.need(t.wait(lambda: b.peer.of("10.20.30.1"), 5, "tunnel"), "tunnel")
    tunnel = b.peer.of("10.20.30.1")
    b.peer.send_names(tunnel, names.answer(b.data, names.request()))
    t.check(b.peer.alive(tunnel) and b.requests == [], "it asks for nothing, and a reply does no harm")


# --- the suite's own phone ---

@contextlib.contextmanager
def watched(t, node, what, seconds):
    """If the block takes too long, the threads of the test and of the foreign process go to the output, and the process is
    ended. Its device disappears then, so that nothing here waits for it any more."""
    def late():
        t.check(False, f"{what}: no end after {seconds} s, all threads are in test.out and {node.name}.host.log")
        faulthandler.dump_traceback(sys.__stderr__, all_threads=True)
        if node.host:
            os.kill(node.pid, signal.SIGUSR1)
            time.sleep(1)
            node.host.proc.kill()
    timer = threading.Timer(seconds, late)
    timer.daemon = True
    timer.start()
    try:
        yield
    finally:
        timer.cancel()


class Judge(T):
    """Collects failures instead of reporting them. Files and outputs go to the real test."""

    def __init__(self, t):
        self.__dict__.update({k: v for k, v in t.__dict__.items() if k not in ("failures", "checks", "notes")})
        self.failures, self.checks, self.notes = [], 0, {}


@test(secs=45, library=True)
def own_phone(t):
    """The tests of lookups with the suite's own phone, and with mistakes in it that they must find"""
    model = os.path.join(os.path.dirname(os.path.abspath(lookup.__file__)), "model_phone.py")
    t.libbok = model
    p = prepare(t, hosts(), networks=BOTH, bok_names={"hosts": FIXED})
    node = p.node
    found = {}

    def attempt(fault, judge):
        node.environment = {"BOK_MODEL_FAULTS": fault}
        node.host = None
        j = Judge(t)
        p.t, p.app.queries, p.app.policy = j, [], App.normal
        with watched(t, node, f"{judge.__name__}, {fault or 'no mistake'}", 40):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.suppress(Abort, AttributeError, OSError):
                p.start()
                p.arrives(KNOWN + 2)
                judge(j, p)
            if node.host.alive():
                p.stop()
            node.host.end()
        found[fault or judge.__name__] = len(j.failures)
        return j.failures
    node.host.end()
    for judge in (judge_queries, judge_foreign):
        t.equal(attempt("", judge)[:5], [], f"{judge.__name__} without a mistake")
    for fault, judge in (("ttl", judge_queries), ("nxdomain for empty", judge_queries), ("no opt", judge_queries), ("leak", judge_queries), ("bare", judge_queries), ("case", judge_queries), ("newest wins", judge_queries),
                         ("dots", judge_queries), ("foreign ttl", judge_foreign)):
        t.check(attempt(fault, judge), f"the checks find the mistake {fault!r}")
    t.note(**{k.replace(" ", "_"): v for k, v in found.items()})
