"""DNS messages and packets for the tests of lookups on a phone, written from RFC 1035, RFC 6891 and
section 15.10 of doc/DESIGN.md. Resolver is the suite's own model of the phone, see model_phone.py.
"""
import ipaddress
import struct
import time
from dataclasses import dataclass, field

import names
from lab import checksum, udp_packet

A, NS, CNAME, SOA, PTR, MX, TXT, AAAA, SRV, OPT, SVCB, HTTPS, ANY = 1, 2, 5, 6, 12, 15, 16, 28, 33, 41, 64, 65, 255
NOERROR, FORMERR, SERVFAIL, NXDOMAIN, NOTIMP, REFUSED = range(6)


# --- messages ---

def pack_name(name):
    if isinstance(name, bytes):  # already in the form of the wire
        return name
    labels = [x for x in name.rstrip(".").split(".") if x]
    return b"".join(bytes([len(x.encode())]) + x.encode() for x in labels) + b"\0"


def question(name, kind=A, cls=1):
    return pack_name(name) + struct.pack("!HH", kind, cls)


def record(name, kind, ttl, data, cls=1):
    return pack_name(name) + struct.pack("!HHIH", kind, cls, ttl, len(data)) + data


def opt(size=1232, ttl=0, data=b""):
    return record("", OPT, ttl, data, size)


def message(number, flags, questions=(), answers=(), authority=(), additional=()):
    parts = (questions, answers, authority, additional)
    return struct.pack("!HH4H", number, flags, *map(len, parts)) + b"".join(b"".join(p) for p in parts)


def query(name, kind=A, number=0x1234, size=None, rd=True, cls=1, opcode=0):
    """size is that of an OPT record, None means that there is none."""
    return message(number, rd << 8 | opcode << 11, [question(name, kind, cls)], additional=[] if size is None else [opt(size)])


class DNSError(Exception):
    pass


def read_name(raw, at):
    """The labels, joined by dots, and the position behind the name."""
    labels, end, jumps = [], None, 0
    while True:
        if at >= len(raw):
            raise DNSError("name beyond the end")
        n = raw[at]
        if n >= 0xC0:
            if at + 2 > len(raw):
                raise DNSError("name beyond the end")
            end, jumps = end or at + 2, jumps + 1
            at = int.from_bytes(raw[at:at + 2], "big") & 0x3FFF
            if jumps > 20:
                raise DNSError("name without an end")
            continue
        if n > 63 or at + 1 + n > len(raw):
            raise DNSError("label")
        at += 1
        if not n:
            break
        labels.append(raw[at:at + n].decode("latin-1"))
        at += n
    if sum(len(x) + 1 for x in labels) > 254:
        raise DNSError("name too long")
    return ".".join(labels), end or at


@dataclass
class Record:
    name: str
    kind: int
    cls: int
    ttl: int
    data: bytes
    at: int  # position of the TTL

    def __iter__(self):
        return iter((self.name, self.kind, self.ttl, self.data))


@dataclass
class Message:
    raw: bytes
    number: int = 0
    flags: int = 0
    questions: list = field(default_factory=list)   # (name, type, class)
    answers: list = field(default_factory=list)
    authority: list = field(default_factory=list)
    additional: list = field(default_factory=list)
    after_question: int = 12

    def bit(self, n):
        return self.flags >> n & 1

    @property
    def code(self):
        return self.flags & 15

    @property
    def opt(self):
        return next((r for r in self.additional if r.kind == OPT), None)

    @property
    def addrs(self):
        return [str(ipaddress.ip_address(r.data)) for r in self.answers if r.kind in (A, AAAA)]


def parse(raw):
    if len(raw) < 12:
        raise DNSError("shorter than a header")
    number, flags, *counts = struct.unpack_from("!6H", raw)
    m, at = Message(raw, number, flags), 12
    for _ in range(counts[0]):
        name, at = read_name(raw, at)
        if at + 4 > len(raw):
            raise DNSError("question")
        m.questions.append((name, *struct.unpack_from("!HH", raw, at)))
        at += 4
    m.after_question = at
    for section, count in zip((m.answers, m.authority, m.additional), counts[1:]):
        for _ in range(count):
            name, at = read_name(raw, at)
            if at + 10 > len(raw):
                raise DNSError("record")
            kind, cls, ttl, n = struct.unpack_from("!HHIH", raw, at)
            if at + 10 + n > len(raw):
                raise DNSError("data of a record")
            section.append(Record(name, kind, cls, ttl, raw[at + 10:at + 10 + n], at + 4))
            at += 10 + n
    return m


def read_soa(raw, r):
    """Both names and the five numbers of a SOA record."""
    first, at = read_name(raw, r.at + 6)
    second, at = read_name(raw, at)
    return first, second, struct.unpack_from("!5I", raw, at)


def reverse(address):
    return ipaddress.ip_address(address).reverse_pointer


# --- packets ---

@dataclass
class Packet:
    src: str
    dst: str
    protocol: int
    content: bytes  # behind the IP header
    ttl: int = 64
    ident: int = 0
    flags: int = 0  # 2 is "don't fragment"
    fragment: int = 0
    good: bool = True  # all checksums

    @property
    def ports(self):
        return struct.unpack_from("!HH", self.content)

    @property
    def data(self):
        return self.content[8:]


def pseudo(src, dst, protocol, size):
    s, d = ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed
    return s + d + (struct.pack("!II", size, protocol) if len(s) == 16 else struct.pack("!HH", protocol, size))


def parse_packet(raw):
    if raw[0] >> 4 == 4:
        n = (raw[0] & 15) * 4
        size, ident, frag, ttl, protocol = struct.unpack_from("!2xHHHBB", raw)
        p = Packet(*(str(ipaddress.ip_address(raw[i:i + 4])) for i in (12, 16)), protocol, raw[n:size], ttl, ident, frag >> 13, frag & 0x1FFF)
        p.good = checksum(raw[:n]) == 0
    else:
        size, protocol, ttl = struct.unpack_from("!4xHBB", raw)
        p = Packet(*(str(ipaddress.ip_address(raw[i:i + 16])) for i in (8, 24)), protocol, raw[40:40 + size], ttl)
    if protocol in (6, 17, 58):
        p.good &= checksum(pseudo(p.src, p.dst, protocol, len(p.content)) + p.content) == 0 and (protocol != 17 or p.content[6:8] != b"\0\0")
    elif protocol == 1:
        p.good &= checksum(p.content) == 0
    return p


def ip_packet(src, dst, protocol, content, ident=0, flags=0, fragment=0):
    """A packet around content with a finished checksum."""
    s, d = ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed
    if len(s) == 16:
        return struct.pack("!IHBB", 6 << 28, len(content), protocol, 64) + s + d + content
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(content), ident, flags << 13 | fragment, 64, protocol, 0, s, d)
    return head[:10] + struct.pack("!H", checksum(head)) + head[12:] + content


def tcp_packet(src, sport, dst, dport, flags=2, seq=1000, ack=0):
    body = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 64000, 0, 0)
    body = body[:16] + struct.pack("!H", checksum(pseudo(src, dst, 6, len(body)) + body)) + body[18:]
    return ip_packet(src, dst, 6, body)


def rejection(raw):
    """What a refused packet gets: RST for TCP, ICMP for UDP. None for an RST."""
    p = parse_packet(raw)
    if p.protocol == 6:
        sport, dport, seq, ack, offset, flags = struct.unpack_from("!HHIIBB", p.content)
        if flags & 4:
            return None
        size = len(p.content) - (offset >> 4) * 4 + (flags >> 1 & 1) + (flags & 1)
        return tcp_packet(p.dst, dport, p.src, sport, 4, ack) if flags & 16 else tcp_packet(p.dst, dport, p.src, sport, 20, 0, seq + size & 0xFFFFFFFF)
    v6 = ":" in p.src
    body = (b"\x01\x01" if v6 else b"\x03\x0d") + bytes(6) + raw[:1000 if v6 else 28]
    total = checksum((pseudo(p.dst, p.src, 58, len(body)) if v6 else b"") + body)
    return ip_packet(p.dst, p.src, 58 if v6 else 1, body[:2] + struct.pack("!H", total) + body[4:])


# --- the suite's own phone, section 15.10 ---

@dataclass
class Waiting:
    query: Message
    sender: tuple
    server: tuple
    limit: int


class Resolver:
    """Decides about one query after the other. ask returns (what, content): reply, drop, app, pass or wait."""

    """start is the table of the start. The device keeps its zone and search domains, so what belonged to
    the VPN then stays closed after a reload."""

    def __init__(self, table, now=time.time, dns=None, faults=(), start=None):
        self.table, self.now, self.dns, self.faults, self.start = table, now, dns, faults, start
        self.count, self.places = 0, {}

    def own(self, m, code, answers=(), zone=None, with_question=True):
        """An answer of the phone. zone adds the SOA record."""
        flags = 0x8080 | m.flags & 0x100 | code
        if not with_question:
            return message(m.number, flags | m.flags & 0x7800)
        authority = []
        if zone is not None:
            name = pack_name(zone)
            authority = [record(zone, SOA, 10, name + name + struct.pack("!5I", 1, 3600, 3600, 3600, 10))]
        additional = [opt(8192)] if m.opt and "no opt" not in self.faults else []
        return message(m.number, flags, [m.raw[12:m.after_question]], answers, authority, additional)

    def ask(self, raw, sender=None, server=None, waited=False):
        if len(raw) < 12 or raw[2] & 0x80:
            return "drop", None
        try:
            m = parse(raw)
        except DNSError:
            m = Message(raw, *struct.unpack_from("!HH", raw))
        if m.flags >> 11 & 15:
            return "reply", self.own(m, NOTIMP, with_question=False)
        if len(m.questions) != 1:
            return "reply", self.own(m, FORMERR, with_question=False)
        name, kind, cls = m.questions[0]
        table = self.table()
        r = table.lookup(name, self.now()) if table else names.Result("foreign")
        if cls != 1 and r.kind != "foreign":
            return "reply", self.own(m, REFUSED)
        ttl = 300 if "ttl" in self.faults else 60
        if r.kind == "known":
            if r.name:
                found = [record(b"\xc0\x0c", PTR, ttl, pack_name(r.name))] if kind == PTR else []
            else:
                size = {A: 4, AAAA: 16}.get(kind)
                found = [record(b"\xc0\x0c", kind, ttl, a.packed) for a in r.addrs if len(a.packed) == size][:8]
            if not found and "nxdomain for empty" in self.faults:
                return "reply", self.own(m, NXDOMAIN, zone=r.zone)
            return "reply", self.own(m, NOERROR, found, None if found else r.zone)
        if r.kind == "unknown":
            if r.is_zone:
                return "reply", self.own(m, NOERROR, zone=r.zone)
            if "leak" in self.faults:
                return self.foreign(m, sender, server)
            if r.retry and not waited:
                return "wait", None
            return "reply", self.own(m, SERVFAIL) if r.empty else self.own(m, NXDOMAIN, zone=r.zone)
        if self.start and self.start.lookup(name, self.now()).kind != "foreign":
            return "reply", self.own(m, SERVFAIL)
        if self.dns and (not (match := self.dns.get("match_domains")) or any(names.lower(name) == d or names.is_below(names.lower(name), d) for d in match)):
            return "pass", None
        return self.foreign(m, sender, server)

    def foreign(self, m, sender, server):
        if len(m.raw) > 1500:
            return "reply", self.own(m, SERVFAIL)
        number, self.count = self.count, self.count + 1
        old = self.places.get(number % 256)
        # Without an OPT record the asking program is Android's resolver with its buffer of 8192 bytes.
        self.places[number % 256] = (number, Waiting(m, sender, server, max(512, m.opt.cls) if m.opt else 8192))
        return "app", (number, m.raw, old and old[1])

    def failed(self, w):
        return self.own(w.query, SERVFAIL)

    def answer(self, number, raw):
        """An answer of the app. Returns the query and the message for its sender, or None."""
        place = self.places.get(number % 256)
        if not place or place[0] != number:
            return None
        del self.places[number % 256]
        w = place[1]
        try:
            if not 12 <= len(raw) <= 8192:
                raise DNSError("size")
            m = parse(raw)
            if not m.bit(15) or [(names.lower(q[0]), *q[1:]) for q in m.questions] != [(names.lower(q[0]), *q[1:]) for q in w.query.questions]:
                raise DNSError("other question")
        except DNSError:
            return w, self.failed(w)
        out = bytearray(raw)
        out[:2] = w.query.raw[:2]
        for r in (*m.answers, *m.authority, *m.additional):
            if r.kind != OPT and "foreign ttl" not in self.faults:
                out[r.at:r.at + 4] = min(r.ttl, 60).to_bytes(4, "big")
        try:
            parse(bytes(out))  # a name can have a pointer into a TTL
        except DNSError:
            return w, self.failed(w)
        if len(out) > w.limit:
            short = self.own(w.query, NOERROR)
            return w, short[:2] + bytes([short[2] | 2]) + short[3:]
        return w, bytes(out)


def answer_packet(server, sender, data):
    """The packet that carries an answer: addresses and ports exchanged, without "don't fragment"."""
    raw = bytearray(udp_packet(server[0], server[1], sender[0], sender[1], data))
    if raw[0] >> 4 == 4:
        raw[6:8] = raw[10:12] = b"\0\0"
        raw[10:12] = checksum(bytes(raw[:20])).to_bytes(2, "big")
    return bytes(raw)
