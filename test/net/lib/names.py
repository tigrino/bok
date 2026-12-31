"""Second implementation of the names of hosts, written from section 15 of doc/DESIGN.md: the rules
for names, lists of certificates, their stored forms, and both ends of the exchange.

Functions that a test uses to judge the product take the argument faults, a set of mistakes built
in on purpose. The control tests show that the checks of the suite find each of them.
"""
import base64
import functools
import hashlib
import ipaddress
import os
import random
import re
import struct
from dataclasses import dataclass, field

import enroll

DAY = 86400
GRACE = 30 * DAY
AHEAD = 120  # a certificate may begin that much later, because clocks differ
MAX_CERTIFICATE, MAX_LIST, MAX_STORE, MAX_STORED = 4096, 128 << 10, 256 << 10, 256 << 10
MAX_TEXT = 349536
REQUEST_SIZE, HEAD = 1100, 50  # the largest request, and the smallest
ZEROS = bytes(32)
RESERVED_LABELS = ("localhost", "wpad", "isatap")
RESERVED_ZONES = ("local", "localhost", "onion", "invalid", "arpa")


# --- names and settings, section 15.2 ---

def lower(name):
    """Only ASCII letters change."""
    return name.translate({i: i + 32 for i in range(65, 91)})


def clean_name(name):
    """The name in lower case, or None if it is no DNS name."""
    labels = name.split(".")
    if not 1 <= len(name) <= 253 or not all(re.fullmatch(r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)", x, re.ASCII) for x in labels):
        return None
    return None if re.fullmatch("[0-9]+", labels[-1]) else lower(name)


def is_below(name, zone):
    return name.endswith("." + zone)


def check_zone(zone):
    """For a clean name: "reserved", "warn", or None."""
    if len(zone) > 189:
        return "not a DNS name"
    if zone != "home.arpa" and not is_below(zone, "home.arpa") and any(zone == r or is_below(zone, r) for r in RESERVED_ZONES):
        return "reserved"
    return "warn" if zone.count(".") < 2 and zone not in ("bok", "internal", "home.arpa") else None


@dataclass
class Settings:
    zone: str = "bok"
    hosts: dict = field(default_factory=dict)  # name as written: one address or several

    @property
    def fixed(self):
        """Complete names with their addresses, sorted."""
        out = {}
        for name, addrs in self.hosts.items():
            name = clean_name(name)
            if name != self.zone and "." not in name:
                name += "." + self.zone
            out[name] = [unmap(a) for a in ([addrs] if isinstance(addrs, str) else addrs)]
        return dict(sorted(out.items()))


def unmap(text):
    a = ipaddress.ip_address(text)
    return a.ipv4_mapped or a if a.version == 6 else a


# --- certificates ---

def addresses(c):
    return [ipaddress.ip_interface(n).ip for n in c.networks]


def order(c):
    """The larger one is newer, section 15.3."""
    return c.not_before, c.version, c.fingerprint.hex()


@functools.lru_cache(100000)
def _signed_by(signer_raw, signer_version, raw, version):
    """Only for Curve25519. Certificates for the other curve come from bok-cert and are taken as correct."""
    signer, c = enroll.parse_cert(signer_version, signer_raw), enroll.parse_cert(version, raw)
    return signer.curve == 1 or enroll.ed25519_verify(signer.public, c.signed, c.signature)


class Pool:
    """The CAs and the block list. accepts applies the check of Nebula at the NotBefore of a certificate."""

    def __init__(self, cas, blocked=()):
        self.cas = {c.fingerprint.hex(): c for c in cas}
        self.blocked = {x if isinstance(x, str) else x.hex() for x in blocked}

    def accepts(self, c):
        ca = self.cas.get(c.issuer)
        if c.is_ca or not ca or c.fingerprint.hex() in self.blocked or c.curve != ca.curve:
            return False
        if not ca.not_before <= c.not_before <= c.not_after <= ca.not_after or ca.groups and not set(c.groups) <= set(ca.groups):
            return False
        return _signed_by(ca.raw, ca.version, c.raw, c.version)


def issue_v1(ca, name, public, start, end, networks, groups=()):
    """A certificate of version 1. The CA may have any version."""
    def number(tag, value):
        return _varint(tag << 3) + _varint(value)

    def data(tag, value):
        return _varint(tag << 3 | 2) + _varint(len(value)) + value
    nets = [ipaddress.ip_interface(n) for n in networks]
    body = data(1, name.encode()) + data(2, b"".join(_varint(int(x)) for n in nets for x in (n.ip, n.netmask)))
    body += b"".join(data(4, g.encode()) for g in groups) + number(5, start) + number(6, end) + data(7, public) + data(9, ca.cert.fingerprint)
    return enroll.parse_cert(1, data(1, body) + data(2, enroll.ed25519_sign(ca.seed, body)))


def _varint(n):
    out = b""
    while n > 127:
        out, n = out + bytes([n & 127 | 128]), n >> 7
    return out + bytes([n])


# --- lists and stores, section 15.3 ---

class FormatError(Exception):
    pass


def entry(c, version=None, length=None):
    return struct.pack("!BH", c.version if version is None else version, len(c.raw) if length is None else length) + c.raw


def split_entries(data, limit=MAX_LIST):
    """Pairs of version and bytes."""
    if len(data) > limit:
        raise FormatError("too long")
    at, out = 0, []
    while at < len(data):
        if at + 3 > len(data):
            raise FormatError("incomplete")
        version, n = struct.unpack_from("!BH", data, at)
        if not 1 <= n <= MAX_CERTIFICATE or at + 3 + n > len(data):
            raise FormatError("length")
        out.append((version, data[at + 3:at + 3 + n]))
        at += 3 + n
    return out


def readable(version, raw):
    """The certificate, or None for an entry that is skipped. CAs are skipped as well."""
    if version not in (1, 2):
        return None
    try:
        c = enroll.parse_cert(version, raw)
        same = enroll.der(0x30, c.signed[:-len(c.public) - 1] + (enroll.der(0x81, bytes([c.curve])) if c.curve else b"")
                          + enroll.der(0x82, c.public) + enroll.der(0x83, c.signature)) if version == 2 else raw
        return None if c.is_ca or not c.networks or len(c.public) not in (32, 65) or same != raw else c
    except (LookupError, StopIteration, ValueError, TypeError, AttributeError):
        return None


def parse_list(data, limit=MAX_LIST):
    """Certificates and the number of entries that were skipped."""
    found = [readable(*x) for x in split_entries(data, limit)]
    return [c for c in found if c], found.count(None)


def pack_list(certs):
    return b"".join(sorted(entry(c) for c in certs))


class Store:
    """What a lighthouse has seen. A certificate that the pool does not accept neither keeps out nor replaces
    another one, and is the first to go if there is no room. One that ends earlier does neither as well."""

    def __init__(self, certs=(), pool=None):
        self.certs, self.accepts = [], pool.accepts if pool else lambda c: True
        for c in certs:
            self.add(c)

    def add(self, c):
        if any(c.raw == x.raw for x in self.certs) or len(c.raw) > MAX_CERTIFICATE or c.is_ca:
            return
        same = [x for x in self.certs if lower(x.name) == lower(c.name)]
        if any(order(x) > order(c) and set(addresses(c)) <= set(addresses(x)) for x in same if self.accepts(x) and x.not_after >= c.not_after):
            return
        same = [x for x in same if x.not_after <= c.not_after] if self.accepts(c) else []
        self.certs = [x for x in self.certs if x not in same or order(x) > order(c) or not set(addresses(x)) <= set(addresses(c))] + [c]
        while sum(len(entry(x)) for x in self.certs) > MAX_STORE:
            self.certs.remove(min(self.certs, key=lambda x: (self.accepts(x), x.not_after)))

    def list(self, pool, now):
        """The certificates that are handed out."""
        good = [c for c in self.certs if pool.accepts(c) and now <= c.not_after + GRACE]
        while sum(len(entry(x)) for x in good) > MAX_LIST:
            good.remove(min(good, key=lambda x: x.not_after))
        return good


FILE_HEAD = b"boknames1\n"


# --- the stored text of a phone, section 15.4 ---

def pack_lists(lists):
    """lists contains pairs of address and list. Everything can be wrong on purpose."""
    out = bytes([len(lists)])
    for address, data in lists:
        a = ipaddress.ip_address(address).packed
        out += bytes([len(a)]) + a + struct.pack("!I", len(data)) + data
    return out


def to_text(raw):
    return "boknames1:" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def stored_text(lists):
    """What a phone stores: a list that does not fit is left out, later smaller ones are not."""
    kept = []
    for x in lists:
        if len(pack_lists([*kept, x])) <= MAX_STORED:
            kept.append(x)
    return to_text(pack_lists(kept))


def parse_text(text):
    """The lists by address, in their order."""
    if len(text) > MAX_TEXT or not text.startswith("boknames1:"):
        raise FormatError("prefix or length")
    body = text[10:]
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4), altchars=b"-_", validate=True)
    except ValueError:
        raise FormatError("base64") from None
    if to_text(raw) != text or not raw or raw[0] > 16:
        raise FormatError("form")
    at, out = 1, {}
    for _ in range(raw[0]):
        n = raw[at] if at < len(raw) else 0
        if n not in (4, 16) or at + 5 + n > len(raw):
            raise FormatError("address")
        address, size = ipaddress.ip_address(raw[at + 1:at + 1 + n]), int.from_bytes(raw[at + 1 + n:at + 5 + n], "big")
        at += 5 + n
        if getattr(address, "ipv4_mapped", None):
            raise FormatError("IPv4 address in 16 bytes")
        if address in out or size > MAX_LIST or at + size > len(raw):
            raise FormatError("address twice, or length")
        parse_list(raw[at:at + size])
        out[address] = raw[at:at + size]
        at += size
    if at != len(raw):
        raise FormatError("bytes behind it")
    return out


# --- rules for names, section 15.5 ---

def answered(name, zone, faults=()):
    """The names under which a certificate with this name is answered, and its problem."""
    n = clean_name(name)
    if not n:
        return [], "characters"
    first, _, rest = n.partition(".")
    if first in RESERVED_LABELS and "reserved" not in faults:
        return [], "reserved"
    if rest == zone:
        return [n], None
    if not rest:
        return [f"{n}.{zone}"], None
    if "dots" in faults and is_below(n, zone):
        return [n], None
    return [], "dots"


@dataclass
class Result:
    kind: str  # foreign, known, unknown
    addrs: list = field(default_factory=list)
    name: str = None
    zone: str = ""
    is_zone: bool = False
    retry: bool = False
    empty: bool = False


@dataclass
class Entry:
    names: list
    cert: object  # None for a fixed name
    addrs: list
    problem: str = None


class Table:
    """certs are those that the pool has accepted. empty says that there is no list at all."""

    def __init__(self, settings, networks, certs, search=(), empty=False, faults=()):
        self.settings, self.search, self.empty, self.faults = settings, [s for s in search if s != settings.zone], empty, faults
        self.zone, self.fixed = settings.zone, settings.fixed
        self.networks = [ipaddress.ip_interface(n).network for n in networks]
        self.certs = list({c.raw: c for c in certs}.values())
        self.seen_at = None  # the last result of state, for many lookups in the same second

    def inside(self, c):
        return [a for a in addresses(c) if any(a in n for n in self.networks)]

    def state(self, now):
        """The steps 1 to 3 at a given time: valid and past ones, owner of each address, those that take part."""
        if self.seen_at and self.seen_at[0] == now:
            return self.seen_at[1]
        seen = [c for c in self.certs if c.not_before - AHEAD <= now <= c.not_after + GRACE]
        if "no grace" in self.faults:
            seen = [c for c in seen if now <= c.not_after]
        owner = {}
        for c in sorted((c for c in seen if now <= c.not_after), key=order, reverse="oldest" in self.faults):
            owner.update({a: c for a in self.inside(c)})
        # An address that no valid one contains belongs to nobody, so nobody has lost it.
        left = {c.raw: [a for a in self.inside(c) if owner.get(a, c) is c] for c in seen}
        self.seen_at = now, (seen, owner, left)
        return seen, owner, left

    def resolve(self, name, now):
        """Step 4: a certificate or the name of a fixed entry, and its addresses. None if the name does not exist,
        "ambiguous" if several certificates claim it."""
        if name in self.fixed:
            return name, self.fixed[name]
        seen, _, left = self.state(now)
        same = [c for c in seen if left[c.raw] and name in answered(c.name, self.zone, self.faults)[0]]
        valid = [c for c in same if now <= c.not_after]
        if not valid:
            return None
        best = max(valid, key=order)
        if "newest wins" not in self.faults and any(not set(addresses(c)) & set(addresses(best)) for c in same):
            return "ambiguous"
        return best, left[best.raw]

    def lookup(self, name, now):
        name = lower(name).removesuffix(".") if "case" not in self.faults else name.removesuffix(".")
        in_zone = name == self.zone or is_below(name, self.zone)
        r = Result("foreign", zone=self.zone if in_zone else "", is_zone=name == self.zone, empty=self.empty)
        if not name:
            return r
        reverse = self.reverse(name, now)
        found = reverse or self.resolve(name, now)
        if "bare" in self.faults and not found and "." not in name:
            found = self.resolve(f"{name}.{self.zone}", now)
        if isinstance(reverse, Entry):
            r.kind, r.name = "known", reverse.names[0]
        elif reverse:
            r.kind = "unknown"
        elif found and found != "ambiguous":
            r.kind, r.addrs = "known", found[1]
        elif in_zone or any(is_below(name, d) and ((x := name.removesuffix("." + d)) == self.zone or is_below(x, self.zone)) for d in self.search):
            r.kind = "unknown"
            label = name.removesuffix("." + self.zone)
            r.retry = in_zone and bool(re.fullmatch(r"(?!-)[a-z0-9-]{1,63}(?<!-)", label)) and not r.is_zone and label not in RESERVED_LABELS
        return r

    def reverse(self, name, now):
        """The entry for a reverse name, True for another one inside of the VPN, otherwise None."""
        for suffix, limit, pattern, bits in ((".in-addr.arpa", 4, "0|[1-9][0-9]{0,2}", 8), (".ip6.arpa", 32, "[0-9a-f]", 4)):
            if not name.endswith(suffix):
                continue
            digits, rest = [], name.removesuffix(suffix).split(".")
            while rest and len(digits) < limit and re.fullmatch(pattern, rest[-1]) and int(rest[-1], 16 if bits == 4 else 10) < 1 << bits:
                digits.append(int(rest.pop(), 16 if bits == 4 else 10))
            size, value = 32 if bits == 8 else 128, functools.reduce(lambda a, d: a << bits | d, digits, 0)
            start = (ipaddress.IPv4Address if size == 32 else ipaddress.IPv6Address)(value << size - bits * len(digits))
            if len(digits) == limit and not rest and (e := self.owner(start, now)):
                return e
            prefix = ipaddress.ip_network((start, bits * len(digits)))
            return any(prefix.version == n.version and prefix.subnet_of(n) for n in self.networks) or None
        return None

    def owner(self, address, now):
        entries = [e for e in self.hosts(now) if e.names]
        fixed = [e for e in entries if not e.cert and address in e.addrs]
        c = self.state(now)[1].get(address)
        return next(iter(fixed or [e for e in entries if c and e.cert is c]), None)

    def hosts(self, now):
        out = [Entry([f], None, addrs) for f, addrs in self.fixed.items()]
        seen, owner, left = self.state(now)
        rows = []
        for c in seen:
            inside = self.inside(c)
            names, problem = answered(c.name, self.zone, self.faults)
            # Renewed under the same name, or as "nas.bok" where it was "nas" before.
            if any((o := owner.get(a, c)) is not c and (lower(o.name) == lower(c.name) or set(names) & set(answered(o.name, self.zone, self.faults)[0])) for a in inside):
                continue
            found = [(n, self.resolve(n, now)) for n in names]
            mine = [n for n, r in found if r and r != "ambiguous" and r[0] is c]
            if now > c.not_after:
                problem = "expired"
            elif not inside:
                problem = "address"
            elif not left[c.raw]:
                problem = "replaced"
            elif not problem and any(r == "ambiguous" for _, r in found):
                problem = "ambiguous"
            elif not problem and not mine:
                problem = "replaced"
            rows.append(Entry(mine, c, inside, problem))
        return out + sorted(rows, key=lambda e: (0, e.names[0], "") if e.names else (1, e.cert.name, e.cert.fingerprint.hex()))


def collisions(name, networks, known, zone, now):
    mine, addrs = set(answered(name, zone)[0]), {ipaddress.ip_interface(n).ip for n in networks}
    return [c for c in known if now <= c.not_after + GRACE and mine & set(answered(c.name, zone)[0]) and not addrs & set(addresses(c))]


# --- messages, section 15.7 ---

def request(offset=0, digest=ZEROS, size=REQUEST_SIZE, number=None, *, version=1, kind=1, rest=None):
    raw = struct.pack("!BB8sI32s", version, kind, number or os.urandom(8), offset, digest)
    return raw + (bytes(size - len(raw)) if rest is None else rest)


@dataclass
class Message:
    version: int
    kind: int
    number: bytes
    offset: int
    digest: bytes
    length: int  # zeros in a request
    part: bytes
    size: int


def parse_message(raw):
    return Message(*struct.unpack_from("!BB8sI32sI", raw), raw[HEAD:], len(raw)) if len(raw) >= HEAD else None


def reply(number, offset, digest, length, part=b"", *, version=1, kind=2):
    return struct.pack("!BB8sI32sI", version, kind, number, offset, digest, length) + part


def answer(data, raw, faults=()):
    """The service of a lighthouse with the list data. None if it does not answer."""
    q = parse_message(raw)
    if not q or (q.version, q.kind) != (1, 1) and "any kind" not in faults:
        return None
    digest, room = hashlib.sha256(data).digest(), q.size - HEAD
    if "too long" in faults:
        room += 1
    if q.digest != digest:
        return reply(q.number, 0, digest, len(data), data[:room])
    if q.offset == 0 and "no unchanged" not in faults:
        return reply(q.number, 0, digest, len(data))
    return reply(q.number, q.offset, digest, len(data), data[q.offset:q.offset + room])


def request_range(largest, stored, first):
    """The limits between which a phone draws the length of a request. largest is what fits, stored says whether it has a
    list from this lighthouse, first whether it is the first request of an attempt."""
    if first and stored:
        return HEAD, 350
    low = 300 if first else 600
    return (low if low <= largest else max(HEAD, largest // 2)), largest


def random_size(largest):
    """Draws as a phone does, for Fetch."""
    def draw(stored, first):
        low, high = request_range(largest, stored, first)
        return random.SystemRandom().randint(low, high)
    return draw


class Fetch:
    """One attempt of a phone. step takes a reply and returns ignored, more, unchanged, done or failed. size is the length
    of each request, or a function that draws it."""

    def __init__(self, have=None, size=REQUEST_SIZE):
        self.draw = size if callable(size) else lambda stored, first: size
        self.have, self.data, self.digest, self.begun, self.length = have, b"", None, 0, 0
        self.result = None
        self.ask(0, ZEROS if have is None else hashlib.sha256(have).digest())

    def ask(self, offset, digest):
        self.number, self.size = os.urandom(8), self.draw(self.have is not None, not self.begun)
        self.message = request(offset, digest, self.size, self.number)
        return "more"

    def step(self, raw):
        r = parse_message(raw)
        if not r or (r.version, r.kind, r.number) != (1, 2, self.number):
            return "ignored"
        if self.have is not None and not self.begun and r.digest == hashlib.sha256(self.have).digest():
            return "unchanged"
        if r.length > MAX_LIST:
            return "failed"
        if r.digest != self.digest:
            self.begun += 1
            if r.offset or self.begun > 3:
                return "failed"
            self.digest, self.length, self.data = r.digest, r.length, b""
        if r.offset != len(self.data) or r.length != self.length or len(r.part) != min(r.length - r.offset, self.size - HEAD):
            return "failed"
        self.data += r.part
        if len(self.data) < r.length:
            return self.ask(len(self.data), self.digest)
        try:
            parse_list(self.data)
        except FormatError:
            return "failed"
        self.result = self.data
        return "done" if hashlib.sha256(self.data).digest() == self.digest else "failed"


def fetch(exchange, have=None, size=REQUEST_SIZE):
    """A complete transfer. exchange sends a request and returns the reply or None. Returns the
    list, or have if it is unchanged, and the number of requests."""
    f, count = Fetch(have, size), 0
    while True:
        count += 1
        raw = exchange(f.message)
        state = "silent" if raw is None else f.step(raw)
        if state != "more":
            break
    if state not in ("done", "unchanged"):
        raise FormatError(f"{state} after {count} requests")
    return (have if state == "unchanged" else f.result), count
