"""Second implementation of the updates, written from section 17 of doc/DESIGN.md: packages, the checks of a phone,
the line of the state file, questions and answers.

All functions that create something can also create it wrongly, for tests of the other side.
"""
import dataclasses
import hashlib
import ipaddress
import os
import random
import struct
import time

import enroll
import names
from enroll import EnrollError, Opened, content, ed25519_sign, ed25519_verify, hpke_open, hpke_seal, x25519
from names import ZEROS

MAGIC, WORD = b"bokupd1\n", b"bok update 1"
HEAD, SMALLEST, LARGEST = 76, 188, 65536
DAY = 86400
# Section 17.8. Those from 16 on come from the library.
NUMBERS = {"asking": 1, "declined": 2, "unreached": 3, "storage": 4, "activation": 5, "off": 6, "other_ca": 16, "damaged": 17, "content": 18, "certificate": 19, "settings": 20}
WORDS = {n: w for w, n in NUMBERS.items()}
APP = ("asking", "declined", "unreached", "storage", "activation")


def stamp(t):
    """A time as in the results of the library."""
    return None if t is None else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


# --- package, section 17.2 ---

def header(node, created, signer, magic=MAGIC):
    return magic + node + struct.pack("!I", created) + signer


def package(ca, node, keys, config, *, cas=None, cert=None, networks=("10.20.30.7/24",), groups=("phones",), name="phone.bok", created=None,
            ephemeral=None, plain=None, inner_node=None, inner_created=None, signer=None, head=None, info=None, context=WORD, receiver=None, seed=None):
    """A correct package for the public key node, unless one of the last options changes something. ca signs."""
    created = int(time.time()) if created is None else created
    cert = cert or ca.issue(name, node, networks=networks, groups=groups)
    if plain is None:
        plain = content(inner_node or node, [ca.cert] if cas is None else cas, cert, keys, config, created if inner_created is None else inner_created)
    head = header(node, created, signer or ca.cert.fingerprint) if head is None else head
    body = head + hpke_seal(receiver or node, WORD + head if info is None else info, plain, ephemeral)
    return body + ed25519_sign(seed or ca.seed, body, context)


def resign(ca, raw):
    """The same package with a new signature behind a changed content."""
    return raw[:-64] + ed25519_sign(ca.seed, raw[:-64], WORD)


class Package:
    """The header of a package. Nothing is certain before verify."""

    def __init__(self, raw):
        if not SMALLEST <= len(raw) <= LARGEST or raw[:8] != MAGIC:
            raise EnrollError("damaged", "form")
        self.raw, self.node, self.created, self.signer = raw, raw[8:40], *struct.unpack_from("!I32s", raw, 40)

    def verify(self, cas):
        signer = next((c for c in cas if c.fingerprint == self.signer), None)
        if not signer:
            raise EnrollError("other_ca")
        if not ed25519_verify(signer.public, self.raw[:-64], self.raw[-64:], WORD):
            raise EnrollError("damaged", "signature")

    def plaintext(self, private):
        plain = hpke_open(private, WORD + self.raw[:HEAD], self.raw[HEAD:-64])
        if plain is None:
            raise EnrollError("content", "decryption")
        return plain

    def open(self, private):
        """The steps 6 to 8. The certificate in use is not known here."""
        plain = self.plaintext(private)
        try:
            o = Opened(plain + bytes(64))   # a reply has its signature there
        except (EnrollError, ValueError, KeyError, TypeError, IndexError) as e:
            raise EnrollError("content", repr(e)) from None
        fingerprints = [c.fingerprint for c in o.cas]
        if (o.hash, o.created, o.signer.fingerprint) != (self.node, self.created, self.signer) or len(set(fingerprints)) < len(fingerprints):
            raise EnrollError("content")
        if not 1 <= len(o.keys) <= 4 or len(set(o.keys)) < len(o.keys) or not 1 <= len(o.cas) <= 4 or not all(c.is_ca for c in o.cas) or "\0" in o.config or any(c.curve for c in (*o.cas, o.cert)):
            raise EnrollError("content")
        if o.cert.is_ca or not names.Pool(o.cas).accepts(o.cert) or o.cert.public != x25519(private):
            raise EnrollError("certificate")
        return o


def same_networks(a, b):
    def values(c):
        return sorted(map(ipaddress.ip_interface, c.networks), key=str), sorted(map(ipaddress.ip_interface, c.unsafe), key=str)
    return a.name == b.name and values(a) == values(b)


def judge(raw, private, present, cas, seen=0, now=None, blocked=()):
    """The table in section 17.3 up to step 9, and of step 10 the certificate. Returns the result and the opened package,
    if it is new. The result is "new", "ignored" or a word for a problem."""
    now = time.time() if now is None else now
    try:
        p = Package(raw)
        if p.node != x25519(private):
            return "damaged", None
        if p.created <= seen or p.created < present.not_before or p.created > now + DAY:
            return "ignored", None
        p.verify(cas)
        o = p.open(private)
    except EnrollError as e:
        return e.code, None
    if not same_networks(o.cert, present) or o.cert.fingerprint.hex() in blocked or not o.cert.not_before <= now <= o.cert.not_after:
        return "certificate", None
    return "new", o


# --- state file, section 17.5 ---

def content_hash(plain, created):
    """Of the plaintext with this time."""
    return hashlib.sha256(b"bok update content 1" + plain[:32] + struct.pack("!I", created) + plain[36:]).hexdigest()


# --- messages, section 17.8 ---

FIELDS = 63     # header of a question with its own fields


def question(used=0, seen=0, problem=0, when=0, offset=0, digest=ZEROS, size=300, number=None, *, kind=3, version=1):
    problem = NUMBERS[problem] if isinstance(problem, str) else problem
    raw = names.request(offset, digest, 0, number, kind=kind, version=version, rest=bytes(4) + struct.pack("!IIBI", used, seen, problem, when))
    return (raw + bytes(max(0, size - len(raw))))[:size]


@dataclasses.dataclass
class Question(names.Message):
    used: int = 0
    seen: int = 0
    problem: int = 0
    when: int = 0

    @property
    def word(self):
        return WORDS.get(self.problem, self.problem or None)


def parse_question(raw):
    """None if it is no question for an update."""
    m = names.parse_message(raw)
    if not m or (m.version, m.kind) != (1, 3) or len(raw) < FIELDS:
        return None
    return Question(*dataclasses.astuple(m), *struct.unpack_from("!IIBI", raw, 50))


def answer(data, raw, faults=()):
    """What a lighthouse answers that has the package data, or None, for the node that asks."""
    q = parse_question(raw)
    if not q:
        return None
    if data is None or int.from_bytes(data[40:44], "big") <= q.seen and "ignores seen" not in faults:
        return names.reply(q.number, 0, ZEROS, 0, kind=4)
    digest, room = hashlib.sha256(data).digest(), q.size - names.HEAD
    if "too long" in faults:
        room += 1
    if q.digest != digest:
        return names.reply(q.number, 0, digest, len(data), data[:room], kind=4)
    if q.offset == 0:
        return names.reply(q.number, 0, digest, len(data), kind=4)
    return names.reply(q.number, q.offset, digest, len(data), data[q.offset:q.offset + room], kind=4)


def question_range(largest, first):
    """The limits between which a phone draws the length of a question."""
    low, high = (126, min(350, largest)) if first else (600, largest)
    return (low if low <= high else max(names.HEAD + 1, largest // 2)), high


class Transfer:
    """One attempt of a phone. step takes a message and returns ignored, more, nothing, done, failed, damaged for a wrong
    length, or the word that check returns for the header."""

    def __init__(self, size=lambda first: 300 if first else 1100, check=lambda head: None, **fields):
        self.draw, self.check, self.fields = size, check, fields
        self.data, self.digest, self.begun, self.length, self.received = b"", None, 0, 0, 0
        self.ask(0, ZEROS)

    def ask(self, offset, digest):
        self.number, self.size = os.urandom(8), self.draw(not self.begun)
        self.message = question(**self.fields, offset=offset, digest=digest, size=self.size, number=self.number)
        return "more"

    def step(self, raw):
        r = names.parse_message(raw)
        if not r or (r.version, r.kind, r.number) != (1, 4, self.number):
            return "ignored"
        self.received += len(raw)
        if not self.begun and not r.offset and r.digest == ZEROS and not r.length and not r.part:
            return "nothing"
        if not SMALLEST <= r.length <= LARGEST:
            return "damaged"
        if r.digest != self.digest:
            self.begun += 1
            if r.offset or self.begun > 3:
                return "failed"
            self.digest, self.length, self.data = r.digest, r.length, b""
        if r.offset != len(self.data) or r.length != self.length or len(r.part) != min(r.length - r.offset, self.size - names.HEAD):
            return "failed"
        first = not self.data
        self.data += r.part
        if first and (word := self.check(self.data[:HEAD])):
            return word
        if len(self.data) < r.length:
            return self.ask(len(self.data), self.digest)
        return "done" if hashlib.sha256(self.data).digest() == self.digest else "failed"


def fetch(exchange, **options):
    """Asks through exchange, which takes a question and returns the answer or None. Returns the result, the package and
    the number of questions."""
    f, count = Transfer(**options), 0
    while True:
        count += 1
        raw = exchange(f.message)
        r = "silent" if raw is None else f.step(raw)
        if r != "more":
            return r, f.data if r == "done" else None, count


def draw(largest):
    """Draws the lengths as a phone does, for Transfer."""
    return lambda first: random.SystemRandom().randint(*question_range(largest, first))


# --- vectors, section 17.2, with the keys of section 13.10 ---

class Pattern:
    """The counting patterns of section 13.10, and what follows from them for this section."""
    node, seed, ephemeral, network = (bytes(range(i, i + 32)) for i in (0x00, 0x40, 0x60, 0x80))
    created, start, end = 1798588800, 1767225600, 2082758400
    config = "bok: {}\n"

    def __init__(self):
        self.ca = enroll.Authority("example-net", self.seed, self.start, self.end)
        self.cert = self.ca.issue("phone", x25519(self.node), self.start, self.end - 1, ["10.20.30.7/24"], ["phones"])
        # The second CA and network key, for the package with two of each.
        self.other = enroll.Authority("next-net", bytes(range(0xC0, 0xE0)), self.start, self.end)
        self.second = bytes(range(0xA0, 0xC0))

    def make(self, two=False):
        """The parts of a vector by name."""
        cas, keys = [self.ca.cert] + [self.other.cert] * two, [self.network] + [self.second] * two
        node, created = x25519(self.node), self.created + two
        head = header(node, created, self.ca.cert.fingerprint)
        plain = content(node, cas, self.cert, keys, self.config, created)
        raw = package(self.ca, node, keys, self.config, cas=cas, cert=self.cert, created=created, ephemeral=self.ephemeral)
        return {"header": head, "info": WORD + head, "plaintext": plain, "signature": raw[-64:], "package": raw, "content in the state file": bytes.fromhex(content_hash(plain, created))}


if __name__ == "__main__":      # prints the vectors in the form of section 13.10
    pattern = Pattern()
    print("second CA, version 2, next-net\n  " + pattern.other.cert.raw.hex() + "\nsecond network key\n  " + pattern.second.hex())
    for two in (False, True):
        for name, raw in pattern.make(two).items():
            text = raw.hex()
            print(f"{name}{', two of each' if two else ''}\n" + "\n".join("  " + text[i:i + 88] for i in range(0, len(text), 88)))
