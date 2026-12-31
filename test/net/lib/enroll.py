"""Second implementation of the enrolment formats and of the invitations, written from the
sections 13 and 14 of doc/DESIGN.md.

Both ends are here: the phone, and the computer with the CA key. All functions that create
something can also create it wrongly, for tests of the other side. Curve arithmetic is plain
Python and not constant in time, which does not matter for keys that exist only in a test.
"""
import base64
import functools
import hashlib
import hmac
import ipaddress
import os
import re
import struct
import time
from dataclasses import dataclass, field

import wire

P = 2**255 - 19


# --- X25519, RFC 7748 ---

def x25519(scalar, point=(9).to_bytes(32, "little")):
    k = int.from_bytes(scalar, "little") & ~7 & ~(1 << 255) | 1 << 254
    x1 = int.from_bytes(point, "little") & (1 << 255) - 1
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for i in reversed(range(255)):
        bit = k >> i & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a % P, b * b % P, d * a % P, c * b % P
        e = aa - bb
        x3, z3 = pow(da + cb, 2, P), x1 * pow(da - cb, 2, P) % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


# --- Ed25519 and Ed25519ctx, RFC 8032 ---

L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P


def _add(p, q):
    a, b = (p[1] - p[0]) * (q[1] - q[0]) % P, (p[1] + p[0]) * (q[1] + q[0]) % P
    c, d = 2 * p[3] * q[3] * D % P, 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % P, g * h % P, f * g % P, e * h % P


def _mul(s, p):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _add(q, p)
        p, s = _add(p, p), s >> 1
    return q


def _x(y, sign):
    xx = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - xx) % P or (not x and sign):
        return None
    return P - x if x & 1 != sign else x


_BY = 4 * pow(5, P - 2, P) % P
_BX = _x(_BY, 0)
BASE = (_BX, _BY, 1, _BX * _BY % P)


def _encode(p):
    z = pow(p[2], P - 2, P)
    x, y = p[0] * z % P, p[1] * z % P
    return (y | (x & 1) << 255).to_bytes(32, "little")


def _decode(b):
    y = int.from_bytes(b, "little")
    sign, y = y >> 255, y & (1 << 255) - 1
    x = _x(y, sign) if y < P else None
    return None if x is None else (x, y, 1, x * y % P)


def _hash(context, *parts):
    dom = b"" if context is None else b"SigEd25519 no Ed25519 collisions\0" + bytes([len(context)]) + context
    return int.from_bytes(hashlib.sha512(dom + b"".join(parts)).digest(), "little")


def _secret(seed):
    h = hashlib.sha512(seed).digest()
    return int.from_bytes(h[:32], "little") & ~7 & ~(1 << 255) | 1 << 254, h[32:]


@functools.lru_cache
def ed25519_public(seed):
    return _encode(_mul(_secret(seed)[0], BASE))


def ed25519_sign(seed, message, context=None):
    a, prefix = _secret(seed)
    public = ed25519_public(bytes(seed))
    r = _hash(context, prefix, message) % L
    point = _encode(_mul(r, BASE))
    return point + ((r + _hash(context, point, public, message) * a) % L).to_bytes(32, "little")


def ed25519_verify(public, message, signature, context=None):
    a, r, s = _decode(public), _decode(signature[:32]), int.from_bytes(signature[32:], "little")
    if a is None or r is None or s >= L or len(signature) != 64:
        return False
    return _encode(_mul(s, BASE)) == _encode(_add(r, _mul(_hash(context, signature[:32], public, message) % L, a)))


# --- HPKE, RFC 9180, base mode with the suite of section 13.5 ---

def _extract(salt, label, ikm, suite):
    return hmac.digest(salt or bytes(32), b"HPKE-v1" + suite + label + ikm, "sha256")


def _expand(prk, label, info, length, suite):
    data, out, block = length.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info, b"", b""
    for i in range(1, length // 32 + 2):
        block = hmac.digest(prk, block + data + bytes([i]), "sha256")
        out += block
    return out[:length]


def _hpke_key(dh, enc, receiver, info):
    kem, suite = b"KEM\x00\x20", b"HPKE\x00\x20\x00\x01\x00\x03"
    shared = _expand(_extract(b"", b"eae_prk", dh, kem), b"shared_secret", enc + receiver, 32, kem)
    context = b"\0" + _extract(b"", b"psk_id_hash", b"", suite) + _extract(b"", b"info_hash", info, suite)
    secret = _extract(shared, b"secret", b"", suite)
    return _expand(secret, b"key", context, 32, suite), _expand(secret, b"base_nonce", context, 12, suite)


def hpke_seal(receiver, info, plaintext, ephemeral=None):
    ephemeral = ephemeral or os.urandom(32)
    enc = x25519(ephemeral)
    key, nonce = _hpke_key(x25519(ephemeral, receiver), enc, receiver, info)
    out, tag = wire._cipher(wire._AEAD, key, nonce, plaintext)
    return enc + out + tag


def hpke_open(private, info, sealed):
    if len(sealed) < 48:
        return None
    key, nonce = _hpke_key(x25519(private, sealed[:32]), sealed[:32], x25519(private), info)
    return wire._cipher(wire._AEAD, key, nonce, sealed[32:-16], False, sealed[-16:])


# --- text form, section 13.2 ---

class EnrollError(Exception):
    def __init__(self, code, text=""):
        super().__init__(f"{code}: {text}")
        self.code = code


def to_text(word, raw, version="1"):
    return f"{word}{version}:" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def from_text(word, text):
    if len(text.encode()) > 65536:
        raise EnrollError("format", "too long")
    text = "".join(text.split())
    head, colon, body = text.partition(":")
    digits = head.removeprefix(word)
    if not colon or not head.startswith(word) or not (1 <= len(digits) <= 9 and digits.isascii() and digits.isdigit()):
        raise EnrollError("format", "prefix")
    if digits != "1":
        raise EnrollError("version")
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4), altchars=b"-_", validate=True)
    except ValueError:
        raise EnrollError("format", "base64") from None
    if to_text(word, raw) != text:
        raise EnrollError("format", "not the only form")
    return raw


# --- codes, section 13.4 ---

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def code(value, salt):
    return in_groups(hashlib.pbkdf2_hmac("sha256", value, salt, 65536)[:10])


def in_groups(raw):
    """80 bits as 16 characters in four groups."""
    n = int.from_bytes(raw, "big")
    s = "".join(ALPHABET[n >> i & 31] for i in range(75, -1, -5))
    return "-".join(s[i:i + 4] for i in range(0, 16, 4))


# --- certificates of Nebula, versions 1 and 2 ---

def der(tag, content):
    n = len(content)
    size = bytes([n]) if n < 128 else bytes([0x80 | (n.bit_length() + 7) // 8]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + size + content


def _der_items(data):
    """Pairs of tag and content. Whatever follows the last complete one is ignored."""
    at = 0
    while at + 2 <= len(data):
        tag, n, at = data[at], data[at + 1], at + 2
        if n & 0x80:
            count = n & 0x7F
            n, at = int.from_bytes(data[at:at + count], "big"), at + count
        if at + n > len(data):
            return
        yield tag, data[at:at + n]
        at += n


def _der_int(n):
    return n.to_bytes(n.bit_length() // 8 + 1, "big")


@dataclass
class Cert:
    version: int
    raw: bytes
    name: str = ""
    networks: list = field(default_factory=list)
    groups: list = field(default_factory=list)
    is_ca: bool = False
    not_before: int = 0
    not_after: int = 0
    issuer: str = ""
    public: bytes = b""
    curve: int = 0
    signature: bytes = b""
    signed: bytes = b""       # what the signature covers
    unsafe: list = field(default_factory=list)

    @property
    def fingerprint(self):
        return hashlib.sha256(self.raw if self.version == 1 else self.signed + self.signature).digest()

    @property
    def code(self):
        return code(self.fingerprint, b"bok enroll ca check 1")

    @property
    def pem(self):
        return to_pem("NEBULA CERTIFICATE" + (" V2" if self.version == 2 else ""), self.raw)


def to_pem(label, raw):
    b = base64.b64encode(raw).decode()
    return f"-----BEGIN {label}-----\n" + "".join(b[i:i + 64] + "\n" for i in range(0, len(b), 64)) + f"-----END {label}-----\n"


def from_pem(text):
    """Pairs of label and content of all blocks."""
    out, label, body = [], None, []
    for line in text.splitlines():
        if line.startswith("-----BEGIN "):
            label, body = line[11:-5], []
        elif line.startswith("-----END "):
            out.append((label, base64.b64decode("".join(body))))
        else:
            body.append(line.strip())
    return out


def _address(raw):
    return f"{ipaddress.ip_address(raw[:-1])}/{raw[-1]}"


def parse_cert(version, raw):
    c = Cert(version, raw)
    if version == 2:
        fields = dict(_der_items(next(_der_items(raw))[1]))
        details = der(0xA0, fields[0xA0])
        c.curve, c.public, c.signature = fields.get(0x81, b"\0")[0], fields[0x82], fields[0x83]
        c.signed = details + bytes([c.curve]) + c.public
        for tag, v in _der_items(fields[0xA0]):
            if tag == 0x80:
                c.name = v.decode()
            elif tag in (0xA1, 0xA2):
                (c.networks if tag == 0xA1 else c.unsafe).extend(_address(x) for _, x in _der_items(v))
            elif tag == 0xA3:
                c.groups = [x.decode(errors="surrogateescape") for _, x in _der_items(v)]
            elif tag == 0x84:
                c.is_ca = v != b"\0"
            elif tag in (0x85, 0x86):
                setattr(c, "not_before" if tag == 0x85 else "not_after", int.from_bytes(v, "big"))
            elif tag == 0x87:
                c.issuer = v.hex()
        return c
    outer = dict((n, v) for n, v in _protobuf(raw))
    c.signed, c.signature = outer[1], outer[2]
    addresses, subnets = [], []
    for n, v in _protobuf(outer[1]):
        if n == 1:
            c.name = v.decode()
        elif n == 2:
            addresses += [_varint(v, i) for i in _starts(v)] if isinstance(v, bytes) else [v]
        elif n == 3:
            subnets += [_varint(v, i) for i in _starts(v)] if isinstance(v, bytes) else [v]
        elif n == 4:
            c.groups.append(v.decode())
        elif n in (5, 6, 7, 8, 9, 100):
            v = v.hex() if n == 9 else bool(v) if n == 8 else v
            setattr(c, {5: "not_before", 6: "not_after", 7: "public", 8: "is_ca", 9: "issuer", 100: "curve"}[n], v)
    c.networks, c.unsafe = ([f"{ipaddress.ip_address(a)}/{m.bit_count()}" for a, m in zip(x[::2], x[1::2])] for x in (addresses, subnets))
    return c


def _starts(data):
    at = 0
    while at < len(data):
        yield at
        while data[at] & 0x80:
            at += 1
        at += 1


def _varint(data, at):
    n = shift = 0
    while True:
        n |= (data[at] & 0x7F) << shift
        if not data[at] & 0x80:
            return n
        at, shift = at + 1, shift + 7


def _protobuf(data):
    at = 0
    while at < len(data):
        key = _varint(data, at)
        while data[at] & 0x80:
            at += 1
        at += 1
        value = _varint(data, at)
        while data[at] & 0x80:
            at += 1
        at += 1
        if key & 7 == 2:
            value, at = data[at:at + value], at + value
        yield key >> 3, value


class Authority:
    """A CA of Nebula with its key."""

    def __init__(self, name="example-net", seed=None, start=None, end=None, cert=None):
        self.seed = seed or os.urandom(32)
        self.public = ed25519_public(self.seed)
        now = int(time.time())
        self.cert = cert or self.issue(name, self.public, start or now - 3600, end or now + 10 * 365 * 86400, ca=True)

    @classmethod
    def load(cls, crt, key):
        """From the files of bok-cert."""
        with open(crt) as f:
            label, raw = from_pem(f.read())[0]
        with open(key) as f:
            private = from_pem(f.read())[0][1]
        return cls(seed=private[:32], cert=parse_cert(2 if label.endswith("V2") else 1, raw))

    def issue(self, name, public, start=None, end=None, networks=(), groups=(), ca=False, curve=0, signature=None,
              issuer=None, extra=b"", details=b"", unsafe=()):
        """A certificate of version 2. extra and details add bytes behind the fields."""
        now = int(time.time())
        # By default inside the validity of the CA, which itself has none around it.
        around = None if ca else self.cert
        start = start or (max(now - 300, around.not_before) if around else now - 300)
        end = end or (min(now + 365 * 86400, around.not_after) if around else now + 365 * 86400)

        def addresses(tag, values):
            if not values:
                return b""
            nets = [ipaddress.ip_interface(n) for n in values]
            return der(tag, b"".join(der(4, n.packed + bytes([n.network.prefixlen])) for n in nets))
        body = der(0x80, name.encode()) + addresses(0xA1, networks) + addresses(0xA2, unsafe)
        if groups:
            body += der(0xA3, b"".join(der(0x0C, g.encode(errors="surrogateescape")) for g in groups))
        if ca:
            body += der(0x84, b"\xff")
        body += der(0x85, _der_int(start)) + der(0x86, _der_int(end))
        if not ca or issuer:
            body += der(0x87, issuer or self.cert.fingerprint)
        d = der(0xA0, body + details)
        signature = signature or ed25519_sign(self.seed, d + bytes([curve]) + public)
        return parse_cert(2, der(0x30, d + (der(0x81, bytes([curve])) if curve else b"") + der(0x82, public) + der(0x83, signature) + extra))

    @property
    def key_pem(self):
        return to_pem("NEBULA ED25519 PRIVATE KEY", self.seed + self.public)


# --- request and state, sections 13.3 and 13.8 ---

class Request:
    """What the administrator sees of a request."""

    def __init__(self, raw):
        self.raw, self.text = raw, to_text("bokreq", raw)
        self.node, self.encryption = raw[:32], raw[32:64]
        self.name = raw[65:].decode(errors="replace")
        self.hash = hashlib.sha256(b"bok enroll request 1" + raw).digest()

    @classmethod
    def parse(cls, text):
        raw = from_text("bokreq", text)
        if len(raw) < 66 or len(raw) != 65 + raw[64]:
            raise EnrollError("format", "length")
        return cls(raw)

    @property
    def code(self):
        return code(self.hash, b"bok enroll request check 1")


class Phone:
    def __init__(self, name="phone", node=None, encryption=None, existing=False):
        self.name, self.existing = name, existing
        self.node, self.encryption = node or os.urandom(32), encryption or os.urandom(32)
        n = name if isinstance(name, bytes) else name.encode()
        self.request = Request(x25519(self.node) + x25519(self.encryption) + bytes([len(n) & 255]) + n)

    @classmethod
    def from_state(cls, text):
        raw = from_text("bokstate", text)
        if len(raw) < 67 or raw[0] > 1 or len(raw) != 66 + raw[65]:
            raise EnrollError("internal", "state")
        return cls(raw[66:].decode(), raw[1:33], raw[33:65], bool(raw[0]))

    @property
    def state(self):
        n = self.name.encode()
        return to_text("bokstate", bytes([self.existing]) + self.node + self.encryption + bytes([len(n)]) + n)

    @property
    def node_pem(self):
        return to_pem("NEBULA X25519 PRIVATE KEY", self.node)

    def open(self, reply):
        """Opens a reply and checks everything that does not need the known CA."""
        raw = from_text("bokrep", reply)
        if len(raw) < 56:
            raise EnrollError("format", "short")
        if raw[:8] != self.request.hash[:8]:
            raise EnrollError("other_device")
        plain = hpke_open(self.encryption, b"bok enroll reply 1" + self.request.hash, raw[8:])
        if plain is None:
            raise EnrollError("format", "decryption")
        o = Opened(plain)
        if o.hash != self.request.hash:
            raise EnrollError("other_device")
        o.verify(b"bok enroll reply 1", self.request.node)
        return o


# --- reply, section 13.5 ---

class Opened:
    """The parsed content of a reply, or of an invitation. There, hash is the private node key."""

    def __init__(self, plain):
        self.plain = plain
        try:
            self.hash, self.created, count = struct.unpack_from("!32sIB", plain)
            at, certs = 37, []
            for _ in range(count + 1):
                version, n = struct.unpack_from("!BH", plain, at)
                certs.append(parse_cert(version, plain[at + 3:at + 3 + n]))
                at += 3 + n
            *self.cas, self.cert = certs
            self.keys = [plain[at + 1 + 32 * i:at + 33 + 32 * i] for i in range(plain[at])]
            self.config = plain[at + 1 + 32 * plain[at]:-64].decode()
            self.signer = next(c for c in self.cas if c.fingerprint.hex() == self.cert.issuer)
        except (struct.error, LookupError, StopIteration, UnicodeDecodeError) as e:
            raise EnrollError("format", repr(e)) from None

    def verify(self, context, node):
        """The signature, and that the certificate belongs to the public node key."""
        if not ed25519_verify(self.signer.public, self.plain[:-64], self.plain[-64:], context):
            raise EnrollError("other_ca", "signature")
        if self.cert.public != node or self.cert.is_ca:
            raise EnrollError("format", "certificate")
        if self.cert.version == 2 and not ed25519_verify(self.signer.public, self.cert.signed, self.cert.signature):
            raise EnrollError("format", "signature of the certificate")


def content(request_hash, cas, cert, keys, config, created=None, *, ca_count=None, key_count=None):
    """The content before the signature. The counts can be wrong on purpose."""
    created = int(time.time()) if created is None else created
    out = struct.pack("!32sIB", request_hash, created, len(cas) if ca_count is None else ca_count)
    for c in (*cas, cert):
        out += struct.pack("!BH", c.version, len(c.raw)) + c.raw
    out += bytes([len(keys) if key_count is None else key_count]) + b"".join(keys)
    return out + (config.encode() if isinstance(config, str) else config)


def seal(request, plaintext, *, tag=None, info=None, ephemeral=None):
    """Encrypts signed content for the phone of a request."""
    info = b"bok enroll reply 1" + request.hash if info is None else info
    return to_text("bokrep", (tag or request.hash[:8]) + hpke_seal(request.encryption, info, plaintext, ephemeral))


def sign_content(authority, text, context=b"bok enroll reply 1"):
    return text + ed25519_sign(authority.seed, text, context)


def reply(request, authority, keys, config, *, cas=None, cert=None, networks=("10.20.30.7/24",), groups=(), name=None, created=None):
    """A correct reply."""
    cert = cert or authority.issue(name or request.name, request.node, networks=networks, groups=groups)
    return seal(request, sign_content(authority, content(request.hash, cas or [authority.cert], cert, keys, config, created)))


# --- invitation, section 14.2 ---

INVITE = b"bok invite 1"


def new_password():
    return in_groups(os.urandom(10))


def _file_key(password, salt):
    typed = "".join(password.split()).replace("-", "").upper().translate(str.maketrans("OIL", "011"))
    if len(typed) != 16 or set(typed) - set(ALPHABET):
        raise EnrollError("password_wrong", "form")
    return hashlib.pbkdf2_hmac("sha256", typed.encode(), b"bok invite file 1" + salt, 65536)


def pack_invitation(plaintext, password=None, *, salt=None, form=None, additional=None):
    """The text of signed content, encrypted if there is a password."""
    if password is None:
        return to_text("bokinv", bytes([form or 0]) + plaintext)
    salt, form = salt or os.urandom(16), bytes([1 if form is None else form])
    out, tag = wire._cipher(wire._AEAD, _file_key(password, salt), bytes(12), plaintext, additional=form if additional is None else additional)
    return to_text("bokinv", form + salt + out + tag)


def invitation(node, authority, keys, config, password=None, *, cas=None, cert=None, networks=("10.20.30.7/24",), groups=(), name="phone", created=None):
    """A correct invitation for the private key node."""
    cert = cert or authority.issue(name, x25519(node), networks=networks, groups=groups)
    return pack_invitation(sign_content(authority, content(node, cas or [authority.cert], cert, keys, config, created), INVITE), password)


def open_invitation(text, scanned, password=None, known=None):
    """known contains fingerprints of CAs. The order is that of the table in section 14.2."""
    raw = from_text("bokinv", text)
    if not raw or raw[0] > 1 or raw[0] == 1 and len(raw) < 33:
        raise EnrollError("format", "form")
    plain = raw[1:]
    if raw[0] == 0 and not scanned:
        raise EnrollError("not_encrypted")
    if raw[0] == 1:
        if not password:
            raise EnrollError("password_needed")
        plain = wire._cipher(wire._AEAD, _file_key(password, raw[1:17]), bytes(12), raw[17:-16], False, raw[-16:], raw[:1])
        if plain is None:
            raise EnrollError("password_wrong")
    o = Opened(plain)
    if known is not None and o.signer.fingerprint not in known:
        raise EnrollError("other_ca")
    o.verify(INVITE, x25519(o.hash))
    return o


# --- parts for the QR codes, section 14.4 ---

PART = re.compile(f"bokpart1:([{ALPHABET}]{{4}}):([1-9][0-9]?)/([1-9][0-9]?):([!-~]{{1,84}})")


def split_parts(text, ident="7K3M"):
    pieces = [text[i:i + 84] for i in range(0, len(text), 84)]
    return [f"bokpart1:{ident}:{i}/{len(pieces)}:{p}" for i, p in enumerate(pieces, 1)]


class Collector:
    """The receiver. add returns the text as soon as all parts are there."""

    def __init__(self):
        self.of, self.parts = None, {}

    def add(self, part):
        m = PART.fullmatch(part)
        if not m or not int(m[2]) <= int(m[3]) <= 64:
            raise EnrollError("format", f"part {part[:30]!r}")
        if self.of != (m[1], int(m[3])):
            self.of, self.parts = (m[1], int(m[3])), {}
        self.parts[int(m[2])] = m[4]
        if len(self.parts) == self.of[1]:
            return "".join(self.parts[i] for i in sorted(self.parts))
