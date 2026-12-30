"""Second implementation of Bok's wire formats, written from the documents alone.

It shares no code with the product, not even the cryptographic library: AES and
ChaCha20-Poly1305 come from libcrypto, which Python itself depends on. Section
numbers refer to doc/DESIGN.md.
"""
import base64
import ctypes
import ctypes.util
import hashlib
import hmac
import ipaddress
import os
import struct
from dataclasses import dataclass

HEADER = 16
OVERHEAD = 52
PACKET, DECOY = 1, 2

# Types in the low four bits of the first byte of a Nebula packet.
HANDSHAKE, MESSAGE, RECV_ERROR, LIGHTHOUSE, TEST, CLOSE, CONTROL = range(7)
TYPE_NAMES = ("handshake", "message", "recv_error", "lighthouse", "test", "close", "control")

W_DATA = b"\x11\x00\x00\x00"
W_RELAY = b"\x11\x01\x00\x00"


def _load():
    for name in ("libcrypto.so.3", ctypes.util.find_library("crypto")):
        try:
            if name:
                return ctypes.CDLL(name)
        except OSError:
            pass
    raise RuntimeError("libcrypto (OpenSSL 3) is missing, install libssl3")


_C = _load()
_ptr, _int = ctypes.c_void_p, ctypes.c_int
for _name, _res, _args in (
    ("EVP_CIPHER_CTX_new", _ptr, []),
    ("EVP_CIPHER_CTX_free", None, [_ptr]),
    ("EVP_CIPHER_CTX_set_padding", _int, [_ptr, _int]),
    ("EVP_CIPHER_CTX_ctrl", _int, [_ptr, _int, _int, _ptr]),
    ("EVP_CipherInit_ex", _int, [_ptr, _ptr, _ptr, ctypes.c_char_p, ctypes.c_char_p, _int]),
    ("EVP_CipherUpdate", _int, [_ptr, _ptr, ctypes.POINTER(_int), ctypes.c_char_p, _int]),
    ("EVP_CipherFinal_ex", _int, [_ptr, _ptr, ctypes.POINTER(_int)]),
    ("EVP_aes_256_ecb", _ptr, []),
    ("EVP_aes_256_ctr", _ptr, []),
    ("EVP_chacha20", _ptr, []),
    ("EVP_chacha20_poly1305", _ptr, []),
):
    getattr(_C, _name).restype = _res
    getattr(_C, _name).argtypes = _args
_ECB, _CTR = _C.EVP_aes_256_ecb(), _C.EVP_aes_256_ctr()
_CHACHA, _AEAD = _C.EVP_chacha20(), _C.EVP_chacha20_poly1305()
_GET_TAG, _SET_TAG = 0x10, 0x11


def _cipher(kind, key, iv, data, encrypt=True, tag=None, additional=b""):
    """Returns the output, or (output, tag) when sealing, or None if a tag is wrong."""
    ctx = _C.EVP_CIPHER_CTX_new()
    try:
        out, n = ctypes.create_string_buffer(len(data) + 32), _int(0)
        ok = _C.EVP_CipherInit_ex(ctx, kind, None, key, iv, int(encrypt))
        _C.EVP_CIPHER_CTX_set_padding(ctx, 0)
        if tag is not None:
            ok &= _C.EVP_CIPHER_CTX_ctrl(ctx, _SET_TAG, 16, ctypes.c_char_p(tag))
        if additional:
            ok &= _C.EVP_CipherUpdate(ctx, None, ctypes.byref(n), additional, len(additional))
        ok &= _C.EVP_CipherUpdate(ctx, out, ctypes.byref(n), data, len(data))
        if ok != 1:
            raise RuntimeError("libcrypto refused an operation")
        size, rest = n.value, _int(0)
        final = _C.EVP_CipherFinal_ex(ctx, ctypes.byref(out, size), ctypes.byref(rest))
        if kind != _AEAD:
            return out.raw[:size]
        if final != 1:
            return None
        if not encrypt:
            return out.raw[:size]
        mac = ctypes.create_string_buffer(16)
        _C.EVP_CIPHER_CTX_ctrl(ctx, _GET_TAG, 16, mac)
        return out.raw[:size], mac.raw
    finally:
        _C.EVP_CIPHER_CTX_free(ctx)


def hchacha20(key, nonce16):
    """HChaCha20 from a ChaCha20 block: the key stream minus the initial state."""
    block = struct.unpack("<16I", _cipher(_CHACHA, key, nonce16, bytes(64)))
    start = struct.unpack("<4I", b"expand 32-byte k") + struct.unpack("<4I", nonce16)
    rows = block[:4] + block[12:]
    return struct.pack("<8I", *((a - b) & 0xFFFFFFFF for a, b in zip(rows, start)))


def xseal(key, nonce, plain):
    out, tag = _cipher(_AEAD, hchacha20(key, nonce[:16]), bytes(4) + nonce[16:], plain)
    return out + tag


def xopen(key, nonce, sealed):
    if len(sealed) < 16:
        return None
    return _cipher(_AEAD, hchacha20(key, nonce[:16]), bytes(4) + nonce[16:],
                   sealed[:-16], False, sealed[-16:])


def hkdf(secret, label, length):
    prk = hmac.digest(bytes(32), secret, "sha256")
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.digest(prk, block + label + bytes([i]), "sha256")
        out, i = out + block, i + 1
    return out[:length]


# --- keys, section 2.1 ---

def key_text(secret):
    return "bok1:" + base64.b64encode(secret).decode()


def parse_key(text):
    """The secret, or None. Encoding it again finds unused bits that are not zero."""
    if len(text) != 49 or not text.startswith("bok1:"):
        return None
    try:
        secret = base64.b64decode(text[5:], validate=True)
    except ValueError:
        return None
    return secret if len(secret) == 32 and key_text(secret) == text else None


class Key:
    def __init__(self, secret=None):
        self.secret = secret or os.urandom(32)
        self.text = key_text(self.secret)
        self.outer = hkdf(self.secret, b"bok1 header", 32)
        self.inner = hkdf(self.secret, b"bok1 relayed body", 32)
        self.seal_key = hkdf(self.secret, b"bok1 sealed", 32)
        self.fingerprint = hkdf(self.secret, b"bok1 fingerprint", 6).hex()

    # --- masked, sections 2.2 and 2.3 ---

    def mask(self, packet, relayed=None):
        """Masks without asking whether the packet qualifies, so tests can break rules."""
        if relayed is None:
            relayed = packet[:4] == W_RELAY
        head = _cipher(_ECB, self.outer, None, packet[:16])
        body = packet[16:]
        if relayed:
            body = _cipher(_CTR, self.inner, head[:12] + b"\0\0\0\2", body)
        return head + body

    def unmask(self, datagram):
        if len(datagram) < 32:
            return None
        head = _cipher(_ECB, self.outer, None, datagram[:16], False)
        if head[:4] == W_DATA:
            return head + datagram[16:]
        if head[:4] == W_RELAY and len(datagram) >= 64:
            body = _cipher(_CTR, self.inner, datagram[:12] + b"\0\0\0\2", datagram[16:])
            if body[:4] == W_DATA:
                return head + body
        return None

    # --- sealed, section 2.4 ---

    def seal(self, packet, dest, time, *, kind=PACKET, reserved=0, length=None,
             padding=b"", nonce=None):
        nonce = nonce or os.urandom(24)
        if isinstance(padding, int):
            padding = bytes(padding)
        length = len(packet) if length is None else length
        plain = struct.pack("!BBHII", kind, reserved, length, int(time) & 0xFFFFFFFF, dest)
        return nonce + xseal(self.seal_key, nonce, plain + packet + padding)

    def open_raw(self, datagram):
        """The authenticated plaintext, or None."""
        if len(datagram) < OVERHEAD:
            return None
        return xopen(self.seal_key, datagram[:24], datagram[24:])


@dataclass
class Decoded:
    form: str  # data, relayed, packet, decoy
    key: Key
    plain: bytes  # the Nebula packet
    nonce: bytes = b""
    time: int = 0
    dest: int = 0
    padding: bytes = b""

    @property
    def sealed(self):
        return self.form in ("packet", "decoy")

    @property
    def type(self):
        return self.plain[0] & 15 if self.plain else None

    @property
    def index(self):
        return int.from_bytes(self.plain[4:8], "big")

    @property
    def counter(self):
        return int.from_bytes(self.plain[8:16], "big")

    @property
    def is_handshake1(self):
        return self.form == "packet" and self.plain[0] == 0x10 and self.counter == 1

    def describe(self):
        if self.form in ("decoy", "data", "relayed"):
            return self.form
        name = TYPE_NAMES[self.type] if self.type < len(TYPE_NAMES) else "unknown"
        return "relayed " + "packet" if self.plain[:2] == b"\x11\x01" else name


def decode(datagram, keys):
    """What a receiver with these keys sees, None if the datagram is foreign to it."""
    for k in keys:
        plain = k.unmask(datagram)
        if plain:
            return Decoded("data" if plain[:4] == W_DATA else "relayed", k, plain)
    for k in keys:
        p = k.open_raw(datagram)
        if p is None:
            continue
        kind, reserved, length, time, dest = struct.unpack("!BBHII", p[:12])
        rest = p[12:]
        if reserved or length > len(rest):
            return None
        if (kind, length >= 16) not in ((PACKET, True), (DECOY, False)) or (kind == DECOY and length):
            return None
        return Decoded("packet" if kind == PACKET else "decoy", k, rest[:length],
                       datagram[:24], time, dest, rest[length:])
    return None


def is_tunnel_data(packet):
    """Section 2.2: the classes that must be masked. All others must be sealed."""
    return (len(packet) >= 32 and packet[:4] == W_DATA) or (
        len(packet) >= 64 and packet[:4] == W_RELAY and packet[16:20] == W_DATA)


# --- destination, section 2.5 ---

_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def canonical(addr):
    a = ipaddress.ip_address(addr)
    if a.version == 6:
        if a.ipv4_mapped:
            return a.ipv4_mapped
        if a in _NAT64:
            return ipaddress.IPv4Address(a.packed[12:])
    return a


def dest_hash(addr, port):
    a = canonical(addr)
    raw = a.packed if a.version == 6 else bytes(10) + b"\xff\xff" + a.packed
    return int.from_bytes(hashlib.sha256(raw + port.to_bytes(2, "big")).digest()[:4], "big")


# --- building Nebula packets ---

def header(kind, index=0, counter=0, subtype=0, version=1, reserved=0):
    return struct.pack("!BBHIQ", version << 4 | kind, subtype, reserved, index, counter)
