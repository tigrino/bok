"""A node of Nebula inside Bok's envelope, as far as the tests of the names need one: the handshake
Noise_IX_25519_AESGCM_SHA256, encrypted packets of every type, and the way through a relay.

It is phone or lighthouse, sends whatever a test wants, also to a real node that would never send
it, and keeps everything that it receives. One thread for each peer, on a socket in the network
of a lab. A lost datagram is not repeated, except in the handshake.
"""
import ctypes
import hashlib
import hmac
import ipaddress
import os
import random
import socket
import struct
import threading
import time
from dataclasses import dataclass, field

import enroll
import wire
from lab import udp_packet

NAMES = 0xB0  # subtype of a control message, section 15.6
_GCM = None


def gcm(key, counter, data, additional=b"", opened=False, start=bytes(4)):
    """AES-256-GCM as Noise uses it, with start and counter as nonce. Returns None if the tag is wrong."""
    global _GCM
    c = wire._C
    if not _GCM:
        c.EVP_aes_256_gcm.restype, c.EVP_aes_256_gcm.argtypes = ctypes.c_void_p, []
        _GCM = c.EVP_aes_256_gcm()
    if opened and len(data) < 16:
        return None
    data, tag = (data[:-16], data[-16:]) if opened else (data, None)
    ctx = c.EVP_CIPHER_CTX_new()
    try:
        out, n = ctypes.create_string_buffer(len(data) + 32), ctypes.c_int(0)
        c.EVP_CipherInit_ex(ctx, _GCM, None, key, start + struct.pack("!Q", counter), int(not opened))
        if tag:
            c.EVP_CIPHER_CTX_ctrl(ctx, wire._SET_TAG, 16, ctypes.c_char_p(tag))
        if additional:
            c.EVP_CipherUpdate(ctx, None, ctypes.byref(n), additional, len(additional))
        c.EVP_CipherUpdate(ctx, out, ctypes.byref(n), data, len(data))
        size = n.value if data else 0
        if c.EVP_CipherFinal_ex(ctx, ctypes.byref(out, size), ctypes.byref(n)) != 1:
            return None
        if opened:
            return out.raw[:size]
        mac = ctypes.create_string_buffer(16)
        c.EVP_CIPHER_CTX_ctrl(ctx, wire._GET_TAG, 16, mac)
        return out.raw[:size] + mac.raw
    finally:
        c.EVP_CIPHER_CTX_free(ctx)


class Noise:
    """The symmetric state of a handshake."""

    def __init__(self):
        self.h = self.ck = b"Noise_IX_25519_AESGCM_SHA256".ljust(32, b"\0")
        self.key, self.n = None, 0
        self.mix(b"")

    def mix(self, data):
        self.h = hashlib.sha256(self.h + data).digest()

    def derive(self, secret):
        prk = hmac.digest(self.ck, secret, "sha256")
        one = hmac.digest(prk, b"\1", "sha256")
        return one, hmac.digest(prk, one + b"\2", "sha256")

    def mix_key(self, secret):
        (self.ck, self.key), self.n = self.derive(secret), 0

    def seal(self, data):
        out = data if self.key is None else gcm(self.key, self.n, data, self.h)
        self.n += 1
        self.mix(out)
        return out

    def open(self, data):
        out = data if self.key is None else gcm(self.key, self.n, data, self.h, True)
        self.n += 1
        self.mix(data)
        return out


def _payload(cert, initiator, responder):
    """NebulaHandshake in the notation of protobuf. The public key of the certificate is left out."""
    from names import _varint
    if cert.version == 2:
        raw = enroll.der(0x30, cert.signed[:-33] + enroll.der(0x83, cert.signature))
    else:
        raw = cert.raw.replace(b"\x3a\x20" + cert.public, b"", 1)
        body = next(v for n, v in enroll._protobuf(cert.raw) if n == 1)
        body = body.replace(b"\x3a\x20" + cert.public, b"", 1)
        raw = b"\x0a" + _varint(len(body)) + body + b"\x12" + _varint(len(cert.signature)) + cert.signature
    details = b"\x0a" + _varint(len(raw)) + raw
    for n, value in ((2, initiator), (3, responder), (5, time.time_ns()), (8, cert.version)):
        if value:
            details += _varint(n << 3) + _varint(value)
    return b"\x0a" + _varint(len(details)) + details


def _read_payload(raw, public):
    fields = dict(enroll._protobuf(dict(enroll._protobuf(raw))[1]))
    c = fields[1]
    if fields.get(8) == 2:
        inner = c[2:] if c[1] < 128 else c[2 + (c[1] & 127):]
        at = len(inner) - 66  # tag, length and the 64 bytes of the signature, which can contain any bytes
        c = enroll.der(0x30, inner[:at] + enroll.der(0x82, public) + inner[at:])
        return enroll.parse_cert(2, c), fields.get(2, 0), fields.get(3, 0)
    c = enroll.parse_cert(1, c)
    c.public = public   # it is missing in the handshake
    return c, fields.get(2, 0), fields.get(3, 0)


@dataclass
class Tunnel:
    cert: object            # of the other side
    at: tuple               # address and port outside
    local: int              # index of packets to us
    remote: int
    send: bytes
    receive: bytes
    counter: int = 2        # the two messages of the handshake count
    relay: object = None    # (tunnel to the relay, its index for us)
    packets: list = field(default_factory=list)  # (time, type, subtype, content)

    @property
    def vpn(self):
        return str(ipaddress.ip_interface(self.cert.networks[0]).ip)


class Peer:
    """place is the network of the lab in which the socket is. key None means plain Nebula.

    names    is called with (tunnel, message) for each message of the kind of section 15.6 and
             returns the replies
    packet   the same for IP packets, returns IP packets
    key      one key or several. The first one is for sending
    offset   wrong clock in seconds
    silent   answers nothing at all, as if the computer was off
    loss     share of the datagrams that get lost, in each direction
    """

    def __init__(self, lab, cert, private, place="X", port=0, key="lab", names=None, packet=None, offset=0, family=4):
        self.lab, self.cert, self.private, self.key = lab, cert, private, lab.key if key == "lab" else key
        self.names, self.packet, self.offset, self.silent, self.loss = names, packet, offset, False, 0.0
        self.tunnels, self.waiting, self.answered, self.relays, self.lock = {}, {}, {}, {}, threading.RLock()
        self.networks = [ipaddress.ip_interface(n) for n in cert.networks]
        self.vpn = str(self.networks[0].ip)
        self.events = []        # (time, text) of tunnels that began
        self.accepts = None     # a function that decides about the certificate of the other side

        def opened():
            s = socket.socket(socket.AF_INET6 if family == 6 else socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
            s.bind(("", port))
            return s
        self.socket = lab.inside(place, opened)
        self.port = self.socket.getsockname()[1]
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    @property
    def key(self):
        return self.keys[0] if self.keys else None

    @key.setter
    def key(self, value):
        self.keys = value if isinstance(value, list) else [value] if value else []

    def close(self):
        """Disappears without a word."""
        self.silent = True
        try:
            self.socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.socket.close()

    # --- datagrams ---

    def put(self, packet, at):
        if self.key:
            packet = self.key.mask(packet) if wire.is_tunnel_data(packet) else self.key.seal(
                packet, wire.dest_hash(at[0].removeprefix("::ffff:"), at[1]), time.time() + self.offset)
        if random.random() < self.loss:
            return
        try:
            self.socket.sendto(packet, at[:2])
        except OSError:
            pass

    def _run(self):
        while True:
            try:
                data, at = self.socket.recvfrom(1 << 16)
            except OSError:
                return
            if not data and self.silent:
                return
            if self.silent or random.random() < self.loss:
                continue
            if self.key:
                d = wire.decode(data, self.keys)
                if not d or d.form == "decoy":
                    continue
                data = d.plain
            try:
                self.receive(data, at[:2])
            except Exception as e:  # damaged by purpose, or a mistake of the suite that must be visible
                import traceback
                traceback.print_exc()
                self.events.append((time.time(), f"error: {e!r}"))

    # --- handshake ---

    def _hello(self):
        """The first message, the same for each attempt."""
        noise, private, index = Noise(), os.urandom(32), int.from_bytes(os.urandom(4), "big") | 1
        public = enroll.x25519(private)
        noise.mix(public)
        message = public + noise.seal(self.cert.public) + noise.seal(_payload(self.cert, index, 0))
        self.waiting[index] = (noise, private)
        return index, wire.header(wire.HANDSHAKE, 0, 1) + message

    def connect(self, node, port=None, seconds=8, relay=None):
        """Opens a tunnel to a node or an address. relay is a tunnel to a relay and the VPN address behind it."""
        from lab import PORT
        at = (getattr(node, "addr", node), port or PORT)
        if self.socket.family == socket.AF_INET6 and ":" not in at[0]:
            at = ("::ffff:" + at[0], at[1])
        index, hello = self._hello()
        way = self._ask_relay(*relay) if relay else None
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.via(way, hello) if way else self.put(hello, at)
            stop = time.monotonic() + 0.4
            while time.monotonic() < stop:
                if index in self.tunnels:
                    self.tunnels[index].relay = way
                    return self.tunnels[index]
                time.sleep(0.005)
        return None

    def _handshake(self, h, at, relay):
        _, _, _, index, counter = h[0]
        body = h[1]
        if counter == 1:
            known = self.answered.get(body)
            if not known:
                known = self.answered[body] = self._respond(body, at, relay)
            self.via(relay, known) if relay else self.put(known, at)
        elif counter == 2 and index in self.waiting and index not in self.tunnels:
            noise, private = self.waiting[index]
            keep = noise.h, noise.ck, noise.key, noise.n
            theirs = body[:32]
            noise.mix(theirs)
            noise.mix_key(enroll.x25519(private, theirs))
            noise.mix_key(enroll.x25519(self.private, theirs))
            static = noise.open(body[32:80])
            plain = None
            if static:
                noise.mix_key(enroll.x25519(private, static))
                plain = noise.open(body[80:])
            if plain is None:
                noise.h, noise.ck, noise.key, noise.n = keep
                return
            cert, _, remote = _read_payload(plain, static)
            if self.accepts and not self.accepts(cert):
                return
            one, two = noise.derive(b"")
            self.tunnels[index] = Tunnel(cert, at, index, remote, one, two)

    def _respond(self, body, at, relay):
        noise, private, index = Noise(), os.urandom(32), int.from_bytes(os.urandom(4), "big") | 1
        ephemeral, static = body[:32], body[32:64]
        noise.mix(ephemeral)
        noise.open(static)
        cert, remote, _ = _read_payload(noise.open(body[64:]), static)
        public = enroll.x25519(private)
        noise.mix(public)
        noise.mix_key(enroll.x25519(private, ephemeral))
        noise.mix_key(enroll.x25519(private, static))
        out = public + noise.seal(self.cert.public)
        noise.mix_key(enroll.x25519(self.private, ephemeral))
        out += noise.seal(_payload(self.cert, remote, index))
        one, two = noise.derive(b"")
        self.tunnels[index] = Tunnel(cert, at, index, remote, two, one, relay=relay)
        self.events.append((time.time(), f"tunnel from {cert.name}"))
        return wire.header(wire.HANDSHAKE, remote, 2) + out

    # --- packets inside of a tunnel ---

    def send(self, tunnel, kind, content, subtype=0, counter=None):
        with self.lock:
            tunnel.counter += 1
            head = wire.header(kind, tunnel.remote, counter or tunnel.counter, subtype)
            raw = head + gcm(tunnel.send, counter or tunnel.counter, content, head)
        self.via(tunnel.relay, raw) if tunnel.relay else self.put(raw, tunnel.at)

    def send_names(self, tunnel, message):
        self.send(tunnel, wire.CONTROL, message, NAMES)

    def receive(self, data, at, relay=None):
        if len(data) < 16:
            return
        head, body = struct.unpack("!BBHIQ", data[:16]), data[16:]
        kind, subtype, index, counter = head[0] & 15, head[1], head[3], head[4]
        if kind == wire.HANDSHAKE:
            return self._handshake((head, body), at, relay)
        tunnel = self.tunnels.get(index)
        if (kind, subtype) == (wire.MESSAGE, 1):
            way = self.relays.get(index)
            if way and gcm(way[0].receive, counter, data[-16:], data[:-16], True) is not None:
                self.receive(data[16:-16], at, way)
            return
        if not tunnel or kind == wire.RECV_ERROR:
            return
        plain = gcm(tunnel.receive, counter, body, data[:16], True)
        if plain is None:
            return
        tunnel.packets.append((time.time(), kind, subtype, plain))
        if (kind, subtype) == (wire.TEST, 0):
            self.send(tunnel, wire.TEST, plain, 1)
        elif (kind, subtype) == (wire.CONTROL, 0):
            self._control(tunnel, plain)
        elif (kind, subtype) == (wire.CONTROL, NAMES) and self.names:
            for message in self.names(tunnel, plain) or ():
                self.send_names(tunnel, message)
        elif (kind, subtype) == (wire.MESSAGE, 0) and self.packet:
            for message in self.packet(tunnel, plain) or ():
                self.send(tunnel, wire.MESSAGE, message)

    def of(self, vpn):
        """The latest tunnel to a VPN address."""
        found = [t for t in list(self.tunnels.values()) if any(n.split("/")[0] == vpn for n in t.cert.networks)]
        return found[-1] if found else None

    def got(self, tunnel, kind, subtype=0, since=0.0):
        """Time and content of the packets of a type."""
        return [(p[0], p[3]) for p in list(tunnel.packets) if p[1:3] == (kind, subtype) and p[0] >= since]

    def exchange(self, tunnel, message, seconds=2.0):
        """Sends a message and returns the first one that comes back, or None."""
        seen = len(self.got(tunnel, wire.CONTROL, NAMES))
        self.send_names(tunnel, message)
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if len(got := self.got(tunnel, wire.CONTROL, NAMES)) > seen:
                return got[seen][1]
            time.sleep(0.002)
        return None

    def alive(self, tunnel, seconds=2.0):
        """Whether the other side answers a test. Everything sent before was handled by then."""
        content, begun, sent = os.urandom(8), time.monotonic(), 0
        # A real node can still be without the tunnel: it refuses what comes in the second of its start.
        while (now := time.monotonic()) < begun + seconds:
            if now >= begun + sent * 0.4:
                self.send(tunnel, wire.TEST, content)
                sent += 1
            if any(c == content for _, c in self.got(tunnel, wire.TEST, 1)):
                return True
            time.sleep(0.002)
        return False

    # --- relay ---

    def via(self, way, packet):
        """A packet through a relay, which can check but not read it."""
        relay, index = way
        with self.lock:
            relay.counter += 1
            head = wire.header(wire.MESSAGE, index, relay.counter, 1) + packet
            raw = head + gcm(relay.send, relay.counter, b"", head)
        self.put(raw, relay.at)

    def _address(self, number, vpn):
        from names import _varint
        a = int(ipaddress.ip_address(vpn)) | (0xFFFF << 32 if "." in vpn else 0)
        body = b"\x08" + _varint(a >> 64) + b"\x10" + _varint(a & (1 << 64) - 1)
        return _varint(number << 3 | 2) + _varint(len(body)) + body

    def _ask_relay(self, relay, vpn, seconds=8):
        from names import _varint
        index = int.from_bytes(os.urandom(4), "big") | 1
        content = b"\x08\x01\x10" + _varint(index) + self._address(6, vpn) + self._address(7, self.vpn)
        self.relays[index] = None
        end = time.monotonic() + seconds
        while time.monotonic() < end and not self.relays[index]:
            self.send(relay, wire.CONTROL, content)
            time.sleep(0.3)
        return self.relays[index]

    def _control(self, tunnel, plain):
        """The answer of a relay: type 2, our index, its index."""
        fields = dict(enroll._protobuf(plain))
        if fields.get(1) == 2 and fields.get(2) in self.relays and fields.get(3):
            self.relays[fields[2]] = (tunnel, fields[3])


def key_pair():
    private = os.urandom(32)
    return private, enroll.x25519(private)


def ip_udp(src, sport, dst, dport, data):
    return udp_packet(str(src), sport, str(dst), dport, data)
