"""A phone with names for the tests: the library with a real tun device, the end of the socket that
belongs to the app, programs that look up names, and lighthouses of the suite."""
import hashlib
import os
import select
import socket
import struct
import threading
import time

import lab as lab_module
import lookup
import names
import wire
from lookup import A, parse, parse_packet, query

PACKET_OUTGOING = 4
SO_TIMESTAMPNS = 35


def more_nodes(letters):
    """Makes names for further nodes known to the lab. The letter t is an attribute of the lab itself, and
    ip takes vf for a word of its own."""
    for i, name in enumerate(letters):
        lab_module.HOSTS[name], lab_module.CERTS[name] = 100 + i, "node-alpha"
    return letters


class App:
    """The app at the other end of the socket. policy gets each query and returns the answer: bytes, None
    for an answer without content, or "nothing". All messages are recorded with their time."""

    def __init__(self, t, name="app"):
        self.t, self.path = t, f"/run/{name}.app"
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.listener.bind(self.path)
        self.listener.listen(8)
        self.queries, self.news, self.strange = [], [], []  # (time, number, message), times, other messages
        self.policy, self.reading, self.socket = self.normal, True, None

    @staticmethod
    def normal(raw):
        """An answer as from a server of the network below."""
        m = parse(raw)
        found = [lookup.record(b"\xc0\x0c", A, 300, bytes([203, 0, 113, 80]))] if m.questions[0][1] == A else []
        return lookup.message(m.number, 0x8180, [raw[12:m.after_question]], found)

    def connect(self, host):
        """A new pair. Returns the number of the library's end in the other process."""
        fd = host.do("app_socket", self.path)
        self.socket = self.listener.accept()[0]
        threading.Thread(target=self._run, args=(self.socket,), daemon=True).start()
        return fd

    def _run(self, s):
        while True:
            if not self.reading:
                time.sleep(0.01)
                continue
            try:
                if not select.select([s], [], [], 0.1)[0]:
                    continue
                raw = s.recv(1 << 16) if self.reading else b"?"
            except (OSError, ValueError):
                return
            if raw == b"?":
                continue
            if not raw:
                return
            if len(raw) == 5 and raw == b"\3\0\0\0\0":
                self.news.append(time.time())
            elif len(raw) >= 17 and raw[0] == 1:
                number = int.from_bytes(raw[1:5], "big")
                self.queries.append((time.time(), number, raw[5:]))
                answer = self.policy(raw[5:])
                if answer != "nothing":
                    self.send(number, answer or b"", s)
            else:
                self.strange.append(raw)

    def send(self, number, content, s=None, kind=2):
        try:
            (s or self.socket).send(bytes([kind]) + number.to_bytes(4, "big") + content)
        except OSError:
            pass

    def names(self, since=0.0):
        """The names that the library passed on."""
        return [parse(q).questions[0][0] for at, _, q in list(self.queries) if at >= since]

    def close(self):
        self.socket.shutdown(socket.SHUT_RDWR)
        self.socket.close()


class Tap:
    """Every packet of the tun device, in both directions, with the time at which the kernel saw it. The
    thread can read it much later, when a test already waits for the next one."""

    def __init__(self, lab, place, device="tun0"):
        def opened():
            s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
            s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
            s.bind((device, 3))
            return s
        self.packets = []  # (time, whether it goes to the VPN, packet)
        self.socket = lab.inside(place, opened)
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                raw, extra, _, at = self.socket.recvmsg(1 << 16, 64)
            except OSError:
                if self.socket.fileno() < 0:
                    return
                continue
            seconds, nanoseconds = struct.unpack("qq", next(data for _, kind, data in extra if kind == SO_TIMESTAMPNS))
            self.packets.append((seconds + nanoseconds / 1e9, at[2] == PACKET_OUTGOING, raw))

    def to_phone(self, since=0.0):
        """Packets that the library wrote."""
        return [parse_packet(raw) for at, out, raw in list(self.packets) if not out and at >= since]

    def close(self):
        self.socket.close()


class Beacon:
    """A lighthouse of the suite with a list of certificates. change is called with each reply and returns
    a list of what is sent instead. delay holds back replies, old behaves as 1.0.0."""

    def __init__(self, net, number=10, certs=(), place="X", port=0, **options):
        self.net, self.vpn = net, f"10.20.30.{number}"
        networks = options.pop("networks", [f"{self.vpn}/24"])
        self.cert = net.issue(f"lighthouse{number}.bok", networks)
        self.requests, self.replies, self.tampered = [], [], []  # (time, message)
        self.change, self.delay, self.old = None, 0, False
        self.data = names.pack_list([self.cert, *certs])
        self.peer = net.peer(self.cert, place=place, port=port, names=self.handle, **options)
        self.port = self.peer.port

    def serve(self, *certs):
        self.data = names.pack_list([self.cert, *certs])

    def handle(self, tunnel, raw):
        self.requests.append((time.time(), raw))
        if self.old:
            return []
        out = names.answer(self.data, raw)
        out = [out] if self.change is None else self.change(raw, out)
        if self.delay and out:
            threading.Timer(self.delay, lambda: [self.peer.send_names(tunnel, m) for m in out]).start()
            return []
        return out

    @property
    def silent(self):
        return self.peer.silent

    @silent.setter
    def silent(self, value):
        self.peer.silent = value

    def packets(self):
        """IP packets that came through the tunnels."""
        return [parse_packet(c) for t in list(self.peer.tunnels.values()) for _, c in self.peer.got(t, wire.MESSAGE)]


class Phone:
    """A library node of a lab, by default A, with functions of section 15.11."""

    def __init__(self, t, net, beacons=(), node=None, **config):
        self.t, self.net, self.node, self.lab = t, net, node or net.lab.A, net.lab
        self.beacons, self.app, self.tap = list(beacons), App(t, self.node.name), None
        self.server = beacons[0].vpn if beacons else "10.20.30.10"
        c = self.node.config
        outside = self.lab.address("X")
        c["static_host_map"] = {b.vpn: [f"{outside}:{b.port}"] for b in beacons}
        c["lighthouse"] = {"hosts": [b.vpn for b in beacons], "interval": 5}
        c["bok_names"] = {}
        c.update(config)
        self.addresses = [n for n in self.node.cert.networks]
        self.socket = None

    @property
    def host(self):
        if not self.node.host:
            self.node.launch()
        return self.node.host

    def begin(self, stored=None, app=True, log=True, fds=None, function="bok_start_names", **change):
        """Calls bok_start_names without waiting. Returns the call and the descriptors of device and app."""
        host = self.host
        config, keys, pki = self.node.arguments()
        tun, names_fd = fds or (self.node.tun(), self.app.connect(host) if app else -1)
        more = [f"addr replace {a} dev tun0 nodad" for a in self.addresses if ":" in a]
        if more:
            self.lab.ip(self.node.name, more)
        logged = self.node.open_log() if log else -1
        arguments = [change.get("config", config), change.get("keys", keys), change.get("pki", pki)]
        tail = [stored, tun, logged, names_fd] if function == "bok_start_names" else [tun, logged]
        p = host.begin_call(function, *arguments, *tail)
        if log:
            inner = p.get

            def get(seconds=30):
                value = inner(seconds)
                host.do("close", logged)
                return value
            p.get = get
        return p, (tun, names_fd)

    def start(self, stored=None, **options):
        p, self.fds = self.begin(stored, **options)
        error = p.get()
        self.t.need(error is None, f"bok_start_names: {error}")
        self.started = time.time()
        self.tap = Tap(self.lab, self.node.name)
        self.socket = self.udp()
        return self

    def stop(self):
        p = self.host.begin_call("bok_stop")
        p.get(10)
        if self.tap:
            self.tap.close()
        return p.seconds

    def reload(self, error=None):
        self.t.equal(self.host.call("bok_reload", *self.node.arguments()), error, "bok_reload")

    def result(self):
        """The present result of bok_names."""
        r = self.host.json("bok_names", None, None, None)
        self.t.need("error" not in r, f"bok_names: {r}")
        return r

    def known(self):
        return [e["names"][0] for e in self.result()["hosts"] if e["names"]]

    def states(self):
        return [x["state"] for x in self.result()["lighthouses"]]

    def arrives(self, count, seconds=5):
        """Waits until that many names are known."""
        return self.t.wait(lambda: len(self.known()) == count, seconds, f"{count} names are known", 0.05)

    # --- programs on the phone ---

    def udp(self, family=socket.AF_INET):
        def opened():
            s = socket.socket(family, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
            return s
        return self.lab.inside(self.node.name, opened)

    def send(self, raw, server=None, port=53, s=None):
        (s or self.socket).sendto(raw, (server or self.server, port))

    def receive(self, seconds=3.0, s=None):
        s = s or self.socket
        s.settimeout(seconds)
        try:
            return s.recv(1 << 16)
        except (TimeoutError, ConnectionError):
            return None

    def ask(self, name, kind=A, seconds=3.0, raw=None, server=None, **options):
        """One lookup. Returns the parsed answer or None, with the time that it took in took."""
        s = self.udp(socket.AF_INET6 if ":" in (server or self.server) else socket.AF_INET)
        q = raw if raw is not None else query(name, kind, int.from_bytes(os.urandom(2), "big"), **options)
        begun = time.monotonic()
        self.send(q, server, s=s)
        got = self.receive(seconds, s)
        self.took, self.asked = time.monotonic() - begun, q
        s.close()
        try:
            return got and parse(got)
        except lookup.DNSError as e:
            self.t.check(False, f"a program cannot read the answer for {str(name)[:40]!r}: {e}")
            return None

    def raw(self, *packets):
        """Sends finished IP packets, as a program with its own network code would."""
        def work():
            for p in packets:
                v6 = p[0] >> 4 == 6
                s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
                s.sendto(p, (parse_packet(p).dst, 0))
                s.close()
        self.lab.inside(self.node.name, work)

    def inputs(self):
        """Different requests for the list, over all lighthouses, each with the time of its first arrival.
        Without a reply in time, the same message comes up to three times. Nebula keeps it until there is
        a tunnel, so after a handshake of more than a second the first two arrive together."""
        seen, count = {}, {}
        for b in self.beacons:
            for at, m in list(b.requests):
                seen.setdefault(m, at)
                count[m] = count.get(m, 0) + 1
        self.t.check(max(count.values(), default=0) <= 3, f"a request comes at most three times: {sorted(count.values())}")
        return [(at, names.parse_message(m)) for m, at in seen.items()]


def digest(data):
    return hashlib.sha256(data).digest()
