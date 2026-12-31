"""The suite's own phone with names, a model of the sections 15.9 to 15.12 of doc/DESIGN.md.

    model_phone.py REAL_LIBRARY SOCKET_DESCRIPTOR

It takes the place of libhost.py and of the library, so that the tests can be tried without the
program: test/net/run --libbok test/net/lib/model_phone.py 'names.*'. The environment variable
BOK_MODEL_FAULTS contains mistakes, separated by commas, that the tests must find. Tunnels come from
peer.py. The model is for the tests of names only: no roaming, no firewall, configurations in JSON.
Everything that is not about names comes from the real library.
"""
import faulthandler
import fcntl
import ipaddress
import json
import os
import select
import signal
import socket
import sys
import threading
import time

sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]

import enroll  # noqa: E402
import libhost  # noqa: E402
import lookup  # noqa: E402
import names  # noqa: E402
import wire  # noqa: E402
from peer import Peer  # noqa: E402

FAULTS = os.environ.get("BOK_MODEL_FAULTS", "").split(",")


def certificates(text):
    return [enroll.parse_cert(2 if label.endswith("V2") else 1, raw) for label, raw in enroll.from_pem(text)]


class Setup:
    """What bok_names and bok_check say about a configuration."""

    def __init__(self, config, pki):
        self.config, self.pki = json.loads(config), json.loads(pki)
        section = self.config.get("bok_names") or {}
        self.enabled = section.get("enabled", True)
        self.settings = names.Settings(names.lower(section.get("zone", "bok")), section.get("hosts") or {})
        if names.check_zone(self.settings.zone) == "reserved":
            raise ValueError("bok_names.zone: reserved")
        self.cert = max(certificates(self.pki["cert"]), key=lambda c: c.version)
        self.pool = names.Pool(certificates(self.pki["ca"]), (self.config.get("pki") or {}).get("blocklist") or ())
        self.own = {str(a) for a in names.addresses(self.cert)}
        self.networks = [ipaddress.ip_interface(n).network for n in self.cert.networks]
        self.hosts = [h for h in (self.config.get("lighthouse") or {}).get("hosts") or [] if h not in self.own][:16]
        self.routes = [ipaddress.ip_network(r["route"], False) for r in (self.config.get("tun") or {}).get("unsafe_routes") or [] if r.get("install", True)]
        dns = self.config.get("dns") or {}
        self.dns = {"match_domains": dns.get("search_domains"), **dns} if dns.get("enabled") else None
        zone = self.settings.zone
        self.search = [zone]
        for d in map(names.lower, (self.dns or {}).get("search_domains") or []):
            if d not in self.search and not names.is_below(d, zone) and not names.is_below(zone, d):
                self.search.append(d)
        if self.dns:
            self.servers = [s for s in self.dns["nameservers"] if s not in self.own and any(ipaddress.ip_address(s) in n for n in self.networks + self.routes)]
        else:
            self.servers = [h for h in self.hosts if any(ipaddress.ip_address(h) in n for n in self.networks)][:1]

    def table(self, lists):
        certs = [c for h, data in lists.items() if h in self.hosts for c in names.parse_list(data)[0] if self.pool.accepts(c)]
        return names.Table(self.settings, self.cert.networks, certs, self.search, not any(h in self.hosts for h in lists), FAULTS)

    def check(self):
        return {"zones": [self.settings.zone], "servers": self.servers, "search_domains": self.search,
                "hosts": [{"names": [n], "addrs": [str(a) for a in addrs]} for n, addrs in self.settings.fixed.items()]}

    def warnings(self):
        zone, out = self.settings.zone, []
        if names.check_zone(zone) == "warn":
            out.append(f"bok_names.zone: names in {zone} are never looked up on the Internet")
        if self.enabled:
            out += [f"bok_names.hosts: {n} has an address outside of the VPN and its routes" for n, addrs in self.settings.fixed.items()
                    if any(not any(a in x for x in self.networks + self.routes) for a in addrs)]
            if not self.servers:
                out.append("bok_names: dns.nameservers cannot be reached through the VPN, lookups are off" if self.dns else "bok_names: no lighthouse has an address in the VPN, lookups are off")
            if not self.dns and any(r.prefixlen == 0 for r in self.routes):
                out.append("bok_names: all traffic goes through the VPN, but lookups of other names do not")
        return out

    def result(self, lists, states=None, usable=True, tunnels=None):
        out = {"node": self.cert.fingerprint.hex(), "zones": [self.settings.zone], "hosts": [], "lighthouses": [], "stored": None}
        if not self.enabled:
            return out
        for e in self.table(lists).hosts(time.time()):
            c = e.cert
            out["hosts"].append({"names": e.names, "certificate": c and "".join(x if x.isprintable() else "\ufffd" for x in c.name), "fingerprint": c and c.fingerprint.hex(), "addrs": [str(a) for a in e.addrs],
                                 "expires": c and time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(c.not_after)), "problem": e.problem,
                                 "connected": bool({str(a) for a in names.addresses(c)} & tunnels) if c and tunnels is not None else None})
        out["lighthouses"] = [{"addr": h, "state": (states or {}).get(h, "none"), "certificates": len(names.parse_list(lists.get(h, b""))[0])} for h in self.hosts]
        out["stored"] = names.stored_text([(h, lists[h]) for h in self.hosts if h in lists]) if usable else None
        return out


class Fetching:
    """The rounds of section 15.9."""
    ALONE = (8, 30, 120, 600)  # seconds between rounds without a cause, until a lighthouse has answered or all are old

    def __init__(self, node):
        self.node, self.states, self.replied = node, {}, {}
        # silent answers although asked through a tunnel, in a row. Those that were asked so in this round. Place in ALONE
        self.silent, self.through, self.step = {}, set(), 0
        self.version, self.changed, self.begun, self.asking = 0, 0, None, set()
        self.received, self.asked = {}, {}  # bytes in the last attempt, and its beginning
        self.added, self.wanted = set(), False  # by a reload, and not answered yet. A round for bok_rebind at the end of the pause
        self.lock = threading.Condition()

    def round(self):
        """Asks all whose pause is over. Without one, no round begins."""
        now = time.monotonic()
        due = [h for h in self.node.setup.hosts if h not in self.asked or now - self.asked[h] >= self.long(h)]
        if not due:
            return
        self.begun, self.through = now, set()
        for h in due:
            if h not in self.asking:
                self.asking.add(h)
                self.asked[h], self.received[h] = now, 0
                self.states[h] = "asking"
                threading.Thread(target=self.attempt, args=(h,), daemon=True).start()

    def pause(self):
        """Seconds from the beginning of the last round to the next one."""
        if "impatient" in FAULTS:
            return 5
        return 30 if self.replied or self.through else 8

    def long(self, host):
        """The longer pause of a lighthouse that has sent much."""
        received = sum(self.received.values()) if "one pause for all" in FAULTS else self.received.get(host, 0)
        return min(300, 30 * -(-received // 16384)) if received > 16384 else 0

    @property
    def old(self):
        return {h for h, n in self.silent.items() if n >= (1 if "old at once" in FAULTS else 2)}

    def alone(self):
        """Rounds without a cause."""
        while self.node.running:
            with self.lock:
                hosts, past = set(self.node.setup.hosts), time.monotonic() - self.begun
                searching = (self.added if self.replied else hosts) & hosts
                if not self.node.setup.enabled or not hosts:
                    pass
                elif self.wanted and past >= self.pause():
                    self.wanted = False
                    self.round()
                elif searching - self.old and past >= max(self.ALONE[self.step], self.pause()):
                    self.step = min(self.step + 1, len(self.ALONE) - 1)
                    self.round()
                elif searching and not self.replied and past >= self.ALONE[-1]:
                    self.round()
            time.sleep(0.05)

    def rebind(self):
        with self.lock:
            if self.replied and not self.added:
                return self.refresh(False)
            self.step, self.wanted = 0, True
            self.silent.clear()
            self.through.clear()

    def configure(self, first):
        """After a reload. first says that the names were switched on."""
        with self.lock:
            hosts = set(self.node.setup.hosts)
            self.replied = {h: x for h, x in self.replied.items() if h in hosts}
            new = hosts - set(self.asked)
            self.added = (self.added | new) & hosts
            self.version += 1
            self.lock.notify_all()
            if self.node.setup.enabled and (first or new):
                self.step = 0
                self.round()

    def refresh(self, missing):
        """Returns what wait needs, or None if there is nothing to wait for."""
        with self.lock:
            if not self.node.setup.enabled or not self.node.running:
                return None
            now = time.monotonic()
            due = missing or not self.replied or now - max(self.replied.values()) > 3600
            if due and now - self.begun >= self.pause():
                self.round()
            return self.version if self.counted() and now < self.begun + 2 else None

    def counted(self):
        return [h for h in self.asking if h in self.replied or h not in self.old or "waits for all" in FAULTS]

    def wait(self, version):
        limit = 6 if "slow" in FAULTS else 2
        with self.lock:
            while self.version == version and self.counted() and self.node.running and (left := self.begun + limit - time.monotonic()) > 0:
                self.lock.wait(left)

    def attempt(self, host):
        inbox, size = [], min(names.REQUEST_SIZE, self.node.setup.config["bok"].get("max_datagram", 1392) - 116)
        have, end, state = self.node.lists.get(host), time.monotonic() + 120, "silent"
        asked_through = False
        f = names.Fetch(have, size if "one size" in FAULTS else names.random_size(size))
        self.node.inboxes[host] = inbox
        while time.monotonic() < end and state != "over":
            step, asked = None, time.monotonic()
            for pause in (1, 2, 4):
                if self.node.peer.of(host):
                    self.through.add(host)
                    asked_through = True
                self.node.send_names(host, f.message)
                stop = time.monotonic() + pause
                while time.monotonic() < stop and self.node.running and not step:
                    while inbox and not step:
                        raw = inbox.pop(0)
                        got = f.step(raw)
                        self.received[host] += 0 if got == "ignored" else len(raw)
                        step = None if got == "ignored" else got
                        if step in ("more", "unchanged", "done"):
                            self.replied[host] = time.monotonic()
                            self.silent.pop(host, None)
                            self.added.discard(host)
                    time.sleep(0.002)
                if step or not self.node.running:
                    break
            if step == "more" and time.monotonic() - asked < 7:
                state = "failed"  # if the time is over
                continue
            state = {"done": "current", "unchanged": "current", None: "silent"}.get(step, "failed")
            break
        with self.lock:
            if f.result is not None and state == "current":
                self.node.lists[host] = f.result
                if self.node.setup.enabled:
                    self.node.make()
                self.version += 1
                self.changed += 1
                certs, skipped = names.parse_list(f.result)
                self.node.log("INFO", "List of names changed", hosts=len(certs), lighthouse=host)
                if skipped:
                    self.node.log("WARN", "Certificates in the list of names cannot be read", count=skipped, lighthouse=host)
                self.node.to_app(b"\3" + bytes(4))
            self.states[host] = state
            self.asking.discard(host)
            if state == "silent" and asked_through and host not in self.replied:
                self.silent[host] = self.silent.get(host, 0) + 1
            self.lock.notify_all()


class Node:
    """A running node."""

    def __init__(self, setup, key, lists, tun, app, log, ended):
        self.log, self.ended = log, ended
        self.setup, self.lists, self.tun, self.app, self.running = setup, lists, tun, app, True
        self.at_start = self.device()
        self.lookups = app is not None and setup.enabled and bool(setup.servers)
        self.servers, self.inboxes, self.kept, self.waiting = setup.servers, {}, {}, 0
        # lock comes before that of the rounds, and sending is the last one: nothing else is taken with it.
        self.lock, self.writing, self.sending = threading.RLock(), threading.Lock(), threading.Lock()

        class Here:
            pass
        lab = Here()
        lab.key, lab.inside = key, lambda place, func: func()
        self.peer = Peer(lab, setup.cert, enroll.from_pem(setup.pki["key"])[0][1], names=self.from_lighthouse, packet=self.from_vpn)
        self.make()
        self.resolver = lookup.Resolver(lambda: self.table if self.setup.enabled else None, now=lambda: int(time.time()), dns=setup.dns, faults=FAULTS, start=setup.table({}) if setup.enabled else None)
        self.fetching = Fetching(self)
        for h in setup.hosts:
            threading.Thread(target=self.contact, args=(h,), daemon=True).start()
        if setup.enabled:
            self.fetching.round()
        threading.Thread(target=self.fetching.alone, daemon=True).start()
        self.threads = [threading.Thread(target=self.read_tun, daemon=True)] + ([threading.Thread(target=self.read_app, daemon=True)] if app else [])
        [t.start() for t in self.threads]

    def device(self):
        """What belongs to the tun device, and to the rules for its packets."""
        s = self.setup
        return s.enabled and (s.settings.zone, s.servers, s.search, s.dns and s.dns.get("match_domains"))

    def make(self):
        self.table = self.setup.table(self.lists)

    def contact(self, host):
        at, port = self.setup.config["static_host_map"][host][0].rsplit(":", 1)
        while self.running and not self.peer.of(host):
            self.peer.connect(at, int(port), 5)

    def send_names(self, host, message):
        t = self.peer.of(host)
        if t:
            self.peer.send_names(t, message)
        else:  # as Nebula, which keeps it until the handshake is over
            def later():
                end = time.monotonic() + 5
                while self.running and time.monotonic() < end:
                    if t := self.peer.of(host):
                        return self.peer.send_names(t, message)
                    time.sleep(0.02)
            threading.Thread(target=later, daemon=True).start()

    def from_lighthouse(self, tunnel, message):
        # One lighthouse can be asked at two addresses. The number shows to which request a reply belongs.
        senders = {str(a) for a in names.addresses(tunnel.cert)}
        for host, box in self.inboxes.items():
            if host in senders or "anybody" in FAULTS:
                box.append(message)

    def from_vpn(self, _, raw):
        p = lookup.parse_packet(raw)
        if p.protocol == 17 and not self.resolver.dns and p.src in self.servers and p.ports[0] == 53 and self.lookups and "forged" not in FAULTS:
            return
        self.write(raw)

    def write(self, raw):
        with self.writing:
            if self.running:
                try:
                    os.write(self.tun, raw)
                except OSError:
                    pass

    def to_app(self, raw):
        """Called with the lock of the rounds for a new list, and with that of the node for a query."""
        with self.sending:
            try:
                self.app.send(raw)
                return True
            except (OSError, AttributeError):
                return False

    def read_tun(self):
        while self.running:
            if not select.select([self.tun], [], [], 0.05)[0]:
                continue
            try:
                raw = os.read(self.tun, 1 << 16)
            except OSError as e:
                return self.ended(str(e))
            try:
                self.outgoing(raw)
            except Exception as e:
                print("A lookup has failed", repr(e), file=sys.stderr, flush=True)

    def outgoing(self, raw):
        p = lookup.parse_packet(raw)
        if p.dst in self.servers and self.lookups:
            if p.protocol == 17 and (p.fragment or p.flags & 1) or p.protocol == 44:
                return
            if p.protocol in (6, 17) and len(p.content) >= 4:
                port = p.ports[1]
                if p.protocol == 17 and (len(p.content) < 8 or int.from_bytes(p.content[4:6], "big") != len(p.content)):
                    return
                if p.protocol == 17 and port == 53:
                    return self.query(p, raw)
                if port == 853 or port == 53 and not self.resolver.dns:
                    out = lookup.rejection(raw)
                    return self.write(out) if out and "853" not in FAULTS else None
        self.forward(p, raw)

    def forward(self, p, raw):
        if t := self.peer.of(p.dst):
            self.peer.send(t, wire.MESSAGE, raw)

    def reply(self, p, data):
        self.write(lookup.answer_packet((p.dst, p.ports[1]), (p.src, p.ports[0]), data))

    def query(self, p, raw):
        with self.lock:
            what, content = self.resolver.ask(p.data, p)
            self.refresh(p.data, what)
            if what != "wait" or self.waiting >= 32:
                return self.act(p, raw, *(self.resolver.ask(p.data, p, waited=True) if what == "wait" else (what, content)))
            self.waiting += 1
        threading.Thread(target=self.wait, args=(p, raw), daemon=True).start()

    def refresh(self, data, what):
        if what != "reply":
            return
        try:
            m = lookup.parse(data)
            r = self.table.lookup(m.questions[0][0], time.time())
        except (lookup.DNSError, LookupError):
            return
        if r.kind != "foreign" and m.questions[0][2] == 1:
            self.fetching.refresh(False)

    def wait(self, p, raw):
        while (version := self.fetching.refresh(True)) is not None:
            self.fetching.wait(version)
            with self.lock:
                if self.resolver.ask(p.data, p)[0] != "wait":
                    break
        with self.lock:
            self.waiting -= 1
            self.act(p, raw, *self.resolver.ask(p.data, p, waited=True))

    def act(self, p, raw, what, content):
        if what == "reply":
            self.reply(p, content)
        elif what == "pass":
            self.forward(p, raw)
        elif what == "app":
            number, data, old = content
            if old:
                self.reply(old.sender, self.resolver.failed(old))
            if not self.to_app(b"\1" + number.to_bytes(4, "big") + data):
                w = self.resolver.places.pop(number % 256)[1]
                self.reply(p, self.resolver.failed(w))

    def read_app(self):
        while self.running:
            if not select.select([self.app], [], [], 0.05)[0]:
                continue
            try:
                raw = self.app.recv(1 << 16)
            except OSError:
                return
            if not raw:
                return
            if raw[0] == 2 and len(raw) >= 5:
                with self.lock:
                    out = self.resolver.answer(int.from_bytes(raw[1:5], "big"), raw[5:])
                    if out:
                        self.reply(out[0].sender, out[1])

    def tunnels(self):
        return {str(a) for t in list(self.peer.tunnels.values()) for a in names.addresses(t.cert)}

    def result(self, running=True):
        return self.setup.result(self.lists, self.fetching.states, tunnels=self.tunnels() if running else None)

    def close(self):
        self.running = False
        [t.join() for t in self.threads]
        with self.writing:
            os.close(self.tun)
        if self.app:
            self.app.close()
        self.peer.close()
        self.log(None, "")


class Phone(libhost.Host):
    """Answers the calls that concern names itself, passes on the others."""

    def __init__(self, *args):
        super().__init__(*args)
        self.node = self.last = None
        self.state, self.restart, self.reason = "stopped", False, None
        self.ended = threading.Event()

    def call(self, function, args=()):
        own = getattr(self, function, None)
        r = own(*args) if own else super().call(function, args)
        return json.dumps(r) if isinstance(r, dict) else r

    def bok_version(self):
        return {**json.loads(super().call("bok_version")), "names": 1}

    def bok_check(self, config, keys, pki):
        r = json.loads(super().call("bok_check", [config, keys, pki]))
        if "error" not in r:
            try:
                s = Setup(config, pki)
            except ValueError as e:
                return {"code": "config", "error": f"config:1: {e}"}
            r["names"] = s.check() if s.enabled else None
            r["warnings"] += [w for w in s.warnings() if w not in r["warnings"]]  # a real library with names has them
            r["certificate"]["fingerprint"] = s.cert.fingerprint.hex()
        return r

    def bok_names(self, config, pki, stored):
        if not (config or pki or stored):
            if self.state in ("running", "stopping") and self.node:
                return self.node.result()
            return self.last or {"code": "no_names", "error": "no node with names"}
        r = json.loads(super().call("bok_check", [config, wire.Key().text, pki]))
        if r.get("code") in ("config", "ca", "cert", "internal"):
            return r
        try:
            s = Setup(config, pki)
        except ValueError as e:
            return {"code": "config", "error": str(e)}
        try:
            lists, usable = {str(a): x for a, x in names.parse_text(stored).items()} if stored else {}, True
        except names.FormatError:
            lists, usable = {}, False
        return s.result(lists, usable=usable)

    def bok_start_names(self, config, keys, pki, stored, tun, log, app):
        def refuse(text):
            for fd in {tun, app} - {-1}:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if text != "a node is already running":
                self.state = "stopped"
            return text
        if self.state != "stopped":
            return refuse("a node is already running")
        self.state, self.last, self.reason = "starting", None, None
        if not self.valid(tun):
            return refuse("tun descriptor: bad file descriptor")
        if log >= 0 and not self.valid(log):
            return refuse("log descriptor: bad file descriptor")
        if app != -1:
            if not self.valid(app):
                return refuse("names descriptor: bad file descriptor")
            try:
                s = socket.socket(fileno=os.dup(app))
                good = s.family == socket.AF_UNIX and s.type == socket.SOCK_SEQPACKET
                s.close()
            except OSError:
                good = False
            if not good:
                return refuse("names descriptor: not a socket for packets")
        r = self.bok_check(config, keys, pki)
        if "error" in r:
            return refuse(r["error"])
        copy = os.dup(log) if log >= 0 else os.open("/dev/null", os.O_WRONLY)

        guard = threading.Lock()

        def write(level, text, **fields):
            nonlocal copy
            with guard:
                if level is None:
                    os.close(copy)
                    copy = None
                elif copy is not None:
                    os.write(copy, f'level={level} msg="{text}" subsystem=bok {" ".join(f"{k}={v}" for k, v in fields.items())}\n'.encode())
        try:
            lists = {str(a): x for a, x in names.parse_text(stored).items()} if stored else {}
        except names.FormatError as e:
            lists = {}
            write("WARN", "The stored names cannot be used", error=str(e))
        s = Setup(config, pki)
        sock = None
        if app != -1:
            os.set_blocking(app, False)
            fcntl.fcntl(app, fcntl.F_SETFD, fcntl.FD_CLOEXEC)
            sock = socket.socket(fileno=app)
        self.node = Node(s, wire.Key(wire.parse_key(keys.split()[0])), {h: x for h, x in lists.items() if h in s.hosts}, tun, sock, write, self.gone)
        self.ended.clear()
        self.state, self.restart = "running", False
        return None

    def bok_start(self, *args):
        self.last = None
        return super().call("bok_start", args)

    def bok_stop(self):
        if not self.node:
            return super().call("bok_stop")
        self.state = "stopping"
        n = self.node
        n.close()
        self.last, self.node, self.state = n.result(False), None, "stopped"
        self.ended.set()

    def gone(self, reason):
        """The device has disappeared."""
        self.reason = reason
        threading.Thread(target=self.bok_stop).start()

    def bok_wait(self):
        if not self.node:
            return self.reason
        self.ended.wait()
        return self.reason

    def bok_rebind(self):
        if self.node:
            self.node.fetching.rebind()

    def bok_reload(self, config, keys, pki):
        if not self.node:
            return super().call("bok_reload", [config, keys, pki])
        r = self.bok_check(config, keys, pki)
        if "error" in r:
            return r["error"]
        n, before = self.node, self.node.setup.enabled
        with n.lock:
            n.setup = Setup(config, pki)
            n.lists = {h: x for h, x in n.lists.items() if h in n.setup.hosts}
            n.make()
            for h in set(n.setup.hosts) - set(n.fetching.states):
                threading.Thread(target=n.contact, args=(h,), daemon=True).start()
            self.restart = n.device() != n.at_start
        n.fetching.configure(not before)
        return None

    def bok_status(self):
        r = json.loads(super().call("bok_status"))
        n = self.node
        r["names"] = None
        if n or self.state != "stopped":
            r["state"] = self.state
        if n:
            table = n.table.hosts(time.time()) if n.setup.enabled else []
            r["peers"] = [{"vpn_addrs": [x.vpn], "pending": False} for x in list(n.peer.tunnels.values())]
            r.update(restart_required=self.restart, names={"hosts": sum(bool(e.names) for e in table), "changed": n.fetching.changed})
        return r


if __name__ == "__main__":
    faulthandler.register(signal.SIGUSR1, all_threads=True)  # for a test that hangs
    Phone(sys.argv[1], socket.socket(fileno=int(sys.argv[2]))).run()
