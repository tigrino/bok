"""Isolated networks with real nodes, one switch, and an attacker.

Runs as root of an unprivileged user namespace, with its own network, mount and process
namespaces. Nothing here touches the interfaces or files of the host.
"""
import copy
import ipaddress
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

import wire
from capture import Capture
from harness import Abort

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 23817

# The documentation networks are not globally routable for Bok, the other two are. They
# belong to the AS112 project and RFC 7534, no private party, and stay inside the lab.
NETS = {"doc": ("192.0.2.{}/24", "2001:db8::{:x}/64"),
        "pub": ("192.31.196.{}/24", "2620:4f:8000::{:x}/64")}
HOSTS = {"L": 10, "A": 1, "B": 2, "R": 3, "C": 4, "X": 66}
CERTS = {"L": "node-lighthouse", "A": "node-alpha", "B": "node-bravo", "R": "node-relay",
         "C": "node-charlie"}


def sh(command, check=True):
    r = subprocess.run(command, shell=True, capture_output=True, text=True)
    if check and r.returncode:
        raise Abort(f"{command}\n{r.stderr}")
    return r.stdout


def merge(base, extra):
    for k, v in extra.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            merge(base[k], v)
        else:
            base[k] = v
    return base


class Node:
    def __init__(self, lab, name, net, family, plain):
        self.lab, self.name, self.t = lab, name, lab.t
        self.addr = lab.address(name, net, family)
        self.plain = plain
        self.binary = lab.t.nebula if plain else lab.t.bok
        self.vpn = f"10.20.30.{HOSTS[name]}"
        self.dir = lab.t.dir
        self.proc = self.pid = None
        self.offset = None      # wrong clock in seconds, None for the normal clock
        self.config_path = f"{self.dir}/{name}.yml"
        self.key_path = f"{self.dir}/{name}.keys"
        self.log_path = f"{self.dir}/{name}.log"
        self.socket = f"/run/{name}.sock"
        self.keys = [lab.key]
        self.config = {}
        self.starts = 0

    def defaults(self, lighthouse, relay, relays):
        v6 = ":" in self.addr
        t = self.t
        cert = f"{t.pki}/{CERTS[self.name]}"
        c = {
            "pki": {"ca": f"{t.pki}/ca.crt", "cert": cert + ".crt", "key": cert + ".key"},
            "static_host_map": {},
            "lighthouse": {"am_lighthouse": lighthouse is self, "interval": 5, "hosts": []},
            "listen": {"host": "::" if v6 else "0.0.0.0", "port": PORT},
            "punchy": {"punch": True, "respond": True},
            "relay": {"am_relay": relay, "use_relays": True},
            "tun": {"dev": "vpn0"},
            "logging": {"level": "info"},
            "local_api": {"control": {"socket": self.socket}},
            "firewall": {d: [{"port": "any", "proto": "any", "host": "any"}]
                         for d in ("outbound", "inbound")},
        }
        if lighthouse is not self and lighthouse:
            c["static_host_map"] = {lighthouse.vpn: [endpoint(lighthouse.addr, PORT)]}
            c["lighthouse"]["hosts"] = [lighthouse.vpn]
            if relays:
                c["relay"]["relays"] = [r.vpn for r in relays]
        if not self.plain:
            c["bok"] = {"key_file": self.key_path}
        self.config = c

    def write(self):
        """The configuration is written as JSON, which is also YAML."""
        # Plain Nebula would only warn about a section it does not know.
        config = {k: v for k, v in self.config.items() if k != "bok" or not self.plain}
        self.t.write(f"{self.name}.yml", json.dumps(config, indent=1))
        if not self.plain:
            for k in self.keys:
                self.t.add_key(k)
            self.t.write(f"{self.name}.keys", "".join(k.text + "\n" for k in self.keys))

    # --- the process ---

    def start(self, wait=True, prefix=()):
        self.write()
        self.starts += 1
        command = ["ip", "netns", "exec", self.name, *prefix]
        pid_path = f"/run/{self.name}.pid"
        if self.offset is not None:
            self.set_clock(self.offset)
            if os.path.exists(pid_path):
                os.unlink(pid_path)
            command += [sys.executable, f"{HERE}/clock.py", f"/run/{self.name}.offset", pid_path]
        with open(self.log_path, "ab") as log:
            self.proc = subprocess.Popen([*command, self.binary, "-config", self.config_path],
                                         stdout=log, stderr=subprocess.STDOUT)
        self.pid = self.proc.pid
        if self.offset is not None:
            self.t.need(self.t.wait(lambda: os.path.exists(pid_path), 8, "clock.py started", 0.02),
                        f"{self.name} runs with a wrong clock")
            with open(pid_path) as f:
                self.pid = int(f.read())
        if wait:
            self.ready()

    def ready(self, seconds=15):
        def answers():
            if self.proc.poll() is not None:
                raise Abort(f"node {self.name} ended with code {self.proc.returncode}, see its log:\n"
                            + self.log()[-1500:])
            return self.ctl("version").returncode == 0
        self.t.need(self.t.wait(answers, seconds, f"node {self.name} is ready", 0.05),
                    f"node {self.name} did not start")

    def set_clock(self, offset, slept=0):
        """A clock step for a node that was started with an offset. slept moves CLOCK_BOOTTIME."""
        self.offset = offset
        path = f"/run/{self.name}.offset"
        # One write of constant length, so the reader never sees a half value.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
        os.pwrite(fd, f"{offset:<+31.3f} {slept:<+31.3f} ".encode(), 0)
        os.close(fd)

    def now(self):
        return time.time() + (self.offset or 0)

    def send_signal(self, number):
        os.kill(self.pid, number)

    def kill(self):
        """A crash."""
        self.send_signal(signal.SIGKILL)
        self.proc.wait(10)

    def stop(self, number=signal.SIGTERM, seconds=15):
        """A clean end. Returns the exit code."""
        if self.proc.poll() is None:
            self.send_signal(number)
        try:
            return self.proc.wait(seconds)
        except subprocess.TimeoutExpired:
            self.t.check(False, f"node {self.name} did not stop within {seconds} s")
            self.kill()
            return None

    def reload(self, wait=True):
        """SIGHUP. Returns once the log says that Bok took part in the reload."""
        self.write()
        before = len(self.log())
        self.send_signal(signal.SIGHUP)
        if wait:
            self.t.wait(lambda: re.search("Disguise settings reloaded|bok section cannot be used",
                                          self.log()[before:]), 10, f"reload of {self.name}", 0.02)
        return self.log()[before:]

    def ctl(self, *command, client=None):
        return self.t.run(client or self.binary, "ctl", "-socket", self.socket, *command)

    def status(self):
        r = self.ctl("bok-status", "-json")
        self.t.need(r.returncode == 0, f"bok-status on {self.name}: code {r.returncode} {r.err}")
        return json.loads(r.out)

    def counters(self):
        s = self.status()
        return {**s["counters"], **{"key." + k["fingerprint"]: k["received"] for k in s["keys"]}}

    def log(self):
        try:
            with open(self.log_path, errors="replace") as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def grep(self, pattern, since=0):
        return [x for x in self.log()[since:].splitlines() if re.search(pattern, x)]

    def memory(self):
        """Resident memory in MiB."""
        with open(f"/proc/{self.pid}/status") as f:
            return int(re.search(r"VmRSS:\s+(\d+)", f.read())[1]) / 1024

    # --- traffic through the tunnel ---

    def sh(self, command, check=True):
        return sh(f"ip netns exec {self.name} {command}", check)

    def ping(self, to, seconds, interval=0.2, size=56, options=""):
        """Arrival times of the replies."""
        vpn = to if isinstance(to, str) else to.vpn
        # timeout sends SIGINT, so that ping also reports what is still in its buffer.
        out = self.sh(f"timeout -s INT {seconds} ping -D -n {options} -i {interval} -s {size} {vpn}", False)
        return [float(m) for m in re.findall(r"^\[([\d.]+)\] \d+ bytes from", out, re.M)]

    def serve(self, port=9000):
        """A receiver for transfer.py. It ends with the test's process namespace."""
        subprocess.Popen(["ip", "netns", "exec", self.name, sys.executable, f"{HERE}/transfer.py",
                          "serve", str(port)])
        time.sleep(0.4)

    def transfer(self, to, size, port=9000):
        """Sends data over TCP. Returns ok if all of it arrived unchanged."""
        return self.sh(f"timeout 90 {sys.executable} {HERE}/transfer.py file {to.vpn} {port} {size}",
                       False).strip()

    def speed(self, to, seconds, port=9000):
        """TCP throughput in Mbit/s."""
        return int(self.sh(f"{sys.executable} {HERE}/transfer.py send {to.vpn} {port} {seconds}"))

    def ping_until_stopped(self, to, interval=0.05):
        """Starts pings. The returned function ends them and gives the times of the replies."""
        p = subprocess.Popen(["ip", "netns", "exec", self.name, "ping", "-D", "-n", "-i", str(interval), to.vpn],
                             stdout=subprocess.PIPE, text=True)
        reader = Background(p.stdout.read)

        def stop():
            p.send_signal(signal.SIGINT)
            p.wait()
            return [float(m) for m in re.findall(r"(?m)^\[([\d.]+)\] \d+ bytes from", reader.join())]
        return stop

    def ping_background(self, *args, **kwargs):
        return Background(lambda: self.ping(*args, **kwargs))


class Background:
    def __init__(self, func):
        self.value, self.error = None, None
        self._func = func
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        try:
            self.value = self._func()
        except Exception as e:  # handed over to the waiting thread
            self.error = e

    def join(self):
        self._thread.join()
        if self.error:
            raise self.error
        return self.value


def endpoint(addr, port):
    return f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"


def gap(times, start=None, end=None):
    """The longest time without a reply."""
    points = sorted([x for x in (start, end) if x is not None] + list(times))
    return max((b - a for a, b in zip(points, points[1:])), default=float("inf"))


class Lab:
    """nodes: names from HOSTS, the first one is the lighthouse if it is L.

    net       "doc" or "pub", see NETS
    family    4 or 6, for the outer network
    library   nodes that run libbok.so in another process instead of the program
    isolated  nodes that cannot reach each other directly
    plain     nodes that run plain Nebula, or True for all
    both_families  nodes have an IPv4 and an IPv6 address. Otherwise only the one of family,
              because Nebula tells its peers all addresses, and they would use them
    """

    def __init__(self, t, nodes="LAB", net="doc", family=4, isolated="", plain="", mtu=1500, capture=True,
                 both_families=False, library=""):
        self.t, self.net, self.family, self.mtu = t, net, family, mtu
        families = (4, 6) if both_families else (family,)
        t.lab = self
        self.key = wire.Key()
        self.nodes, self.namespaces, self.sinks = {}, [], []
        sh("mount -t tmpfs -o mode=755 tmpfs /run && ip link set lo up && ip link add br0 type bridge && "
           f"ip link set br0 mtu {mtu} up")
        self.capture = Capture() if capture else None
        for n in nodes + "X":
            # The attacker has an address in every network.
            mine = [NETS[k][f == 6] for k in NETS for f in (4, 6) if n == "X" or (k == net and f in families)]
            self.connect(n, mine, n in isolated)
        for n in nodes:
            kind = Node
            if n in library:
                from library import LibraryNode as kind
            self.nodes[n] = node = kind(self, n, net, family, plain is True or n in plain)
            setattr(self, n, node)
        lighthouse, relay = self.nodes.get("L"), self.nodes.get("R")
        for n, node in self.nodes.items():
            node.defaults(lighthouse, node is relay, [relay] if relay and node is not relay else [])
        self.attacker = self.address("X", net, family)

    def address(self, name, net=None, family=None):
        return NETS[net or self.net][(family or self.family) == 6].format(HOSTS[name]).split("/")[0]

    def connect(self, name, addresses, isolated=False):
        """One network namespace with a cable to the switch."""
        sh(f"ip netns add {name} && ip link add v{name} mtu {self.mtu} type veth peer name e0 "
           f"mtu {self.mtu} netns {name} && ip link set v{name} master br0 up")
        # Hosts without IPv6 pass that setting on to new namespaces.
        sh(f"ip netns exec {name} sh -c 'cd /proc/sys/net/ipv6/conf 2>/dev/null && "
           "echo 0 >all/disable_ipv6 && echo 0 >default/disable_ipv6 && echo 0 >e0/disable_ipv6 && "
           "echo 0 >e0/accept_dad; true'")
        batch = ["link set lo up", "link set e0 up"]
        batch += [f"addr add {a.format(HOSTS[name])} dev e0{' nodad' if ':' in a else ''}" for a in addresses]
        subprocess.run(["ip", "-n", name, "-batch", "-"], input="\n".join(batch), text=True,
                       capture_output=True, check=True)
        if isolated:
            sh(f"bridge link set dev v{name} isolated on")
        self.namespaces.append(name)

    def configure(self, extra=None, **per_node):
        """Merges options into the configuration of all nodes, or of single ones."""
        for n, node in self.nodes.items():
            merge(node.config, copy.deepcopy(extra or {}))
            merge(node.config, copy.deepcopy(per_node.get(n, {})))
        return self

    def public(self, *names):
        """Sets public_addrs to the node's own address."""
        for n in names:
            self.nodes[n].config["bok"]["public_addrs"] = [self.nodes[n].addr]
        return self

    def start(self, names=None):
        """The lighthouse first, the others then find it on the first attempt."""
        nodes = [self.nodes[n] for n in names or self.nodes]
        for n in nodes:
            n.start(wait=n is nodes[0])
        for n in nodes[1:]:
            n.ready()
        return self

    def connected(self, a, b, seconds=15):
        """Pings until a reply arrives. Returns whether one did."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if a.ping(b, 1.2, 0.2):
                return True
        return False

    def flood(self, mode, node, *arguments, processes=3, input=None):
        """Runs flood.py in several processes on the attacker's machine. join() gives the total."""
        command = ["ip", "netns", "exec", "X", sys.executable, "-B", f"{HERE}/flood.py", mode, node.addr,
                   str(PORT), *map(str, arguments)]
        running = [subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
                   for _ in range(processes)]
        return Background(lambda: sum(int(p.communicate(input)[0] or 0) for p in running))

    # --- the attacker ---

    def _inside(self, name, func):
        """Runs func in the network of a node, on a thread of its own."""
        def work():
            fd = os.open(f"/run/netns/{name}", os.O_RDONLY)
            os.setns(fd, os.CLONE_NEWNET)
            os.close(fd)
            return func()
        return Background(work).join()

    def inside(self, name, func):
        return self._inside(name, func)

    def ip(self, name, commands):
        r = subprocess.run(["ip", "-n", name, "-batch", "-"], input="\n".join(commands), text=True,
                           capture_output=True)
        self.t.need(r.returncode == 0, f"ip in {name}: {r.stderr}")

    def dns(self, answers):
        """A DNS server on the attacker's machine. answers contains the IPv4 addresses for each
        name. The order changes with every answer. Returns the list of names that were asked for."""
        asked = []

        def serve(s):
            while True:
                try:
                    q, peer = s.recvfrom(4096)
                except OSError:
                    return
                labels, at = [], 12
                while q[at]:
                    labels.append(q[at + 1:at + 1 + q[at]].decode(errors="replace"))
                    at += q[at] + 1
                name, kind = ".".join(labels), int.from_bytes(q[at + 1:at + 3], "big")
                found = answers.get(name, []) if kind == 1 else []
                asked.append(name)
                turn = len(asked) % len(found) if found else 0
                records = b"".join(b"\xc0\x0c\0\1\0\1\0\0\0\1\0\4" + socket.inet_aton(x) for x in found[turn:] + found[:turn])
                s.sendto(q[:2] + b"\x81\x80\0\1" + len(found).to_bytes(2, "big") + bytes(4) + q[12:at + 5] + records, peer)

        def start():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("", 53))
            self.sinks.append(s)
            threading.Thread(target=serve, args=(s,), daemon=True).start()
        self.inside("X", start)
        sh("mount -t tmpfs -o mode=755 tmpfs /etc && echo 'hosts: files dns' >/etc/nsswitch.conf && "
           f"echo nameserver {self.address('X', 'doc', 4)} >/etc/resolv.conf")
        return asked

    def sink(self, port, family=socket.AF_INET):
        """A socket that takes datagrams and never answers. Without it, the kernel reports a
        closed port to the sender."""
        s = socket.socket(family, socket.SOCK_DGRAM)
        s.bind(("", port))
        self.sinks.append(s)

    def send(self, node, datagrams, src=None, sport=40000, port=PORT, pace=0.0005, dst=None):
        """Sends datagrams from the attacker's machine, with any source address."""
        dst = dst or node.addr
        src = src or self.address("X", family=6 if ":" in dst else 4,
                                  net=next((k for k, v in NETS.items() if _in(dst, v)), self.net))
        v6 = ":" in dst

        def work():
            family = socket.AF_INET6 if v6 else socket.AF_INET
            s = socket.socket(family, socket.SOCK_RAW, socket.IPPROTO_RAW)
            for d in datagrams:
                # Raw sockets do not fragment, normal ones cannot lie about the source.
                if len(d) > self.mtu - 48:
                    u = socket.socket(family, socket.SOCK_DGRAM)
                    u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    u.bind((src, sport))
                    u.sendto(d, (dst, port))
                    u.close()
                else:
                    s.sendto(udp_packet(src, sport, dst, port, d), (dst, 0))
                if pace:
                    time.sleep(pace)
            s.close()
        self._inside("X", work)

    def attack(self, node, datagrams, wait=1.0, **options):
        """Sends datagrams and returns everything the node sent to the attacker."""
        since = time.time()
        self.send(node, datagrams, **options)
        time.sleep(wait)
        mine = {self.address("X", net, f) for net in NETS for f in (4, 6)}
        if options.get("src"):
            mine = {options["src"]}
        return self.capture.select(dst=mine, since=since)

    def decode(self, packets, keys=None):
        """Pairs of datagram and decoded content, foreign ones left out."""
        keys = keys or [self.key]
        return [(p, d) for p in packets if (d := wire.decode(p.data, keys))]

    def finish(self):
        """Ends everything and applies the checks that hold for every test."""
        for n in self.nodes.values():
            if n.proc and n.proc.poll() is None:
                n.stop()
            log = n.log() + (n.host.errors() if getattr(n, "host", None) else "")
            crash = re.search(r"(?m)^(panic|fatal error|SIGSEGV)\b.*", log)
            self.t.check(not crash, f"the log of {n.name} shows a crash: {crash and crash[0]}")
            for ours, places in races(log):
                if ours:
                    self.t.check(False, f"data race in {n.name}: {places}")
                else:
                    self.t.note(race_inside_nebula=places)
        if self.capture:
            self.capture.stop()


def races(log):
    """Reports of Go's race detector, if the program was built with it. Each result says
    whether Bok's code made one of the two accesses, and where they happened.

    The innermost function of one of the two projects decides, whatever other modules it calls.
    If both are Nebula's, then plain Nebula has the same race."""
    for report in re.findall(r"(?s)WARNING: DATA RACE\n(.*?)\n={10,}", log):
        places = []
        for stack in re.split(r"\n\n", report)[:2]:
            calls = re.findall(r"(?m)^  (\S.*)\(\)$", stack)
            places.append(next((c for c in calls if c.startswith(("github.com/slackhq/nebula", "github.com/tigrino/bok", "main."))),
                               "unknown"))
        ours = any(not p.startswith("github.com/slackhq/nebula") for p in places)
        yield ours, " and ".join(p.removeprefix("github.com/") for p in places)


def _in(addr, nets):
    a = ipaddress.ip_address(addr)
    return any(a in ipaddress.ip_interface(n.format(1)).network for n in nets)


def checksum(b):
    if len(b) % 2:
        b += b"\0"
    total = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def udp_packet(src, sport, dst, dport, data):
    """An IP packet with a UDP datagram, including valid checksums."""
    s, d = ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed
    size = 8 + len(data)
    udp = struct.pack("!HHHH", sport, dport, size, 0) + data
    total = checksum(s + d + struct.pack("!II", size, 17) + udp) or 0xFFFF
    udp = udp[:6] + struct.pack("!H", total) + udp[8:]
    if len(s) == 16:
        return struct.pack("!IHBB", 6 << 28, size, 17, 64) + s + d + udp
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + size, 0, 0x4000, 64, 17, 0, s, d)
    return ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:] + udp
