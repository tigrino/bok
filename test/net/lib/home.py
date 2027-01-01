"""A network with a home LAN behind a NAT router: lighthouses on the Internet, one lighthouse at home, nodes on
both sides, and one more LAN elsewhere. The routers are part of the suite, so that it is known what they do."""
import json
import os
import re
import select
import socket
import struct
import subprocess
import threading
import time

import enroll
import wire
from capture import PACKET_VNET_HDR, SOL_PACKET, GSO_UDP_L4, Capture
from lab import PORT, Lab, Node, sh, udp_packet
from library import LibraryNode
from peer import key_pair

DAY = 86400
WAN, HOME, AWAY = "br0", "br1", "br2"   # the Internet, the home LAN, the LAN elsewhere
SILENT = "192.0.2.254"                  # the provider: takes packets to addresses that nobody has
HOME_ROUTER, AWAY_ROUTER = "192.0.2.201", "192.0.2.202"


class Router:
    """A NAT router for UDP in a namespace of its own, with one leg on the Internet and one in a LAN.

    symmetric  every destination gets another port outside. Otherwise a port inside has one port outside,
               the same number if it is free
    strict     lets in only the address and port that were contacted. Otherwise any port of that address
    idle       seconds after which it forgets a mapping without outgoing packets
    forwards   port outside -> address and port inside
    online     False drops everything between the two sides
    """

    def __init__(self, lab, name, outside, own, inside, lan, symmetric=False, strict=False, idle=60, forwards=None):
        self.name, self.outside, self.net = name, outside, inside.rsplit(".", 1)[0] + "."
        self.symmetric, self.strict, self.idle, self.online = symmetric, strict, idle, True
        self.forwards = dict(forwards or {})
        self.out, self.back = {}, {}    # key inside -> port outside, port outside -> (key inside, {peer: time})
        self.next = 50000
        sh(f"ip netns add {name}")
        lab.cable(name, "e0", WAN, own + "/24")
        lab.cable(name, "e1", lan, inside + "/24")
        lab.ip(name, [f"route add default via {SILENT} dev e0"])
        lab.namespaces.append(name)
        # The kernel would answer packets to its address outside with ICMP. So it has another one, own, and the
        # other computers get to know the hardware address for this one from the lab.
        lab.neighbours[outside] = lab.macs[name, "e0"]

        def opened():
            sockets = []
            for device in ("e0", "e1"):
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
                s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
                s.bind((device, 0x0800))
                sockets.append(s)
            return *sockets, socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        self.wan, self.lan, self.raw = lab.inside(name, opened)
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            for s in select.select([self.wan, self.lan], [], [])[0]:
                frame, addr = s.recvfrom(1 << 17)
                if addr[2] != socket.PACKET_HOST:
                    continue
                size, ip = struct.unpack_from("H", frame, 4)[0], frame[24:]
                start = (ip[0] & 15) * 4
                if ip[9] != socket.IPPROTO_UDP or struct.unpack_from("!H", ip, 6)[0] & 0x3FFF:
                    continue
                src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
                sport, dport, length = struct.unpack_from("!HHH", ip, start)
                data = ip[start + 8:start + length]
                step = size if frame[1] & 0x7F == GSO_UDP_L4 and size else max(len(data), 1)
                for i in range(0, max(len(data), 1), step):
                    self._packet(s is self.lan, src, sport, dst, dport, data[i:i + step])

    def _packet(self, leaves, src, sport, dst, dport, data):
        if not self.online or leaves and dst.startswith(self.net):
            return
        now = time.monotonic()
        if leaves:
            self._send(self.outside, self._mapped((src, sport), (dst, dport), now), dst, dport, data)
            return
        if dst != self.outside:
            return
        if dport in self.forwards:
            self._send(src, sport, *self.forwards[dport], data)
            return
        key, peers = self.back.get(dport, (None, {}))
        known = [at for (a, p), at in peers.items() if a == src and (p == sport or not self.strict)]
        if known and now - max(known) < self.idle:
            self._send(src, sport, *key[0], data)

    def _mapped(self, inside, peer, now):
        """The port outside. The mapping of a port forward is also used by packets that leave."""
        for port, target in self.forwards.items():
            if target == inside:
                return port
        key = (inside, peer if self.symmetric else None)
        port = self.out.get(key)
        if port is not None and now - max(self.back[port][1].values()) >= self.idle:
            del self.out[key], self.back[port]
            port = None
        if port is None:
            port = inside[1]
            if self.symmetric or port in self.back:
                self.next += 1
                port = self.next
            self.out[key], self.back[port] = port, (key, {})
        self.back[port][1][peer] = now
        return port

    def _send(self, src, sport, dst, dport, data):
        try:
            self.raw.sendto(udp_packet(src, sport, dst, dport, data), (dst, 0))
        except OSError:
            pass


class HomeNode(Node):
    """A node with its own certificate, a free port, and a list of lighthouses."""

    def __init__(self, lab, name, number, addr, place=None):
        self.lab, self.name, self.t, self.place = lab, name, lab.t, place or name
        self.addr, self.vpn, self.dir = addr, f"10.20.30.{number}", lab.t.dir
        self.plain, self.binary, self.offset, self.proc = False, lab.t.bok, None, None
        self.config_path, self.key_path = f"{self.dir}/{name}.yml", f"{self.dir}/{name}.keys"
        self.log_path, self.socket = f"{self.dir}/{name}.log", f"/run/{name}.sock"
        self.keys, self.starts = [lab.key], 0
        cert, key = lab.issue(f"{name.lower()}.bok", self.vpn)
        self.config = {
            "pki": {"ca": lab.t.write("ca.pem", lab.ca.cert.pem), "cert": lab.t.write(f"{name}-cert.pem", cert.pem),
                    "key": lab.t.write(f"{name}-key.pem", key)},
            "static_host_map": {}, "lighthouse": {"hosts": []},
            "listen": {"port": 0},
            "punchy": {"punch": True},
            "tun": {"dev": "vpn0"},
            "local_api": {"control": {"socket": self.socket}},
            "firewall": {d: [{"port": "any", "proto": "any", "host": "any"}] for d in ("outbound", "inbound")},
            "bok": {"key_file": self.key_path}}

    def start(self, wait=True, prefix=()):
        self.write()
        self.starts += 1
        # Each computer has files of its own in /var/lib, where a lighthouse stores the names.
        os.makedirs(f"/run/lib-{self.name}/bok", exist_ok=True)
        own = ["sh", "-c", f'mount --bind /run/lib-{self.name} /var/lib && exec "$@"', "sh"]
        with open(self.log_path, "ab") as log:
            self.proc = subprocess.Popen(["ip", "netns", "exec", self.place, *own, *prefix, self.binary, "-config", self.config_path],
                                         stdout=log, stderr=subprocess.STDOUT)
        self.pid = self.proc.pid
        if wait:
            self.ready()

    def sh(self, command, check=True):
        return sh(f"ip netns exec {self.place} {command}", check)

    def answer(self, to, seconds=30, interval=0.2):
        """Pings until the first reply. Returns the seconds from the first ping on, or None."""
        begun = time.time()
        vpn = to if isinstance(to, str) else to.vpn
        out = self.sh(f"ping -D -n -c 1 -w {seconds} -i {interval} {vpn}", False)
        got = re.search(r"(?m)^\[([\d.]+)\] \d+ bytes from", out)
        return round(float(got[1]) - begun, 2) if got else None

    def tunnels(self):
        """VPN address of each peer -> (address outside, relays in use)."""
        r = self.ctl("list-hostmap", "-json")
        return {h["vpnAddrs"][0]: (h["currentRemote"], h.get("currentRelaysToMe") or []) for h in json.loads(r.out)}


class HomePhone(LibraryNode):
    """A phone in one of the LANs: the library in a process of its own, for the class Phone."""

    def __init__(self, lab, name, number, addr):
        self.lab, self.name, self.t, self.addr = lab, name, lab.t, addr
        self.vpn, self.dir = f"10.20.30.{number}", lab.t.dir
        self.plain, self.offset, self.host, self.proc = False, None, None, None
        self.log_path, self.keys, self.starts = f"{self.dir}/{name}.log", [lab.key], 0
        self.cert, key = lab.issue(f"{name.lower()}.bok", self.vpn)
        self.pki = {"ca": lab.ca.cert.pem, "cert": self.cert.pem, "key": key}
        self.config = {"static_host_map": {}, "lighthouse": {"hosts": []}, "listen": {"port": 0}, "punchy": {"punch": True},
                       "firewall": {d: [{"port": "any", "proto": "any", "host": "any"}] for d in ("outbound", "inbound")},
                       "bok": {}, "bok_names": {}}


class Home(Lab):
    """Lighthouses and relays A and B on the Internet, lighthouse H and the nodes H1 and H2 in the home LAN, R1 on
    the Internet, R2 in another LAN. H1 and H2 know all three lighthouses, R1 and R2 only A and B. On demand H3 at
    home, which knows only A and B, M, which is away from home and knows all three, and the phone P at home.
    Tests change the configurations before the start.

    away_net   first three bytes of the LAN elsewhere
    home, away options of the two routers, see Router
    more       further nodes: name -> (last byte of the VPN address, LAN, address)
    """

    def __init__(self, t, nodes=("A", "B", "H", "H1", "H2", "R1", "R2"), away_net="192.168.88", home=None, away=None, more=None):
        self.t, self.key, self.family, self.net, self.mtu = t, wire.Key(), 4, "doc", 1500
        t.lab = self
        self.nodes, self.namespaces, self.sinks, self.neighbours, self.macs, self.where = {}, [], [], {}, {}, {}
        self.ca = enroll.Authority("example-net", start=int(time.time()) - 30 * DAY, end=int(time.time()) + 300 * DAY)
        t.add_pem("CA key", self.ca.key_pem)
        sh("mount -t tmpfs -o mode=755 tmpfs /run && mount -t tmpfs tmpfs /var/lib && ip link set lo up && "
           + " && ".join(f"ip link add {b} type bridge && ip link set {b} up" for b in (WAN, HOME, AWAY)))
        self.capture, self.one = Capture(), threading.Lock()
        # Nobody answers under this address, but packets to unknown networks have to go somewhere.
        self.neighbours[SILENT] = "02:00:00:00:ff:fe"
        self.router = Router(self, "NH", HOME_ROUTER, "192.0.2.101", "192.168.77.1", HOME, **(home or {}))
        self.router2 = Router(self, "NR", AWAY_ROUTER, "192.0.2.102", f"{away_net}.1", AWAY, **(away or {}))
        places = {"A": (10, WAN, "192.0.2.10"), "B": (20, WAN, "192.0.2.20"), "H": (30, HOME, "192.168.77.10"),
                  "H1": (11, HOME, "192.168.77.11"), "H2": (12, HOME, "192.168.77.12"),
                  "R1": (51, WAN, "192.0.2.51"), "R2": (52, AWAY, f"{away_net}.21"), "M": (60, AWAY, f"{away_net}.60"),
                  "H3": (13, HOME, "192.168.77.13"), "P": (70, HOME, "192.168.77.70"), **(more or {})}
        for n in (*nodes, *(more or {})):
            number, bridge, addr = places[n]
            self.place(n, bridge, addr)
            self.nodes[n] = node = (HomePhone if n == "P" else HomeNode)(self, n, number, addr)
            setattr(self, n, node)
        for name in self.namespaces:
            self.ip(name, [f"neigh replace {a} lladdr {m} dev e0 nud permanent" for a, m in self.neighbours.items()
                           if self.where[name] == WAN and m != self.macs[name, "e0"]] or ["link show"])
        self.defaults()

    def cable(self, name, device, bridge, address):
        mac = f"02:00:00:00:{len(self.macs) // 250:02x}:{len(self.macs) % 250 + 1:02x}"
        self.macs[name, device] = mac
        if device == "e0":
            self.where[name] = bridge
        port = f"v{name}" + ("i" if device == "e1" else "")
        sh(f"ip link add {port} type veth peer name {device} address {mac} netns {name} && ip link set {port} master {bridge} up")
        self.ip(name, ["link set lo up", f"link set {device} up", f"addr add {address} dev {device}"])

    def place(self, name, bridge, address):
        """One computer. Those on the Internet know no way to private addresses, as everywhere."""
        sh(f"ip netns add {name}")
        self.cable(name, "e0", bridge, address + "/24")
        gateway = SILENT if bridge == WAN else address.rsplit(".", 1)[0] + ".1"
        self.ip(name, [f"route add default via {gateway}"])
        self.namespaces.append(name)

    def move(self, name, bridge, address, pause=0):
        """A computer leaves its LAN and enters the other one. Its programs and sockets stay. pause is the time
        between cable, address and default route. Returns the time at which the new network can be used."""
        sh(f"ip link set v{name} master {bridge}")
        steps = [["addr flush dev e0", "link set e0 up", "neigh flush dev e0"], [f"addr add {address}/24 dev e0"],
                 [f"route replace default via {address.rsplit('.', 1)[0]}.1 dev e0"]]
        for step in steps if pause else [sum(steps, [])]:
            self.ip(name, step)
            if step is not steps[-1]:
                time.sleep(pause)
        self.where[name], self.nodes[name].addr = bridge, address
        return time.time()

    def unplug(self, name):
        """A computer loses its network, with address and routes, until it moves."""
        self.ip(name, ["addr flush dev e0", "link set e0 down"])
        return time.time()

    def issue(self, name, vpn):
        (private, public), now = key_pair(), int(time.time())
        c = self.ca.issue(name, public, now - DAY, now + 100 * DAY, [f"{vpn}/24"])
        return c, self.t.add_pem(f"key of {name}", enroll.to_pem("NEBULA X25519 PRIVATE KEY", private))

    def second(self, name, number, place):
        """One more process on the computer of another node."""
        node = HomeNode(self, name, number, self.nodes[place].addr, place)
        self.nodes[name] = node
        setattr(self, name, node)
        return node

    # --- configurations as in doc/examples ---

    def defaults(self):
        public = [n for n in "AB" if n in self.nodes]
        for name, node in self.nodes.items():
            c = node.config
            c["static_host_map"] = {self.nodes[n].vpn: [f"{self.nodes[n].addr}:{PORT}"] for n in public if n != name}
            if name in ("A", "B"):
                self.lighthouse(node, relay=True)
                c["bok"]["public_addrs"] = [node.addr]
            elif name == "H":
                self.lighthouse(node)
            else:
                c["lighthouse"]["hosts"] = [self.nodes[n].vpn for n in public]
                c["relay"] = {"relays": [self.nodes[n].vpn for n in public]}
        for n in ("H1", "H2", "M", "P"):
            if n in self.nodes and "H" in self.nodes:
                self.knows(n, "H")

    def lighthouse(self, node, relay=False):
        c = node.config
        c["lighthouse"] = {"am_lighthouse": True}
        c["listen"]["port"] = PORT
        del c["punchy"]
        if relay:
            c["relay"] = {"am_relay": True}

    def knows(self, name, lighthouse):
        """Adds a lighthouse to the list of a node."""
        c, target = self.nodes[name].config, self.nodes[lighthouse]
        c["static_host_map"][target.vpn] = [f"{target.addr}:{PORT}"]
        c["lighthouse"]["hosts"] = [*c["lighthouse"].get("hosts", []), target.vpn]

    def start(self):
        """The lighthouses on the Internet first. Then waits until all others have registered with theirs. Phones
        are started by the tests."""
        nodes = [n for n in self.nodes.values() if isinstance(n, HomeNode)]
        for n in nodes:
            n.start(wait=False)
            if n.name in "AB":
                n.ready()
        for n in nodes:
            n.ready()
        at_home = [name for name, bridge in self.where.items() if bridge == HOME]
        for n in nodes:
            if not n.config["lighthouse"].get("am_lighthouse"):
                near = {x.vpn for x in nodes if x.name in "AB" or x.place in at_home and n.place in at_home}
                self.t.wait(lambda: near.intersection(n.config["lighthouse"]["hosts"]) <= set(n.tunnels()), 10, f"{n.name} has registered")
        # A node refuses packets from the second in which it started, and the message with the addresses
        # follows the tunnel.
        time.sleep(1.5)
        return self

    # --- measurements ---

    def path(self, a, b):
        """How data packets go from a to b: direct, relayed, or none. From the capture, by their size."""
        a, b = (x if isinstance(x, HomeNode) else self.nodes[x] for x in (a, b))
        with self.one:      # large packets of another measurement would be counted, too
            since = time.time()
            if not a.ping(b, 2, 0.2, size=900):
                return "none"
            time.sleep(0.2)
            until = time.time()
        sent = [p for p in self.capture.select(since=since, until=until) if p.port == f"v{a.place}" and len(p.data) > 900]
        relays = {self.nodes[n].addr for n in "AB" if n in self.nodes and self.nodes[n] is not b}
        kinds = {"relayed" if p.dst in relays else "direct" for p in sent}
        return "+".join(sorted(kinds)) or "unseen"

    def reach(self, a, b, seconds=30):
        """(seconds until the first reply or None, path)"""
        took = self.nodes[a].answer(self.nodes[b], seconds)
        return took, self.path(a, b) if took is not None else "none"
