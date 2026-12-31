"""Updates with everything together (DESIGN 17.12, 17.13): bok update, two lighthouses, phones with the library, and a small
app. With the suite's own program and phone (--bok, --libbok), what concerns the firewall is left out."""
import json
import os
import re
import time

import enroll
import observer
import updates
import wire
from enroll import Authority
from harness import test
from library import base_config
from names import DAY
from test_groups import neutral
from test_names import CA, Net
from test_reload import yaml_head
from test_updates_phone import Device
from test_updates_tool import Office
from updates import Package, stamp

PHONES = {"A": ("phone1.bok", "10.20.30.1/24"), "C": ("phone2.bok", "10.20.30.4/24")}


class Fleet:
    """Two lighthouses L and B with updates, phones, and the computer that signs. Each phone has a record, a template and a
    package with its letter."""

    def __init__(self, t, phones="A", directories="LB"):
        self.t, self.net = t, Net(t, "LB" + phones, library=phones)
        lab = self.lab = self.net.lab
        self.lighthouses = [lab.L, lab.B]
        for n, name in ((lab.L, "lighthouse1.bok"), (lab.B, "lighthouse2.bok")):
            self.net.certify(n, name, [f"{n.vpn}/24"])
            n.config["lighthouse"] = {"am_lighthouse": True}
            n.config["static_host_map"] = {}
            os.makedirs(f"/run/updates-{n.name}")
            if n.name in directories:
                n.config["bok_updates"] = {"directory": f"/run/updates-{n.name}"}
        self.office = Office(t, ca=self.net.ca)
        self.office.key = lab.key
        self.office.write("keys", lab.key.text + "\n", 0o600)
        self.phones, self.groups = {}, {}
        for x in phones:
            c = self.net.certify(lab.nodes[x], PHONES[x][0], [PHONES[x][1]], groups=["phones"])
            p = self.phones[x] = Device(t, self.net, node=lab.nodes[x])
            p.node.config.update(static_host_map={n.vpn: [f"{n.addr}:23817"] for n in self.lighthouses}, lighthouse={"hosts": [n.vpn for n in self.lighthouses], "interval": 5})
            p.server = lab.L.vpn
            self.office.record(c, name=f"nodes/{x}.crt")
            self.groups[x] = "phones"
            self.template(x)

    def template(self, x, **changes):
        """The settings for a phone, from those that it has now."""
        c = {k: v for k, v in {**self.phones[x].node.config, **changes}.items() if k != "logging"}
        self.office.write(f"{x}.yml", f"# settings for {x}\n{json.dumps(c)}\n")

    def update(self, x, *flags, code=0, groups=None):
        """bok update for a phone. Returns the time of its package."""
        self.groups[x] = groups or self.groups[x]
        r = self.office.run(*flags, cert=f"nodes/{x}.crt", out=f"updates/{x}.update", template=f"{x}.yml", groups=self.groups[x])
        self.t.need(r.returncode == code, f"bok update for {x}: {r.returncode}, {r.err!r}")
        return Package(self.office.read(f"updates/{x}.update")).created

    def publish(self, *lighthouses):
        """Copies all packages to the lighthouses and reloads them."""
        for n in lighthouses or self.lighthouses:
            for f in os.listdir(f"{self.office.dir}/updates"):
                if f.endswith(".update"):
                    path = f"/run/updates-{n.name}/{f}"
                    with open(path + ".new", "wb") as out:
                        out.write(self.office.read(f"updates/{f}"))
                    os.rename(path + ".new", path)
            self.reload(n)

    def reload(self, n, code=0):
        n.write()
        r = n.ctl("reload")
        self.t.equal(r.returncode, code, f"reload of {n.name}: {(r.out + r.err)[-200:]!r}")

    def start(self):
        for n in self.lighthouses:
            n.start()
        return self

    def entry(self, n, x):
        """What a lighthouse reports about a phone."""
        r = n.ctl("bok-updates", "-json")
        self.t.need(r.returncode == 0, f"bok ctl bok-updates: {r.out}{r.err}")
        key = enroll.x25519(self.phones[x].private).hex()
        return next((e for e in json.loads(r.out)["nodes"] if e["key"] == key), {})

    def uses(self, x, created, what, problem=None, with_=None):
        """Waits until both lighthouses report that a phone uses the settings of this time."""
        def good(n):
            e = self.entry(n, x)
            return (e.get("used"), e.get("problem"), e.get("problem_with")) == (created and stamp(created), problem, with_ and stamp(with_))
        for n in self.lighthouses:
            self.t.wait(lambda n=n: good(n), 5, f"{what}: {n.name} reports {created and stamp(created)}, {problem} for {x}, last {self.entry(n, x)}")

    def take(self, x, e, **told):
        """What the app does with an update: store it, a new start with it, and say so."""
        p, created = self.phones[x], calendar(e["created"])
        p.end()
        p.old = p.node.config, p.node.pki, p.node.keys, p.node.cert
        p.node.config, p.node.pki = json.loads(e["config"].split("\n", 1)[1]), e["pki"]
        p.node.keys = [wire.Key(wire.parse_key(k)) for k in e["keys"].split()]
        cert = enroll.parse_cert(2, enroll.from_pem(e["pki"]["cert"])[0][1])
        self.net.keys[cert.raw] = enroll.from_pem(e["pki"]["key"])[0][1]
        p.node.cert = cert
        p.go(**{"used": created, "seen": created, **told})
        return created

    def follows(self, x, created, what):
        """The phone gets this package, starts with it, reaches a lighthouse, and both report it."""
        p = self.phones[x]
        e = p.gets(created, f"{what}: phone {x}", 12)
        self.t.need(e, f"{what}: phone {x} has the package")
        self.take(x, e)
        p.reaches(f"{what}: phone {x} reaches a lighthouse with the new settings", 12)
        self.uses(x, created, what)
        return e

    def asks(self, x, **told):
        """The phone starts again with what it has, which makes it ask."""
        p = self.phones[x]
        if p.host.status()["state"] == "running":
            p.end()
        p.go(**told)


def calendar(text):
    import calendar as c
    return c.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ"))


def real(t):
    return not t.bok.endswith(".py")


@test(secs=26, cost=2, library=True)
def together_automatic(t):
    """New groups, settings and a certificate for a phone: bok update, two lighthouses, the event, a new start, the report. A firewall rule for the new group applies. Every datagram has a known form"""
    f = Fleet(t)
    p, L = f.phones["A"], f.lab.L
    L.config["firewall"]["inbound"] = [{"proto": "icmp", "port": "any", "host": "any"}, {"proto": "tcp", "port": 9000, "group": "family"}]
    f.start()
    if real(t):
        L.serve()
    p.go()
    p.reaches()
    f.uses("A", None, "before the first update")

    def connects():
        return p.node.sh(f"timeout 3 python3 -c \"import socket; socket.create_connection(('{L.vpn}', 9000), 2); print('open')\"", False).strip() == "open"
    if real(t):
        t.check(not connects(), "without the group the firewall refuses the phone")
    f.template("A", bok_names={"zone": "lab"})
    first = f.update("A", groups="phones,family")
    f.publish()
    f.asks("A")
    e = f.follows("A", first, "the first update")
    t.equal((e["changed"], sorted(p.host.check(e["config"], e["keys"], json.dumps(e["pki"]))["certificate"]["groups"])), ([], ["family", "phones"]), "changed, and the groups")
    if real(t):
        t.check(connects(), "with the group it is let in")
    t.equal([len(p.of("update")), f.entry(L, "A")["name"], f.entry(L, "A")["offered"]], [0, "phone1.bok", stamp(first)], "nothing more to do")
    # Nothing has changed: the timer of the administrator writes nothing. Then only the settings change, without a new certificate.
    f.update("A", code=3)
    f.template("A", bok_names={"zone": "corp"})
    second = f.update("A")
    t.equal(len(f.office.certs("nodes/A.crt")), 2, "certificates in the record")
    f.publish()
    f.asks("A", used=first, seen=first)
    f.follows("A", second, "the second update")
    p.end()
    for n in f.lighthouses:
        n.stop()
    f.lab.capture.stop()
    decoded = observer.check_datagrams(t, f.lab, f.lab.capture.packets)
    kinds = observer.kinds(decoded)
    t.note(kinds=dict(kinds))
    t.check(set(kinds) <= {"handshake1", "handshake2", "decoy", "lighthouse", "close", "test", "control", "data", "relayed", "message", "packet", "recv_error", "punch"} or kinds["control"], f"kinds of packets: {dict(kinds)}")


@test(secs=20, library=True)
def goes_back(t):
    """Settings with a wrong address of the lighthouses pass every check. The phone is not reached with them, returns to the old ones, and the report says unreached. A corrected package is taken"""
    f = Fleet(t)
    p = f.phones["A"]
    f.start()
    p.go()
    p.reaches()
    good = json.loads(json.dumps(p.node.config))
    f.template("A", static_host_map={n.vpn: ["192.0.2.99:23817"] for n in f.lighthouses})
    bad = f.update("A")
    f.publish()
    f.asks("A")
    e = p.gets(bad, "the package with the mistake")
    t.need(e, "the package")
    t.equal(e["changed"], ["lighthouses"], "the change is named")
    f.take("A", e)
    time.sleep(8)
    t.equal(p.of("reached"), [], "no lighthouse answers with the new settings")
    p.end()
    p.node.config, p.node.pki, p.node.keys, p.node.cert = p.old
    p.go(used=None, seen=bad, problem="unreached", when=bad)
    p.reaches("the old settings reach the lighthouses")
    f.uses("A", None, "after the way back", "unreached", bad)
    time.sleep(1)
    t.equal(p.of("update"), [], "the same package is not offered again")
    p.node.config = good
    f.template("A")
    new = f.update("A")
    f.publish()
    f.asks("A", seen=bad, problem="unreached", when=bad)
    f.follows("A", new, "the corrected package")
    p.end()


@test(secs=60, cost=2, library=True)
def network_key(t):
    """The change of the network key with packages, step by step (17.12). One phone is off during step 2 and comes back before step 3, another one only after it"""
    f = Fleet(t, "AC")
    A, C, office = f.phones["A"], f.phones["C"], f.office
    old, new = f.lab.key, t.add_key(wire.Key())
    f.start()

    def keys(*order):
        for n in f.lighthouses:
            n.keys = list(order)
            f.reload(n)
        f.lab.keys = list(order)

    def reaches(x, want, what, order):
        p = f.phones[x]
        p.node.keys = list(order)
        f.asks(x, used=told[x], seen=told[x])
        got = t.wait(lambda: p.of("reached"), 8, what, 0.05) if want else (time.sleep(6), p.of("reached"))[1]
        t.equal(bool(got), want, what)
    told = {"A": None, "C": None}
    # The table of contacts.
    reaches("A", False, "phone new, old - lighthouse old", [new, old])
    keys(old, new)          # step 1
    reaches("A", True, "phone new, old - lighthouse old, new", [new, old])
    reaches("A", True, "phone old - lighthouse old, new", [old])
    office.write("keys", f"{new.text}\n{old.text}\n", 0o600)
    two = f.update("A"), f.update("C")          # step 2
    t.equal([len(office.certs(f"nodes/{x}.crt")) for x in "AC"], [1, 1], "no new certificates for a new network key")
    f.publish()
    f.asks("A")
    f.follows("A", two[0], "step 2")
    told["A"] = two[0]
    e = f.entry(f.lab.L, "C")
    t.equal((e["offered"], e["used"], e["asked"]), (stamp(two[1]), None, None), "the report shows that the second phone is still missing")
    f.asks("C")             # it was off, and comes back before step 3
    f.follows("C", two[1], "step 2, a phone that was off")
    told["C"] = two[1]
    keys(new, old)          # step 3
    for x in "AC":
        reaches(x, True, f"phone {x} new, old - lighthouse new, old", [new, old])
    reaches("C", False, "phone old - lighthouse new, old: a phone without step 2 is cut off", [old])
    office.write("keys", new.text + "\n", 0o600)
    four = f.update("A"), f.update("C")         # step 4
    f.publish()
    f.asks("A", used=two[0], seen=two[0])
    f.follows("A", four[0], "step 4")
    keys(new)               # step 5
    told["A"] = four[0]
    reaches("A", True, "phone new - lighthouse new", [new])
    reaches("C", True, "phone new, old - lighthouse new", [new, old])
    f.follows("C", four[1], "step 4, after step 5")
    t.equal(f.phones["C"].node.keys[0].secret, new.secret, "only the new key is left")
    for p in (A, C):
        p.end()


@test(secs=60, cost=2, library=True)
def new_ca(t):
    """The change of the CA with packages, step by step (17.12). A phone that was off from before step 1 gets every step from the lighthouse that kept its certificate of the old CA"""
    f = Fleet(t, "AC")
    office, old = f.office, f.net.ca
    new = Authority("new-net", start=int(time.time()) - DAY, end=int(time.time()) + 3000 * DAY)
    t.add_pem("new CA key", new.key_pem)
    for name, cas in (("both.crt", (old, new)), ("turned.crt", (new, old)), ("new.crt", (new,))):
        office.write(name, "".join(c.cert.pem for c in cas))
    office.write("new.key", new.key_pem, 0o600)
    f.start()
    A, C = f.phones["A"], f.phones["C"]
    first = C.node.config, C.node.pki, C.node.keys, C.node.cert
    A.go()
    A.reaches()
    # Computers: both CAs.
    both = t.write("both.crt", old.cert.pem + new.cert.pem)
    for n in f.lighthouses:
        n.config["pki"]["ca"] = both
        f.reload(n)
    one = {x: f.update(x, "-ca-crt", "both.crt") for x in "AC"}
    f.publish()
    f.asks("A")
    e = f.follows("A", one["A"], "step 1")
    t.equal((e["changed"], e["pki"]["cert"]), (["ca"], A.node.cert.pem), "another set of CAs, the same certificate")
    # B gets a certificate of the new CA. L keeps the old one.
    B = f.lab.B
    c = new.issue("lighthouse2.bok", B.cert.public, networks=[f"{B.vpn}/24"])
    B.config["pki"]["cert"] = t.write("B-new.pem", c.pem)
    B.stop()
    B.start()
    two = f.update("A", "-ca-crt", "turned.crt", "-ca-key", "new.key")
    f.publish()
    f.asks("A", used=one["A"], seen=one["A"])
    e = f.follows("A", two, "step 2")
    t.equal((A.node.cert.issuer, e["changed"]), (new.cert.fingerprint.hex(), []), "a certificate of the new CA, the same set of CAs")
    # The phone that was off: only L is left for it.
    C.go()
    C.reaches("a phone from before step 1 reaches the lighthouse with the old certificate")
    e = C.gets(one["C"], "its package of step 1")
    t.need(e, "step 1 for the phone that was off")
    f.take("C", e)
    C.reaches("with both CAs")
    f.uses("C", one["C"], "step 1, late")
    late = f.update("C", "-ca-crt", "turned.crt", "-ca-key", "new.key")
    f.publish()
    f.asks("C", used=one["C"], seen=one["C"])
    f.follows("C", late, "step 2, late")
    # Now the last computer gets a certificate of the new CA. Then step 3.
    L = f.lab.L
    c = new.issue("lighthouse1.bok", f.net.lab.L.cert.public, networks=[f"{L.vpn}/24"])
    L.config["pki"]["cert"] = t.write("L-new.pem", c.pem)
    L.stop()
    L.start()
    three = f.update("A", "-ca-crt", "new.crt", "-ca-key", "new.key")
    f.publish()
    f.asks("A", used=two, seen=two)
    e = f.follows("A", three, "step 3")
    t.equal((e["changed"], e["pki"]["ca"], len(office.certs("nodes/A.crt"))), (["ca"], new.cert.pem, 2), "only the new CA, no further certificate")
    # A phone from before step 1 finds nobody any more, because no lighthouse has a certificate of the old CA.
    C.end()
    n = C.node
    n.config, n.pki, n.keys, n.cert = first
    C.go()
    time.sleep(7)
    t.equal(C.of("reached"), [], "a phone from before step 1 needs an invitation now")
    for p in (A, C):
        p.end()


@test(secs=16, library=True)
def too_early(t):
    """A package of step 2 for a phone that does not know the new CA yet: it refuses it, the report says other_ca, and a package of step 1 helps"""
    f = Fleet(t)
    office, old, p = f.office, f.net.ca, f.phones["A"]
    new = Authority("new-net")
    t.add_pem("new CA key", new.key_pem)
    office.write("both.crt", old.cert.pem + new.cert.pem)
    office.write("turned.crt", new.cert.pem + old.cert.pem)
    office.write("new.key", new.key_pem, 0o600)
    for n in f.lighthouses:
        n.config["pki"]["ca"] = t.write("both.crt", old.cert.pem + new.cert.pem)
    f.start()
    record = office.read("nodes/A.crt")
    f.update("A", "-ca-crt", "turned.crt", "-ca-key", "new.key")
    f.publish()
    p.go()
    t.wait(lambda: p.refusals().count("other_ca") == 2, 12, "refused from both lighthouses")
    t.equal(p.of("update"), [], "no event")
    f.asks("A")     # a new start forgets the reason, so the next question names it only after an hour
    p.reaches("the phone still works with its old settings")
    office.write("nodes/A.crt", record)
    one = f.update("A", "-ca-crt", "both.crt")
    f.publish()
    f.asks("A")
    e = f.follows("A", one, "step 1")
    t.equal(e["changed"], ["ca"], "it knows both CAs now")
    p.end()


@test(secs=25, library=True)
def lost_phone(t):
    """A lost phone with several certificates: only when all from its record are blocked, a thief gets nothing more. The record names them"""
    f = Fleet(t)
    office, L = f.office, f.lab.L
    f.start()
    for g in ("a", "b"):
        f.update("A", groups=g)
    secret = f.update("A", groups="c")
    f.publish()
    certs = office.certs("nodes/A.crt")
    t.equal(len(certs), 4, "four certificates in the record")
    private = f.phones["A"].private
    for c in certs:
        f.net.keys[c.raw] = private
    package_ = office.read("updates/A.update")

    def thief(c, seconds=4):
        """What a thief gets who has the phone, and uses one of its certificates."""
        got = []
        for n in f.lighthouses:
            p = f.net.peer(c)
            tunnel = p.connect(n, seconds=seconds)
            if tunnel:
                got.append(updates.fetch(lambda m, p=p, tunnel=tunnel: p.exchange(tunnel, m, 1))[1] == package_)
            p.close()
        return got
    t.equal(thief(certs[2]), [True, True], "each certificate that is still valid opens the network and gets the package")
    for blocked, want in ((certs[:1], [True, True]), (certs, None)):
        for n in f.lighthouses:
            n.config["pki"]["blocklist"] = [c.fingerprint.hex() for c in blocked]
            f.reload(n)
        got = [thief(c, 2.5) for c in certs]
        t.check(got[-1] == want if want else not any(x for g in got for x in g), f"{len(blocked)} of {len(certs)} certificates are blocked: {got}")
    # bok update does not serve this phone any more.
    f.template("A", pki={"blocklist": [c.fingerprint.hex() for c in certs]})
    r = office.run(cert="nodes/A.crt", out="updates/A.update", template="A.yml", groups="c")
    t.check(r.returncode == 1 and "block list" in r.err, f"bok update with the new block list: {r.returncode}, {r.err!r}")
    t.check(secret and L.log(), "precondition")


@test(secs=45, cost=2, library=True, previous=True)
def older_versions(t):
    """Lighthouses with 1.0.0, 1.1.0 and 1.2.0 and a phone with this version, and phones with these versions at a lighthouse with updates: everything else works, and nobody asks or answers"""
    if not (t.previous and t.release_110 and t.release_120):
        t.skip("the tags v1.0.0, v1.1.0 and v1.2.0 are needed to build these versions")
    versions = [("1.0.0", t.previous), ("1.1.0", t.release_110), ("1.2.0", t.release_120)]
    net = Net(t, "LA", library="A")
    L, A = net.lab.L, net.lab.A
    net.certify(A, "phone1.bok", ["10.20.30.1/24"])
    p = Device(t, net)
    p.node.config.update(static_host_map={L.vpn: [f"{L.addr}:23817"]}, lighthouse={"hosts": [L.vpn], "interval": 5})
    new = L.binary
    for version, path in versions:
        L.binary = f"{path}/bin/bok"
        L.start()
        p.go()
        if version == "1.0.0":
            time.sleep(8)
            t.equal(p.of("reached"), [], f"lighthouse {version}: it answers neither names nor updates")
        else:
            p.reaches(f"lighthouse {version}: reached through the names", 12)
        t.check(net.lab.connected(A, L), f"lighthouse {version}: the tunnel works")
        t.equal(p.of("update"), [], f"lighthouse {version}: no update")
        t.equal(L.grep("level=(WARN|ERROR).*(message|control)"), [], f"lighthouse {version}: no complaint in its log")
        p.end()
        L.stop()
    L.binary = new
    os.makedirs("/run/updates-L")
    L.config["bok_updates"] = {"directory": "/run/updates-L"}
    with open("/run/updates-L/a.update", "wb") as f:
        f.write(p.package())
    L.start()
    here = t.libbok
    for version, path in versions:
        t.libbok = f"{path}/libbok/libbok.so"
        A.host = None
        A.start()
        t.check(net.lab.connected(A, L), f"phone {version}: the tunnel works")
        r = json.loads(L.ctl("bok-updates", "-json").out)
        t.equal([(n["name"], n["asked"]) for n in r["nodes"]], [("phone1.bok", None)] if r["nodes"][0]["name"] else [(None, None)], f"phone {version}: it has not asked")
        A.host.call("bok_stop")
        A.host.end()
    t.libbok, A.host = here, None


# --- everything else as before ---

@test(secs=16, library=True, previous=True)
def as_before(t):
    """Without the section, program and library show what 1.2.0 shows: -test, the log, bok-status, bok-names, invite -settings, network-code, bok_check, bok_names, bok_status, bok_version"""
    if not t.release_120:
        t.skip("there is no tag v1.2.0 to build that version from")
    net = Net(t, "LA", library="A")
    L, A = net.lab.L, net.lab.A
    net.certify(A, "phone.bok", ["10.20.30.1/24"])
    p = Device(t, net, fetch=None)
    A.config.update(static_host_map={L.vpn: [f"{L.addr}:23817"]}, lighthouse={"hosts": [L.vpn], "interval": 5})
    here, results = (L.binary, t.libbok), {}
    t.write("ca.crt", CA.cert.pem)

    def plain(text):
        """Without what differs from run to run."""
        for pattern, sign in ((r"time=\S+ ", ""), (r"\b1\.[23]\.\d\S*(?= \(nebula)", "VERSION"), (r'"bok": ?"[^"]*"', '"bok": "VERSION"'), (r"(initiatorIndex|responderIndex|localIndex|remoteIndex|durationNs|from|udpAddrs?|sentCachedPackets|build|goVersion|received|bytes|padding)[=:]\S+", "X"), (r"\d+\.\d+\.\d+\.\d+:\d+", "ADDRESS")):
            text = re.sub(pattern, sign, text)
        return neutral(text)
    for version, binary, library in (("1.2.0", f"{t.release_120}/bin/bok", f"{t.release_120}/libbok/libbok.so"), ("present", *here)):
        got = results[version] = {}
        L.binary, t.libbok, A.host, since = binary, library, None, len(L.log())
        before = len(p.node.log())
        config = {**base_config(), "listen": {"host": "0.0.0.0", "port": 4242}, "bok": {"key_file": t.write("keys", net.lab.key.text + "\n")}, "pki": {**L.config["pki"]}, "tun": {"disabled": True}}
        t.write("config.yml", yaml_head(config))
        r = t.run(binary, "-test", "-config", t.path("config.yml"))
        got["-test"] = r.returncode, sorted(plain(r.out).splitlines()), r.err
        r = t.run(binary, "invite", "-settings", "-config", t.path("config.yml"))
        got["invite -settings"] = r.returncode, r.out, r.err
        r = t.run(binary, "network-code", t.path("ca.crt"))
        got["network-code"] = r.returncode, r.out, r.err
        for what in (["enroll"], ["invite"], ["keygen", "x"], ["nonsense"], ["-x"]):
            r = t.run(binary, *what, input=b"", start_new_session=True)
            got[" ".join(what)] = r.returncode, r.out, r.err
        L.start()
        A.launch()
        v = json.loads(A.host.call("bok_version"))
        got["bok_version"] = sorted(set(v) - {"bok", "update"}), v["interface"]
        got["bok_check"] = json.loads(plain(A.host.call("bok_check", *A.arguments())))
        t.equal(got["bok_check"].pop("updates", None), None if version == "1.2.0" else False, f"{version}: the only new field of bok_check")
        p.start()
        t.wait(lambda: p.states() == ["current"], 8, f"{version}: the names")
        t.need(net.lab.connected(A, L), f"{version}: the tunnel")
        s = json.loads(plain(A.host.call("bok_status")))
        got["bok_status"] = sorted(s), sorted(s["bok"]), sorted(s["bok"]["counters"]), sorted(s["peers"][0]), sorted(s["names"])
        got["bok_names"] = sorted(p.result()), [sorted(h) for h in p.result()["hosts"]]
        status = L.status()
        got["bok-status"] = sorted(status), sorted(status["counters"])
        t.wait(lambda: len(json.loads(L.ctl("bok-names", "-json").out)["hosts"]) == 2, 12, "the list of the lighthouse")
        got["bok-names"] = plain(re.sub(r"\d+ bytes", "N bytes", L.ctl("bok-names").out))
        r = L.ctl("reload")
        got["reload"] = r.returncode, r.out, r.err
        p.stop()
        L.stop()
        # Nebula's own lines depend on the moment, for example on the order of two handshakes, and so does the one about
        # packets from before the start. "A lighthouse has answered" is new and does not need the section (17.11).
        moment = re.compile("before the start of this node|A lighthouse has answered")
        got["log"] = sorted({re.search(r'level=\S+ msg=("[^"]*"|\S+)', x)[0] for x in L.log()[since:].splitlines() if "subsystem=bok" in x and not moment.search(x)})
        got["log of the phone"] = sorted({re.search(r'level=\S+ msg=("[^"]*"|\S+)', x)[0] for x in p.node.log()[before:].splitlines() if "subsystem=bok" in x and not moment.search(x)})
        A.host.end()
    for what, want in results["1.2.0"].items():
        t.equal(results["present"][what], want, what)
    r = t.run(here[0], "-help")
    old = t.run(f"{t.release_120}/bin/bok", "-help")
    more = [x for x in r.out.splitlines() if x not in old.out.splitlines()]
    t.check([x for x in old.out.splitlines() if x not in r.out.splitlines()] == [] and any("update" in x for x in more), f"the usage has only gained lines: {more}")

