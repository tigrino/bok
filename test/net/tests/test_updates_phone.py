"""Updates in the library (DESIGN 17.3, 17.8 to 17.11): what a phone asks, which packages it takes, and its two functions.
Most lighthouses are the suite's own, so they can be hostile. The app is a thread that waits for events."""
import contextlib
import hashlib
import io
import json
import os
import re
import threading
import time

import enroll
import names
import updates
import wire
from enroll import Authority, to_pem, x25519
from harness import Abort, forms, test
from library import Host
from names import DAY, ZEROS
from phone import Beacon, Phone
from test_names import CA, Net
from test_names_node import Judge, watched
from test_updates_tool import damaged_packages
from updates import Pattern, package, stamp

LIB = os.path.dirname(os.path.abspath(updates.__file__))
FAR = 2**32 - 1


class Mailbox(Beacon):
    """A lighthouse of the suite with packages. package is the one for everybody, or a mapping of node keys. mode is

    good     answers as section 17.8 says
    names    answers only requests for names, as 1.2.0
    updates  answers only questions for updates
    silent   answers neither
    """

    def __init__(self, net, number=10, data=None, mode="good", **options):
        super().__init__(net, number, **options)
        self.package, self.mode, self.questions, self.twist = data, mode, [], None

    def handle(self, tunnel, raw):
        if raw[1:2] != b"\3":
            return super().handle(tunnel, raw) if self.mode in ("good", "names") else []
        q = updates.parse_question(raw)
        self.questions.append((time.time(), q, raw))
        if self.mode in ("names", "silent"):
            return []
        data = self.package.get(tunnel.cert.public) if isinstance(self.package, dict) else self.package
        out = updates.answer(data, raw)
        out = [out] if self.twist is None else self.twist(q, out)
        if self.delay and out:
            threading.Timer(self.delay, lambda: [self.peer.send_names(tunnel, m) for m in out]).start()
            return []
        return out

    def first(self, since=0.0):
        """The questions that began an attempt, without repetitions."""
        seen, out = set(), []
        for at, q, raw in list(self.questions):
            if at >= since and q and q.digest == ZEROS and raw not in seen:
                seen.add(raw)
                out.append((at, q))
        return out

    def count(self):
        """The number of different questions. If the handshake takes more than a second, the first question arrives together with
        its repetition, and the answer about names replaces it by a new one at once (section 17.9). Only such a pair counts once."""
        first = self.first()
        replaced = len(first) > 1 and first[1][0] - first[0][0] < 0.5 and \
            sum(q.number == first[0][1].number for at, q, _ in self.questions if at <= first[1][0]) > 1
        return len({raw for _, _, raw in self.questions}) - replaced


class Device(Phone):
    """A phone with updates. After listen, events are collected by a thread as in the app."""

    def __init__(self, t, net, boxes=(), node=None, fetch=True, **config):
        super().__init__(t, net, boxes, node, **config)
        self.boxes, self.events, self.slept = list(boxes), [], 0
        self.allow(fetch)

    def allow(self, fetch):
        """The permission of the administrator. None leaves out the section."""
        self.node.config.pop("bok_updates", None)
        if fetch is not None:
            self.node.config["bok_updates"] = {"fetch": fetch}

    @property
    def private(self):
        return self.net.keys[self.node.cert.raw]

    def tell(self, used=None, seen=None, ask=1, problem=None, when=None, error=None):
        """bok_update_begin. Times are numbers or texts."""
        def text(x):
            return stamp(x) if isinstance(x, int) else x
        got = self.host.call("bok_update_begin", text(used), text(seen), ask, problem, text(when))
        self.t.equal(got, error, f"bok_update_begin({used}, {seen}, {ask}, {problem}, {when})")

    def listen(self):
        """The thread of the app for this run."""
        self.events = []
        self.listener = threading.Thread(target=self._listen, args=(self.events,), daemon=True)
        self.listener.start()

    def next(self, seconds=600):
        """One call of bok_update_wait. Its result contains secrets by purpose."""
        raw = self.host.call("bok_update_wait", seconds=seconds)
        if raw is not None:
            self.t.outputs[:] = [x for x in self.t.outputs if x[1] != raw.encode()]
        return raw and json.loads(raw)

    def _listen(self, events):
        while True:
            try:
                e = self.next()
            except Abort:
                return
            events.append((time.time(), e))
            if e is None:
                return

    def go(self, listen=True, **told):
        """Start, begin and listen."""
        self.start()
        if listen:
            self.listen()
        self.tell(**told)
        return self

    def end(self, what="bok_stop"):
        """A stop, and the end of the thread of the app."""
        took = self.stop()
        self.listener.join(3)
        self.t.check(not self.listener.is_alive() and self.events and self.events[-1][1] is None, f"{what}: bok_update_wait returns NULL")
        return took

    def of(self, kind):
        return [e for _, e in list(self.events) if e and e["event"] == kind]

    def reaches(self, what="reached", seconds=8):
        return self.t.wait(lambda: self.of("reached"), seconds, what, 0.05)

    def gets(self, created, what, seconds=8):
        """Waits for the update with this time, and returns it."""
        def found():
            return [e for e in self.of("update") if e["created"] == stamp(created)]
        self.t.wait(found, seconds, f"{what}: the update of {stamp(created)}", 0.05)
        return (found() or [{}])[0]

    def package(self, created=None, ca=None, node=None, cert=None, keys=None, config=None, **options):
        """A package for this phone, or with other values."""
        return package(ca or CA, x25519(self.private) if node is None else node, [k.secret for k in keys or [self.lab.key]], config or self.settings(), cert=cert or self.node.cert, created=created, **options)

    def settings(self, **changes):
        """The complete settings, as in the template of the administrator. A package must not set logging."""
        return "# from the administrator, gr\u00fc\u00dfe\n" + json.dumps({k: v for k, v in {**self.node.config, **changes}.items() if k != "logging"}) + "\n"

    def refusals(self, since=0):
        """The words of the refused packages in the log."""
        return [re.search(r"problem=(\S+)", x)[1] for x in self.node.grep("An update was refused", since) if "problem=" in x]

    def jump(self, seconds):
        """The phone sleeps, and with it time passes for everybody."""
        self.slept += seconds
        self.node.set_clock((self.node.offset or 0) + seconds, self.slept)
        for b in self.boxes:
            b.peer.offset += seconds

    def forget(self):
        for b in self.boxes:
            b.questions = []


def prepare(t, boxes=1, fetch=True, networks=("10.20.30.1/24",), offset=None, mode="good", **config):
    """A phone that is not started yet, with lighthouses of the suite."""
    net = Net(t, "A", library="A")
    net.certify(net.lab.A, "phone.bok", list(networks), days=(-100, 200))
    net.lab.A.offset = offset
    return Device(t, net, [Mailbox(net, 10 + i, mode=mode) for i in range(boxes)], fetch=fetch, **config)


# --- what a phone takes ---

@test(secs=3, library=True)
def version(t):
    """bok_version has "update": 1 and still the interface 1, and bok.h declares both functions"""
    v = Host(t).json("bok_version")
    t.equal((v.get("update"), v["interface"]), (1, 1), "bok_version")
    with open(f"{os.path.dirname(t.libbok)}/bok.h" if t.libbok.endswith(".so") else f"{t.root}/cmd/libbok/bok.h") as f:
        header = re.sub(r"\s+", " ", f.read())
    t.check("char *bok_update_begin(const char *used, const char *seen, int ask, const char *problem, const char *problem_with);" in header and "char *bok_update_wait(void);" in header, "bok.h")


@test(secs=10, library=True)
def takes_package(t):
    """A package becomes one event with exactly the content that was signed. reached comes before it, and only once. The node runs with the result"""
    p = prepare(t)
    box, now = p.boxes[0], int(time.time())
    second = t.add_key(wire.Key())
    renewed = CA.issue("phone.bok", x25519(p.private), now - 300, now + 300 * DAY, ["10.20.30.1/24"], ["new", "groups"])
    box.package = p.package(now, cert=renewed, keys=[second, p.lab.key], cas=[CA.cert, Authority("other-net").cert])
    p.go()
    e = p.gets(now, "a new package")
    t.need(e, "an update")
    t.equal([x["event"] for _, x in p.events], ["reached", "update"], "the events")
    t.equal(p.events[0][1], {"event": "reached"}, "reached has no other field")
    t.equal(sorted(e), ["changed", "config", "created", "event", "keys", "pki"], "fields of the update")
    t.equal((e["config"], e["keys"], e["changed"]), (p.settings(), f"{second.text}\n{p.lab.key.text}\n", ["ca"]), "settings, network keys, changed")
    opened = updates.Package(box.package).open(p.private)
    t.equal(e["pki"], {"ca": "".join(c.pem for c in opened.cas), "cert": renewed.pem, "key": to_pem("NEBULA X25519 PRIVATE KEY", p.private)}, "pki")
    r = p.host.check(e["config"], e["keys"], json.dumps(e["pki"]))
    t.check("error" not in r and r["certificate"].get("groups") == ["new", "groups"], f"bok_check accepts it unchanged: {str(r)[:200]}")
    q = box.questions[0][1]
    t.equal((q.used, q.seen, q.problem, q.when), (0, 0, 0, 0), "fields of the first question")
    lines = p.node.grep("An update is available")
    t.check(len(lines) == 1 and "level=INFO" in lines[0] and "created=" in lines[0] and "10.20.30.10" in lines[0], f"the log: {lines}")
    t.equal(len(p.node.grep("A lighthouse has answered")), 1, "the line about the answer")
    time.sleep(1)
    t.equal(len(p.events), 2, "no further event")
    p.end()
    p.node.config, p.node.pki, p.node.keys = json.loads(e["config"].split("\n", 1)[1]), e["pki"], [second, p.lab.key]
    box.peer.key = second
    p.go(used=now, seen=now)
    p.reaches("the node reaches the lighthouse with the new key and certificate")
    q = box.first()[-1][1]
    t.equal((q.used, q.seen, box.peer.of("10.20.30.1").cert.groups, p.of("update")), (now, now, ["new", "groups"], []), "with the new settings: the question, the certificate, and no further update")
    p.end()


@test(secs=8, library=True)
def vectors(t):
    """The library opens both vectors of section 17.13 and returns their values"""
    v = Pattern()
    net = Net(t, "A", library="A")
    n = net.lab.A
    n.cert, n.vpn, net.ca = v.cert, "10.20.30.7", v.ca
    net.keys[v.cert.raw] = v.node
    n.pki = {"ca": v.ca.cert.pem, "cert": v.cert.pem, "key": to_pem("NEBULA X25519 PRIVATE KEY", v.node)}
    p = Device(t, net, [Mailbox(net, 10)])
    for two in (False, True):
        p.boxes[0].package = v.make(two)["package"]
        p.go()
        e = p.gets(v.created + two, what := f"vector, {'two of each' if two else 'one of each'}")
        want = {"event": "update", "created": stamp(v.created + two), "changed": e.get("changed"), "config": v.config, "keys": "".join(wire.Key(k).text + "\n" for k in [v.network] + [v.second] * two),
                "pki": {"ca": "".join(c.pem for c in [v.ca.cert] + [v.other.cert] * two), "cert": v.cert.pem, "key": n.pki["key"]}}
        t.equal(e, want, what)
        t.equal(sorted(e.get("changed", [])), sorted(["ca"] * two + ["lighthouses"]), f"{what}, changed: the settings of the vector have no lighthouse")
        p.end()


@test(secs=14, library=True)
def changed(t):
    """The field changed: only another set of CAs, and other lighthouses or their entries in static_host_map"""
    p = prepare(t)
    box, now, c = p.boxes[0], int(time.time()), p.node.config
    other, entry, far = Authority("other-net"), c["static_host_map"]["10.20.30.10"], ["192.0.2.99:23817"]
    rows = [("nothing", {}, {}, []), ("the firewall and a name", {"firewall": {"inbound": [], "outbound": c["firewall"]["outbound"]}, "bok_names": {"zone": "lab"}}, {}, []), ("one more CA", {}, {"cas": [CA.cert, other.cert]}, ["ca"]),
            ("a second lighthouse", {"static_host_map": {"10.20.30.10": entry, "10.20.30.11": entry}, "lighthouse": {"hosts": ["10.20.30.10", "10.20.30.11"], "interval": 5}}, {}, ["lighthouses"]),
            ("another address of the lighthouse", {"static_host_map": {"10.20.30.10": far}}, {}, ["lighthouses"]), ("an entry that belongs to no lighthouse", {"static_host_map": {"10.20.30.10": entry, "10.20.30.99": entry}}, {}, []),
            ("both", {"static_host_map": {"10.20.30.10": far}}, {"cas": [CA.cert, other.cert]}, ["ca", "lighthouses"])]
    for i, (what, change, options, want) in enumerate(rows):
        box.package = p.package(now + i, config=p.settings(**change), **options)
        p.go()
        t.equal(sorted(p.gets(now + i, what).get("changed", ["no update"])), want, what)
        p.end()


@test(secs=14, library=True)
def accepts(t):
    """What may differ from the present certificate: the end in both directions, groups, version, the order of the networks. The CA that has expired is no matter of the signature"""
    p = prepare(t, networks=("10.20.30.1/24", "2001:db8:30::1/64"))
    box, now, c = p.boxes[0], int(time.time()), p.node.cert
    public, addresses = x25519(p.private), c.networks

    def issue(end=c.not_after, networks=addresses, groups=(), start=now - 300):
        return CA.issue("phone.bok", public, start, end, networks, groups)
    rows = [("the certificate in use", c), ("the same end", issue()), ("an earlier end", issue(now + 600)), ("a later end", issue(c.not_after + 100 * DAY)), ("the networks in another order", issue(networks=addresses[::-1])),
            ("groups", issue(groups=["a", "b"])), ("a certificate that began before the present one", issue(start=c.not_before - DAY))]
    for i, (what, cert) in enumerate(rows):
        box.package = p.package(now + i, cert=cert)
        p.go()
        t.equal(p.gets(now + i, what).get("pki", {}).get("cert"), cert.pem, what)
        p.end()
    # From groups to none, and from version 2 to version 1.
    one = prepare_again(p, ["10.20.30.1/24"], ["phones"])
    v1 = names.issue_v1(CA, "phone.bok", x25519(p.private), now - 300, now + 100 * DAY, ["10.20.30.1/24"])
    for i, (what, cert) in enumerate((("no groups any more", CA.issue("phone.bok", x25519(p.private), now - 300, now + DAY, one.networks)), ("version 1", v1))):
        box.package = p.package(now + 20 + i, cert=cert)
        p.go()
        t.equal(p.gets(now + 20 + i, what).get("pki", {}).get("cert"), cert.pem, what)
        p.end()


@test(secs=8, library=True)
def field_of_check(t):
    """bok_check has the field updates, true only with fetch: true, for settings from everywhere: a text, a reply, an invitation and a package"""
    p = prepare(t)
    host, box, now, c = p.host, p.boxes[0], int(time.time()), {k: v for k, v in p.node.config.items() if k not in ("bok_updates", "logging")}
    keys, pki = p.lab.key.text + "\n", json.dumps(p.node.pki)

    def field(config, keys=keys, pki=pki):
        r = host.check(config if isinstance(config, str) else json.dumps(config), keys, pki)
        t.need("error" not in r, f"bok_check accepts it: {str(r)[:200]}")
        return r.get("updates", "missing")
    rows = [("no section", None, False), ("an empty section", {}, False), ("fetch: true", {"fetch": True}, True), ("fetch: false", {"fetch": False}, False), ("only directory", {"directory": "/etc/bok/updates"}, False), ("both", {"directory": "/etc/bok/updates", "fetch": True}, True)]
    for what, section, want in rows:
        t.equal(field(c if section is None else {**c, "bok_updates": section}), want, what)
    for text, want in (("bok_updates: {fetch: true}\n", True), ("bok_updates:\n  fetch: True\n", True), ("bok_updates:\n  fetch: false # true\n", False), ("# bok_updates: {fetch: true}\n", False), ("other: {fetch: true}\n", False)):
        t.equal(field("bok: {}\n" + text), want, f"in YAML: {text!r}")
    r = host.check(json.dumps({**c, "bok_updates": {"fetch": "x"}}), keys, pki)
    t.equal(sorted(r), ["code", "error"], "an error has no such field")
    for fetch in (True, False, None):
        config = json.dumps(c if fetch is None else {**c, "bok_updates": {"fetch": fetch}})
        phone, node = enroll.Phone("phone.bok"), os.urandom(32)
        t.secrets.update(forms("node key", node))
        results = {"a reply": ("bok_enroll_open", phone.state, enroll.reply(phone.request, CA, [p.lab.key.secret], config), None),
                   "an invitation": ("bok_invite_open", enroll.invitation(node, CA, [p.lab.key.secret], config), 1, None, None)}
        for what, call in results.items():
            r = json.loads(host.call(*call))
            t.outputs[:] = [x for x in t.outputs if x[0] != call[0]]
            t.need("error" not in r, f"{what}: {r.get('error')}")
            t.equal(field(r["config"], r["keys"], json.dumps(r["pki"])), bool(fetch), f"{what} with {fetch}")
        # The last package has fetch: false. Without the section, bok update would refuse it, but the library takes it.
        now += 1
        box.package = p.package(now, config=config + "\n")
        p.go()
        e = p.gets(now, f"a package with {fetch}")
        t.need(e, "the package")
        t.equal(field(e["config"], e["keys"], json.dumps(e["pki"])), bool(fetch), f"a package with {fetch}")
        p.end()


def prepare_again(p, networks, groups):
    """Another certificate for the phone."""
    return p.net.certify(p.node, "phone.bok", networks, groups=groups)


@test(secs=4, library=True)
def other_formats(t):
    """A package is neither a reply nor an invitation, whatever is changed around its content, and a reply and an invitation are no package"""
    host, now = Host(t), int(time.time())
    phone, ca = enroll.Phone("phone.bok"), CA
    cert = ca.issue("phone.bok", phone.request.node, networks=["10.20.30.1/24"])
    key, config = t.add_key(wire.Key()).secret, "bok: {}\n"
    q = phone.request
    good = enroll.content(q.hash, [ca.cert], cert, [key], config, now)

    def opened(function, *args):
        r = json.loads(host.call(function, *args))
        t.outputs[:] = [x for x in t.outputs if x[0] != function]
        return r
    r = opened("bok_enroll_open", phone.state, enroll.seal(q, enroll.sign_content(ca, good)), None)
    t.check("error" not in r, f"precondition: a correct reply: {r.get('error')}")
    r = opened("bok_enroll_open", phone.state, enroll.seal(q, enroll.sign_content(ca, good, b"bok update 1")), None)
    t.equal(r.get("code"), "other_ca", "a reply with the signature of a package")
    node = os.urandom(32)
    t.secrets.update(forms("node key", node))
    c = ca.issue("phone.bok", x25519(node), networks=["10.20.30.1/24"])
    plain = enroll.content(node, [ca.cert], c, [key], config, now)
    r = opened("bok_invite_open", enroll.pack_invitation(enroll.sign_content(ca, plain, enroll.INVITE)), 1, None, None)
    t.check("error" not in r, f"precondition: a correct invitation: {r.get('error')}")
    r = opened("bok_invite_open", enroll.pack_invitation(enroll.sign_content(ca, plain, b"bok update 1")), 1, None, None)
    t.equal(r.get("code"), "other_ca", "an invitation with the signature of a package")
    raw = package(ca, q.node, [key], config, cert=cert, created=now)
    for word, function, args in (("bokrep", "bok_enroll_open", (phone.state,)), ("bokinv", "bok_invite_open", ())):
        for what, content in (("a package", raw), ("without its header", raw[76:-64]), ("with 8 bytes of the header", raw[8:16] + raw[76:-64])):
            text = enroll.to_text(word, content)
            r = opened(function, *args, text, None) if args else opened(function, text, 1, None, None)
            t.check(r.get("code") in ("format", "other_device", "not_encrypted", "password_needed"), f"{what} as {word}1: {r.get('code')}")


@test(secs=10, library=True)
def second_address(t):
    """A new address of the lighthouse beside the old one under its IPv4-mapped form: the change is named every time"""
    p = prepare(t)
    box, now = p.boxes[0], int(time.time())
    entry, got = p.node.config["static_host_map"][box.vpn], []
    for i in range(8):
        box.package = p.package(now + i, config=p.settings(static_host_map={box.vpn: ["192.0.2.99:23817"], f"::ffff:{box.vpn}": entry}))
        p.go()
        got.append(p.gets(now + i, "the package").get("changed"))
        p.end()
    t.equal(got, [["lighthouses"]] * 8, "changed in 8 runs")


def refuse_rows(t, part, parts=3):
    """Every row of section 17.3 with a package that fails there. The word is in the log, and the app gets no event."""
    p = prepare(t)
    box, stranger, now = p.boxes[0], Authority("other-net"), int(time.time())
    rows = list(damaged_packages(CA, stranger, p.private, p.node.cert, [p.lab.key.secret], now))
    for what, raw, want in rows[part::parts]:
        box.package = raw
        since = len(p.node.log())
        p.go()
        p.reaches(f"{what}: reached")
        if want == "ignored":
            time.sleep(0.5)
        else:
            t.wait(lambda: p.refusals(since), 5, f"{what}: a line in the log")
        t.equal((p.refusals(since), p.of("update")), ([] if want == "ignored" else [want], []), what)
        lines = p.node.grep("An update was refused", since)
        t.check(all("level=WARN" in x and "10.20.30.10" in x for x in lines), f"{what}: level and lighthouse: {lines}")
        p.end()
        if len(t.failures) > 12:
            break
    t.note(rows=len(rows[part::parts]))


@test(secs=26, cost=0, library=True)
def refuses_1(t):
    """Each step of section 17.3 with a package that fails there, a third of the rows"""
    refuse_rows(t, 0)


@test(secs=26, cost=0, library=True)
def refuses_2(t):
    """Each step of section 17.3 with a package that fails there, the second third"""
    refuse_rows(t, 1)


@test(secs=26, cost=0, library=True)
def refuses_3(t):
    """Each step of section 17.3 with a package that fails there, the last third"""
    refuse_rows(t, 2)


@test(secs=14, library=True)
def only_the_header(t):
    """Too large, foreign, old or future packages are given up after the first part, a good one is fetched completely"""
    p = prepare(t)
    box, now, stranger = p.boxes[0], int(time.time()), Authority("other-net")
    long = p.settings() + "#" * 9000 + "\n"
    good = p.package(now, config=long)
    for what, raw, told, count in (("for another node", p.package(now, node=x25519(os.urandom(32)), config=long), {}, 1), ("a foreign CA", p.package(now, ca=stranger, cas=[stranger.cert], config=long), {}, 1),
                                   ("the time of seen", good, {"seen": now, "used": now - 5}, 1), ("25 hours ahead", p.package(now + 25 * 3600, config=long), {}, 1), ("a good one", good, {"seen": now - 1}, None)):
        # A lighthouse that does not look at seen.
        box.questions = []
        box.twist = lambda q, out, raw=raw: [updates.answer(raw, updates.question(offset=q.offset, digest=q.digest, size=q.size, number=q.number))]
        p.go(**told)
        p.reaches(f"{what}: reached")
        if count is None:
            p.gets(now, what)
            t.check(9 <= box.count() <= 30, f"{what}: {box.count()} questions")
        else:
            time.sleep(0.8)
            t.equal((box.count(), p.of("update")), (count, []), f"{what}: number of questions")
        p.end()
    box.questions = []
    box.twist = lambda q, out: [names.reply(q.number, 0, b"x" * 32, 65537, good[:q.size - 50], kind=4)]
    p.go()
    time.sleep(1.2)
    t.equal((box.count(), p.of("update")), (1, []), "65537 bytes: number of questions")
    p.end()


@test(secs=30, library=True)
def largest(t):
    """Packages of 32000 bytes, also with the smallest max_datagram, and of 65536 bytes arrive completely. One byte more is refused"""
    p = prepare(t)
    box, now = p.boxes[0], int(time.time())
    base = len(p.package(now))
    box.package = p.package(now, config=p.settings() + "#" * (32000 - base))
    p.go()
    p.gets(now, "32000 bytes")
    t.note(questions=len(box.questions))
    p.end()
    small = p.settings()
    p.node.config["bok"] = {"max_datagram": 576}
    box.package, box.questions = p.package(now, config=small + "#" * 8000), []
    p.go()
    p.gets(now, "with max_datagram 576", 20)
    t.check(max(q.size for _, q, _ in box.questions) <= 460, "lengths with max_datagram 576")
    p.end()
    p.node.config["bok"] = {}
    many = [(a := Authority(f"net{i}")).issue(f"net{i}", a.public, now - DAY, now + DAY, groups=[f"group-{j:04}-" + "x" * 50 for j in range(230)], ca=True) for i in range(3)]
    for extra in (0, 1):
        fill = 65536 + extra - len(p.package(now + 5, cas=[CA.cert, *many]))
        t.need(0 < fill < 32000, f"precondition: a filler of {fill} bytes")
        box.package, since = p.package(now + 5, cas=[CA.cert, *many], config=p.settings() + "#" * fill), len(p.node.log())
        t.equal(len(box.package), 65536 + extra, "precondition: size")
        p.go()
        if extra:
            time.sleep(2)
            t.equal(p.of("update"), [], "65537 bytes")
        else:
            t.wait(lambda: p.of("update") or p.refusals(since), 20, "65536 bytes arrive")
            t.equal((len(p.of("update")), p.refusals(since)), (1, []), f"65536 bytes, {len(p.settings()) + fill} of them settings")
        p.end()


# --- when and what it asks ---

@test(secs=72, cost=0, library=True)
def until_the_first(t):
    """Lighthouses that do not answer: questions at once, after 10 and 30 seconds and not before 60 seconds again, each repeated after 1 and 3 seconds"""
    p = prepare(t, 2, mode="silent")
    p.start()
    time.sleep(1.5)
    t.equal([len(b.questions) for b in p.boxes], [0, 0], "no question before bok_update_begin")
    p.listen()
    begun = time.time()
    p.tell()
    time.sleep(max(0, begun + 62 - time.time()))
    for b in p.boxes:
        at = [round(a - begun, 1) for a, _ in b.first()]
        t.note(**{f"seconds_{b.vpn}": at})
        # The next one comes after 90 seconds.
        t.check(len(at) == 3 and at[0] < 1 and 8 <= at[1] <= 11.5 and 28 <= at[2] <= 31.5, f"times of the questions to {b.vpn}: {at}")
        for _, q in b.first()[:3]:
            same = [a for a, y, _ in b.questions if y.number == q.number]
            t.equal([round(a - same[0]) for a in same], [0, 1, 3], "the same question again after 1 and 3 seconds")
    t.equal(p.of("reached"), [], "a tunnel without an answer is not reached")
    t.check(p.host.status()["peers"], "precondition: there are tunnels")
    p.boxes[0].mode = "good"
    p.host.call("bok_rebind")
    p.reaches("bok_rebind without an answer so far asks at once", 5)
    p.end()


@test(secs=36, cost=0, library=True)
def names_do_not_count(t):
    """A lighthouse that answers only for names, as 1.2.0: reached, but the questions for updates go on after 10 and 30 seconds"""
    p = prepare(t, mode="names")
    box, begun = p.boxes[0], time.time()
    p.go()
    p.reaches()
    time.sleep(max(0, begun + 33 - time.time()))
    at = [round(a - begun, 1) for a, _ in box.first()]
    # The first answer about names can lead to one more question at once.
    t.check(len(at) in (3, 4) and at[-3] < 5 and 8 <= at[-2] - at[0] <= 12 and 28 <= at[-1] - at[0] <= 32, f"times of the questions: {at}")
    p.end()


def older_lighthouse(t, ask, minutes, asks):
    """A lighthouse that answers only for names, as 1.2.0. The search ends after 10 minutes. Whether the node still asks once at
    that moment is left open, so the questions count from a minute later on."""
    p = prepare(t, mode="names", offset=0)
    box = p.boxes[0]
    p.go(ask=ask)
    p.reaches()
    time.sleep(4)
    p.jump(11 * 60)
    time.sleep(66)      # the node looks once a minute
    n = len(box.first())
    p.jump(minutes * 60)
    came = t.wait(lambda: len(box.first()) > n, 66, "a question", 0.1) if asks else time.sleep(66) or len(box.first()) > n
    t.equal(bool(came), asks, f"a question within {minutes} minutes after the end of the search")
    if not asks:
        p.host.call("bok_rebind")
        t.check(t.wait(lambda: len(box.first()) > n, 5, "a question", 0.1), "bok_rebind begins a new search")
    p.end()


@test(secs=145, cost=0, library=True)
def older_lighthouse_1(t):
    """A lighthouse that answers only for names, with permission: no question every 10 minutes after the search, and bok_rebind begins a new one"""
    older_lighthouse(t, 1, 11, False)


@test(secs=145, cost=0, library=True)
def older_lighthouse_2(t):
    """The same: a question 60 to 75 minutes later"""
    older_lighthouse(t, 1, 76, True)


@test(secs=145, cost=0, library=True)
def older_lighthouse_3(t):
    """The same without permission: no more questions in this run, also not after 76 minutes, until bok_rebind"""
    older_lighthouse(t, 0, 76, False)


@test(secs=14, cost=0, library=True)
def updates_after_names(t):
    """A lighthouse that answers for names at once, and for updates only after 5 seconds: the package arrives with the question after 10 seconds"""
    p = prepare(t, mode="names")
    box, now, begun = p.boxes[0], int(time.time()), time.time()
    box.package = p.package(now)
    p.go(used=now - 100)
    p.reaches()
    time.sleep(max(0, begun + 5 - time.time()))
    box.mode = "good"
    arrived = t.wait(lambda: p.of("update"), 32, "the package", 0.1)
    seconds = round(time.time() - begun, 1)
    t.note(seconds=seconds)
    t.check(arrived and seconds < 14, f"the package arrives after {seconds} s")
    p.end()


def late_lighthouse(t, seconds, ask=1):
    """The network of the phone comes some seconds after its start. The names are then answered at another time than the
    questions for updates, and must not put these off by an hour."""
    p = prepare(t)
    box, now = p.boxes[0], int(time.time())
    box.package, box.silent = p.package(now), True
    begun = time.time()
    p.go(used=now - 100, ask=ask)
    time.sleep(max(0, begun + seconds - time.time()))
    box.silent = False
    p.reaches("reached", 70)
    if ask:
        p.gets(now, f"a lighthouse that comes up after {seconds} s", 90)
    else:
        t.wait(lambda: box.questions, 90, "the lighthouse hears of the phone", 0.1)
        t.equal([q.word for _, q, _ in box.questions[:1]], ["off"], "what it hears")
    t.note(seconds=round(time.time() - begun))
    p.end()


@test(secs=20, cost=0, library=True)
def late_lighthouse_1(t):
    """A lighthouse that can be reached 9 seconds after the start: the package arrives within 90 seconds"""
    late_lighthouse(t, 9)


@test(secs=45, cost=0, library=True)
def late_lighthouse_2(t):
    """A lighthouse that can be reached 40 seconds after the start: the package arrives within 90 seconds"""
    # The question after 30 seconds has been given up, and the round for the names has begun after 38.
    late_lighthouse(t, 40)


@test(secs=20, cost=0, library=True)
def late_lighthouse_3(t):
    """The same after 9 seconds without permission: the lighthouse hears off in this run"""
    late_lighthouse(t, 9, 0)


@test(secs=75, cost=0, library=True)
def rebind_during_question(t):
    """The phone wakes up, asks without a network, and the network with bok_rebind comes 5 seconds later: the package arrives soon"""
    p = prepare(t, offset=0)
    box, now = p.boxes[0], int(time.time())
    p.go(used=now - 100)
    p.reaches()
    time.sleep(1.5)
    n = len(box.first())
    box.package, box.mode = p.package(now), "silent"
    p.jump(5 * 3600)
    t.need(t.wait(lambda: len(box.first()) > n, 66, "a question after 5 hours", 0.1), "a question")
    time.sleep(5)
    t.equal(p.of("update"), [], "precondition: it was not answered")
    box.mode, begun = "good", time.time()
    p.host.call("bok_rebind")
    p.gets(now, "after bok_rebind", 15)
    t.note(seconds=round(time.time() - begun, 1))
    p.end()


@test(secs=100, cost=0, library=True)
def searches_again(t):
    """The question after an hour is not answered: a new search begins with questions after 10 and 30 seconds, and the package arrives without waiting for the next hour"""
    p = prepare(t, offset=0)
    box, now = p.boxes[0], int(time.time())
    p.go(used=now - 100)
    p.reaches()
    time.sleep(1.5)
    n = len(box.first())
    box.package, box.mode = p.package(now), "silent"
    p.jump(76 * 60)
    t.need(t.wait(lambda: len(box.first()) > n, 66, "a question after 76 minutes", 0.1), "a question")
    begun = box.first()[n][0]
    time.sleep(max(0, begun + 20 - time.time()))
    box.mode = "good"
    p.gets(now, "the package", 15)
    at = [round(a - begun, 1) for a, _ in box.first()[n:]]
    t.check(len(at) == 3 and 8 <= at[1] <= 12 and 28 <= at[2] <= 32, f"times of the questions of the new search: {at}")
    p.end()


@test(secs=85, cost=0, library=True)
def broken_transfer(t):
    """A transfer breaks off because the network goes away. It is begun again after 10 minutes, not after an hour"""
    p = prepare(t, offset=0)
    box, now = p.boxes[0], int(time.time())
    box.package = p.package(now, config=p.settings() + "#" * 6000)
    box.twist = lambda q, out: [out] if box.count() < 4 else []
    p.go(used=now - 100)
    p.reaches()
    time.sleep(10)
    t.check(box.count() >= 4 and p.of("update") == [] and p.refusals() == [], f"precondition: broken off after {box.count()} questions, without a refusal")
    box.twist = None
    p.jump(11 * 60)
    p.gets(now, "the package after 11 minutes", 66)
    p.end()


@test(secs=10, library=True)
def removed_during_exchange(t):
    """The administrator removes a package while a phone fetches it: this is no damage, and a new package arrives with the next question"""
    p = prepare(t, offset=0)
    box, now = p.boxes[0], int(time.time())
    raw = p.package(now, config=p.settings() + "#" * 6000)

    def twist(q, out):
        return [updates.answer(raw if box.count() < 4 else box.package, box.questions[-1][2])]
    box.twist = twist
    p.go(used=now - 100)
    p.reaches()
    time.sleep(2)
    t.check(box.count() >= 4, f"precondition: removed in the middle, after {box.count()} questions")
    t.equal((p.of("update"), p.refusals()), ([], []), "no update, and nothing was refused")
    box.package = p.package(now + 5)
    p.jump(11 * 60)
    p.host.call("bok_rebind")
    p.gets(now + 5, "a new package with the next question")
    p.end()


@test(secs=75, cost=0, library=True)
def after_an_hour(t):
    """After the first answer the next questions come when 60 to 75 minutes have passed, also during sleep"""
    p = prepare(t, 2, offset=0)
    p.go(used=1000, seen=2000)
    p.reaches()
    t.wait(lambda: all(b.questions for b in p.boxes), 3, "both were asked")
    time.sleep(1)
    seen = [len(b.questions) for b in p.boxes]
    p.jump(76 * 60)
    begun = time.time()
    t.wait(lambda: all(len(b.questions) > n for b, n in zip(p.boxes, seen)), 66, "questions within a minute after 76 minutes of sleep", 0.2)
    t.note(seconds=round(time.time() - begun))
    for b in p.boxes:
        q = b.first()[-1][1]
        t.equal((q.used, q.seen, q.problem), (1000, 2000, 0), "the same fields")
    t.equal(len(p.of("reached")), 1, "reached comes only once in a run")
    p.end()


@test(secs=75, cost=0, library=True)
def not_before_an_hour(t):
    """Within 59 minutes after the first answer nothing is asked"""
    p = prepare(t, 2, offset=0)
    p.go()
    p.reaches()
    time.sleep(1.5)
    seen = [len(b.questions) for b in p.boxes]
    p.jump(58 * 60)
    time.sleep(63)
    t.equal([len(b.questions) for b in p.boxes], seen, "number of questions after 59 minutes")
    p.end()


@test(secs=16, cost=0, library=True)
def rebind(t):
    """bok_rebind asks if the last answer is more than 10 minutes old, and not before"""
    p = prepare(t, 2, offset=0)
    p.go()
    p.reaches()
    time.sleep(1.5)

    def asked(what, want):
        seen = [len(b.first()) for b in p.boxes]
        p.host.call("bok_rebind")
        time.sleep(1.5)
        t.equal([len(b.first()) - n for b, n in zip(p.boxes, seen)], [want, want], what)
    asked("directly after the answer", 0)
    p.jump(9 * 60)
    asked("after 9 minutes", 0)
    p.jump(2 * 60)
    asked("after 11 minutes", 1)
    asked("and directly after that", 0)
    p.end()


@test(secs=16, library=True)
def lengths(t):
    """The first question has 126 to 350 bytes, every further one 600 to 1100, evenly distributed, and each number is another one"""
    p = prepare(t, 16)
    now = int(time.time())
    raw = p.package(now, config=p.settings() + "#" * 6000)
    first, further, numbers = [], [], set()
    for _ in range(3):
        for b in p.boxes:
            b.package, b.questions = raw, []
        p.go()
        # A lighthouse whose tunnel comes late is given up after its first part, because the package is already there.
        p.gets(now, "the package")
        time.sleep(1.5)
        for b in p.boxes:
            for q, m in {m: (q, m) for _, q, m in b.questions}.values():
                (first if q.digest == ZEROS else further).append(len(m))
                numbers.add(m[2:10])
                t.check(m[46:50] == bytes(4) and not any(m[63:]), "zeros where the document says zeros")
        p.end()
    t.need(first and further, "questions")
    t.note(first=[len(first), min(first), max(first)], further=[len(further), min(further), max(further)])
    for what, sizes, low, high, least in (("first", first, 126, 350, 48), ("further", further, 600, 1100, 200)):
        t.check(len(sizes) >= least and low <= min(sizes) and max(sizes) <= high, f"{what}: {len(sizes)} questions with {min(sizes)} to {max(sizes)} bytes")
        middle, spread = sum(sizes) / len(sizes), (high - low) / 12**0.5
        t.check(abs(middle - (low + high) / 2) < 5 * spread / len(sizes)**0.5, f"{what}: the mean {middle:.0f} fits an even distribution")
        t.check(max(sizes) - min(sizes) > 0.8 * (high - low), f"{what}: the whole range is used")
    t.equal(len(numbers), len(first) + len(further), "no number twice")


@test(secs=16, library=True)
def tells(t):
    """The fields of a question: used and seen, each problem of the app with its time, off, and times that lie too far ahead"""
    p = prepare(t)
    box, now = p.boxes[0], int(time.time())
    rows = [("nothing", {}, (0, 0, 0, 0)), ("used", {"used": now - 100}, (now - 100, now - 100, 0, 0)), ("both", {"used": now - 100, "seen": now - 50}, (now - 100, now - 50, 0, 0)), ("seen is less than used", {"used": now - 50, "seen": now - 100}, (now - 50, now - 50, 0, 0)),
            *[(w, {"used": now - 100, "seen": now - 50, "problem": w, "when": now - 50}, (now - 100, now - 50, i, now - 50)) for i, w in enumerate(updates.APP, 1)],
            ("a problem that used has reached", {"used": now - 50, "seen": now - 50, "problem": "unreached", "when": now - 50}, (now - 50, now - 50, 0, None)), ("ask 0", {"used": now - 100, "ask": 0}, (now - 100, now - 100, 6, 0)),
            ("ask 0 and a problem", {"used": now - 100, "ask": 0, "problem": "declined", "when": now - 50}, (now - 100, now - 100, 6, 0)), ("ask is another number", {"ask": -7}, (0, 0, 0, 0)),
            ("used 23 hours ahead", {"used": now + 23 * 3600}, (now + 23 * 3600, now + 23 * 3600, 0, 0)), ("used 25 hours ahead", {"used": now + 25 * 3600}, (0, 0, 0, 0)), ("seen 25 hours ahead", {"used": now - 100, "seen": now + 25 * 3600}, (now - 100, now - 100, 0, 0)),
            ("both in the far future", {"used": FAR, "seen": FAR}, (0, 0, 0, 0))]
    for what, told, want in rows:
        box.questions = []
        p.go(**told)
        t.wait(lambda: box.questions, 8, f"{what}: a question", 0.05)
        q = box.questions[0][1] if box.questions else None
        t.equal(q and (q.used, q.seen, q.problem, None if want[3] is None else q.when), want, what)
        p.end()


@test(secs=24, library=True)
def told_again(t):
    """A later bok_update_begin changes what the next question says and never lowers seen, but asks nothing by itself"""
    p = prepare(t, offset=0)
    box, now = p.boxes[0], int(time.time())
    p.go(used=now - 100, seen=now - 10)
    p.reaches()
    time.sleep(1)

    def quiet(what, **told):
        n = len(box.questions)
        p.tell(**told)
        time.sleep(1.2)
        t.equal(len(box.questions), n, f"{what}: no question")

    def next_question():
        p.jump(11 * 60)
        k = len(box.first())
        p.host.call("bok_rebind")
        t.wait(lambda: len(box.first()) > k, 5, "a question")
        q = box.first()[-1][1]
        time.sleep(0.5)
        return q.used, q.seen, q.word, q.when
    quiet("the same values", used=now - 100, seen=now - 10)
    quiet("a problem and a smaller seen", used=now - 100, seen=now - 90, problem="declined", when=now - 10)
    t.equal(next_question(), (now - 100, now - 10, "declined", now - 10), "the next question")
    quiet("the new settings are in use", used=now - 5, seen=now - 5)
    t.equal(next_question(), (now - 5, now - 5, None, 0), "the question after that")
    # A package that comes in this run raises seen, whatever the app says.
    box.package = p.package(now)
    t.equal(next_question()[:2], (now - 5, now - 5), "with a new package at the lighthouse")
    p.gets(now, "the package")
    quiet("the user is asked", used=now - 5, seen=now - 5, problem="asking", when=now)
    t.equal(next_question(), (now - 5, now, "asking", now), "nothing is fetched twice in one run")
    t.equal(len(p.of("update")), 1, "one event")
    quiet("ask from 1 to 0", used=now - 5, seen=now - 5, ask=0)
    p.end()
    p.go(used=now - 5, seen=now - 5)
    p.gets(now, "after a new start it is fetched again, because the app has not stored it")
    p.end()


@test(secs=75, cost=0, library=True)
def allowed_later(t):
    """ask from 0 to 1 in a later call: all lighthouses are asked at once and the package arrives. The hour counts from then on"""
    p = prepare(t, 2, offset=0)
    now = int(time.time())
    p.boxes[1].package = p.package(now)
    p.go(used=now - 100, ask=0)
    p.reaches()
    time.sleep(1)
    t.equal(([b.questions[0][1].word for b in p.boxes], p.of("update")), (["off", "off"], []), "ask 0")
    p.jump(50 * 60)
    seen, begun = [len(b.first()) for b in p.boxes], time.time()
    p.tell(used=now - 100, ask=1)
    p.gets(now, "the package", 4)
    t.check(time.time() - begun < 3, "at once")
    t.equal([len(b.first()) - n for b, n in zip(p.boxes, seen)], [1, 1], "both lighthouses were asked once")
    t.equal([(q.used, q.problem) for b in p.boxes for _, q in b.first()[-1:]], [(now - 100, 0)] * 2, "without the problem off")
    seen = [len(b.first()) for b in p.boxes]
    p.tell(used=now - 100, ask=1, problem="asking", when=now)
    p.tell(used=now - 100, ask=0)
    time.sleep(1.2)
    t.equal([len(b.first()) for b in p.boxes], seen, "from 1 to 1 and from 1 to 0: no question")
    p.tell(used=now - 100, ask=1)
    t.wait(lambda: all(len(b.first()) == n + 1 for b, n in zip(p.boxes, seen)), 4, "from 0 to 1 once more")
    time.sleep(1)
    # 76 minutes after the first questions, but only 26 after the last ones.
    seen = [len(b.first()) for b in p.boxes]
    p.jump(26 * 60)
    time.sleep(62)
    t.equal([len(b.first()) for b in p.boxes], seen, "the hour counts from the change")
    p.end()


# --- several lighthouses ---

@test(secs=12, library=True)
def several(t):
    """Six lighthouses with different packages: the newest one wins, whatever the others hand out, and nobody hears of a time that was not signed"""
    p = prepare(t, 6)
    now = int(time.time())
    older, newest = p.package(now - 50), p.package(now)
    broken = newest[:300] + bytes([newest[300] ^ 1]) + newest[301:]
    future, fresh = (updates.header(x25519(p.private), at, CA.cert.fingerprint) + os.urandom(400) for at in (FAR, now + 3600))
    for b, raw in zip(p.boxes, (older, newest, None, broken, future, fresh)):
        b.package = raw
    p.boxes[1].delay = 0.4  # the newest one arrives last
    p.go(used=now - 100, seen=now - 90)
    p.gets(now, "the newest package")
    got = [e["created"] for e in p.of("update")]
    t.check(got in ([stamp(now)], [stamp(now - 50), stamp(now)]), f"updates: {got}")
    time.sleep(0.5)
    t.equal(sorted(p.refusals()), ["damaged", "damaged"], "two lighthouses with damaged packages. The one from the far future is ignored")
    for b in p.boxes:
        t.check(b.questions and all(q.seen in (now - 90, now - 50, now) and q.when == 0 for _, q, _ in b.questions), f"no question to {b.vpn} names a time that was not signed")
    p.end()
    p.forget()
    p.go(used=now, seen=now)
    t.wait(lambda: all(b.questions for b in p.boxes), 5, "after a new start all six are asked")
    time.sleep(1)
    t.equal(p.of("update"), [], "nothing new")
    p.end()


@test(secs=80, cost=0, library=True)
def bad_lighthouse_later(t):
    """A lighthouse with a damaged package is left out for 24 hours, the others are asked after an hour, and nobody else hears of it"""
    p = prepare(t, 3, offset=0)
    now, stranger = int(time.time()), Authority("other-net")
    good = p.package(now)
    p.boxes[0].package = good[:300] + bytes([good[300] ^ 1]) + good[301:]
    p.boxes[1].package = p.package(now, ca=stranger, cas=[stranger.cert])
    p.go()
    t.wait(lambda: len(p.refusals()) == 2, 8, "two refusals")
    t.equal(sorted(p.refusals()), ["damaged", "other_ca"], "the words")
    time.sleep(1)
    seen = [len(b.first()) for b in p.boxes]
    p.jump(76 * 60)
    t.wait(lambda: all(len(b.first()) > n for b, n in zip(p.boxes[1:], seen[1:])), 66, "the other two are asked after 76 minutes", 0.2)
    time.sleep(1)
    t.equal(len(p.boxes[0].first()), seen[0], "not the one with the damaged package")
    # Section 17.9 leaves out only "damaged", so this one is asked as before.
    q = p.boxes[1].first()[-1][1]
    t.equal((q.word, q.when, q.seen), ("other_ca", 0, 0), "the lighthouse with the foreign package hears the reason, without a time")
    q = p.boxes[2].first()[-1][1]
    t.equal((q.problem, q.when, q.seen), (0, 0, 0), "the third one hears nothing")
    p.end()


@test(secs=75, cost=0, library=True)
def names_its_problem(t):
    """A refused package with a valid signature is named to all lighthouses in the next question, with its time"""
    p = prepare(t, 2, offset=0)
    now = int(time.time())
    p.boxes[0].package = p.package(now, config="bok: {x: 1}\n")
    p.go(used=now - 100, seen=now - 100, problem="declined", when=now - 50)
    t.wait(lambda: p.refusals() == ["settings"], 8, "the refusal")
    time.sleep(1)
    seen = [len(b.first()) for b in p.boxes]
    p.jump(76 * 60)
    t.wait(lambda: all(len(b.first()) > n for b, n in zip(p.boxes, seen)), 66, "the next questions", 0.2)
    for b in p.boxes:
        q = b.first()[-1][1]
        t.equal((q.word, q.when, q.seen), ("settings", now, now), f"the question to {b.vpn}: the problem with the greater time")
    t.equal(p.of("update"), [], "no event")
    p.end()


@test(secs=75, cost=0, library=True)
def three_beginnings(t):
    """A lighthouse that begins two new packages and then an old one in its place: it is left out as with a damaged package, and not asked again after an hour"""
    p = prepare(t, 2, offset=0)
    box, now = p.boxes[0], int(time.time())
    parts = [updates.header(x25519(p.private), at, CA.cert.fingerprint) + os.urandom(20000) for at in (now, now, now - 500)]

    def twist(q, out):
        """The next one as soon as a part of the present one was sent. The last one stays."""
        i = min(box.count(), len(parts)) - 1
        return [updates.answer(parts[i], updates.question(offset=q.offset if i == 2 else 0, digest=q.digest if i == 2 else ZEROS, size=q.size, number=q.number))]
    box.twist = twist
    p.go(used=now - 100, seen=now - 100)
    p.reaches()
    time.sleep(3)
    t.check(box.count() >= 3, f"precondition: {box.count()} questions, so that all three were begun")
    t.equal(p.of("update"), [], "no update")
    p.boxes[1].package = p.package(now)
    seen = [len(b.first()) for b in p.boxes]
    p.jump(76 * 60)
    p.gets(now, "the package of the other lighthouse after an hour", 66)
    time.sleep(1)
    t.equal(len(box.first()) - seen[0], 0, "attempts at the first lighthouse after an hour")
    p.end()


# --- the clock ---

@test(secs=14, library=True)
def clock_behind_at_first(t):
    """The clock of the phone is three days behind when the app tells the times, and is corrected then: the times are not forgotten, and an old package is not taken"""
    p = prepare(t, offset=-3 * DAY)
    box, now = p.boxes[0], int(time.time())
    old = p.package(now - 1000)
    # A hacked lighthouse, which does not look at seen.
    box.twist = lambda q, out: [updates.answer(old, updates.question(offset=q.offset, digest=q.digest, size=q.size, number=q.number))]
    p.go(used=now - 200, seen=now - 100)
    time.sleep(1.5)
    t.equal(p.of("reached"), [], "precondition: no connection with this clock")
    p.node.set_clock(0)
    p.host.call("bok_rebind")
    p.reaches("reached with the right clock", 12)
    time.sleep(1.5)
    def created():
        return [e["created"] for e in p.of("update")]   # nothing with keys may get into the output
    t.equal(created(), [], "the old package")
    p.jump(11 * 60)
    n = len(box.first())
    p.host.call("bok_rebind")
    t.wait(lambda: len(box.first()) > n, 5, "a further question")
    q = box.first()[-1][1]
    t.equal((q.used, q.seen, created()), (now - 200, now - 100, []), "the times in it, and no update")
    p.end()

@test(secs=85, cost=0, library=True)
def from_the_future(t):
    """A package 23 hours ahead is taken, one 25 hours ahead is ignored without a word, and taken when its time has come"""
    p = prepare(t, 2, offset=0)
    now = int(time.time())
    p.boxes[0].package = p.package(now + 23 * 3600)
    p.go()
    p.gets(now + 23 * 3600, "23 hours ahead")
    p.end()
    early = now + 25 * 3600
    p.boxes[0].package = p.package(early)
    p.forget()
    p.go(used=now, seen=now)
    p.reaches()
    time.sleep(1)
    t.equal((p.of("update"), p.refusals()), ([], []), "25 hours ahead: no event and no refusal")
    p.boxes[1].package = p.package(now + 10)
    p.jump(11 * 60)
    p.host.call("bok_rebind")
    p.gets(now + 10, "a corrected package from another lighthouse")
    t.equal([q.seen for b in p.boxes for _, q, _ in b.questions if q.seen > now + 10], [], "the time of the other one appears in no question")
    p.jump(76 * 60)
    p.gets(early, "87 minutes later it is less than a day ahead", 66)
    p.end()


@test(secs=10, library=True)
def wrong_clock(t):
    """A phone whose clock is wrong by less than the tolerance takes packages. Without a known time, one from before the certificate in use is ignored"""
    # Not ahead: during the first two minutes a node refuses packets from before its start.
    p = prepare(t, offset=-100)
    now, c = int(time.time()), p.node.cert
    p.boxes[0].package = p.package(now)
    p.go()
    p.gets(now, "a clock that is 100 seconds behind")
    p.end()
    p.boxes[0].package = p.package(c.not_before - 1)
    p.go()
    p.reaches()
    time.sleep(1)
    t.equal((p.of("update"), p.refusals()), ([], []), "one second before the present certificate")
    p.end()
    p.boxes[0].package = p.package(c.not_before)
    p.go()
    p.gets(c.not_before, "exactly the beginning of the present certificate")
    p.end()


# --- permission, reached ---

@test(secs=20, library=True)
def without_permission(t):
    """With ask 0, fetch: false or without the section: reached, but nothing is fetched, the lighthouse hears off, and after the answer there are no more questions"""
    p = prepare(t, 2, offset=0)
    for what, fetch, told in (("ask 0", True, {"ask": 0}), ("fetch: false", False, {}), ("no section", None, {})):
        p.allow(fetch)
        now = int(p.node.now())
        for b in p.boxes:
            b.package, b.questions = p.package(now, config=p.settings() + "#" * 5000), []
        p.go(used=now - 100, seen=now - 50, problem="unreached", when=now - 50, **told)
        p.reaches(f"{what}: reached")
        time.sleep(1.5)
        t.equal([b.count() for b in p.boxes], [1, 1], f"{what}: one question for each lighthouse")
        t.equal({(q.word, q.when) for b in p.boxes for _, q, _ in b.questions}, {("off", 0)}, f"{what}: the problem in it")
        t.equal((p.of("update"), p.refusals()), ([], []), f"{what}: no update")
        p.jump(11 * 60)
        p.host.call("bok_rebind")
        time.sleep(1.5)
        t.equal([b.count() for b in p.boxes], [1, 1], f"{what}: none after bok_rebind")
        p.end()


@test(secs=12, library=True)
def reached(t):
    """Reached means an answer, for updates or for names, and comes before the first update, also if it happened before bok_update_begin"""
    p = prepare(t)
    box = p.boxes[0]
    for what, mode in (("only names, as 1.2.0", "names"), ("only updates", "updates")):
        box.mode = mode
        p.go()
        p.reaches(f"{what}: reached")
        t.equal([e["event"] for _, e in p.events], ["reached"], f"{what}: events")
        p.end()
    box.mode, now = "good", int(time.time())
    box.package = p.package(now)
    p.start()
    p.listen()
    t.wait(lambda: p.states() == ["current"], 5, "the names have arrived")
    time.sleep(0.5)
    t.equal(p.events, [], "no event before bok_update_begin")
    p.tell()
    p.gets(now, "the update")
    t.equal([e["event"] for _, e in p.events], ["reached", "update"], "order of the events")
    p.end()


@test(secs=60, cost=0, library=True)
def not_reached(t):
    """A tunnel, answers that do not fit, a foreign CA, an unknown network key and a wrong address are not reached. The old settings are"""
    p = prepare(t)
    box, n = p.boxes[0], p.node
    good = json.dumps(n.config), dict(n.pki), n.keys

    def quiet(what, tunnel, seconds=7):
        p.go()
        time.sleep(seconds)
        t.equal(p.of("reached"), [], f"{what}: not reached")
        t.equal(any(not x["pending"] for x in p.host.status()["peers"]), tunnel, f"{what}: whether there is a tunnel")
        p.end()
        n.config, n.pki, n.keys, box.mode, box.twist, box.change = json.loads(good[0]), dict(good[1]), good[2], "good", None, None
        p.go()
        p.reaches(f"{what}: the old settings afterwards")
        p.end()
    box.mode = "silent"
    quiet("a lighthouse that says nothing", True)
    box.mode = "updates"
    box.twist = lambda q, out: [names.reply(os.urandom(8), 0, ZEROS, 0, kind=4), names.reply(q.number, 0, ZEROS, 0, kind=2), b"\1\4", out[:40], b"\2" + out[1:]]
    quiet("answers with another number, kind or version, or too short", True)
    n.keys = [wire.Key()]
    quiet("an unknown network key", False)
    stranger, private = Authority("other-net"), os.urandom(32)
    foreign = stranger.issue("phone.bok", x25519(private), networks=["10.20.30.1/24"])
    n.pki = {"ca": stranger.cert.pem, "cert": foreign.pem, "key": to_pem("NEBULA X25519 PRIVATE KEY", private)}
    quiet("certificates of another CA", False)
    n.config["static_host_map"] = {box.vpn: [f"192.0.2.99:{box.port}"]}
    quiet("a wrong address of the lighthouse", False)


@test(secs=24, library=True)
def refused_certificate(t):
    """A real lighthouse that has blocked the phone but begins the handshake itself: the phone may have a tunnel, but it is not reached"""
    net = Net(t, "LA", library="A")
    L, A = net.lab.L, net.lab.A
    phone = net.certify(A, "phone.bok", ["10.20.30.1/24"])
    p = Device(t, net)
    A.config["static_host_map"], A.config["lighthouse"]["hosts"], A.config["listen"]["port"] = {L.vpn: [f"{L.addr}:23817"]}, [L.vpn], 23817
    L.config["pki"]["blocklist"] = [phone.fingerprint.hex()]
    L.config["static_host_map"][A.vpn] = [f"{A.addr}:23817"]
    L.start()
    p.go()
    end = time.time() + 9
    tunnels = 0
    while time.time() < end:
        L.ping(A.vpn, 1, 0.3)
        time.sleep(0.2)
        tunnels += any(not x["pending"] for x in p.host.status()["peers"])
    t.note(seconds_with_tunnel=tunnels)
    t.equal(p.of("reached"), [], "not reached")
    p.end()
    L.config["pki"]["blocklist"] = []
    L.write()
    t.equal(L.ctl("reload").returncode, 0, "reload without the block list")
    p.go()
    p.reaches("reached when the phone is not blocked any more", 12)
    p.end()


# --- hostile lighthouses ---

@test(secs=60, cost=0, library=True)
def hostile_answers(t):
    """Answers that do not fit end the exchange or are ignored, and none of them brings an update, an endless exchange or an end of the node"""
    p = prepare(t)
    box, now = p.boxes[0], int(time.time())
    raw = p.package(now, config=p.settings() + "#" * 4000)
    digest = hashlib.sha256(raw).digest()

    def later(change):
        """The first answer is correct, every further one is changed."""
        return lambda q, out: [out] if q.digest == ZEROS else change(q, names.parse_message(out), out)

    def built(q, offset, part, digest=digest, length=len(raw)):
        return names.reply(q.number, offset, digest, length, part, kind=4)
    rows = [("a part with one byte less", later(lambda q, m, out: [out[:-1]]), 2), ("one byte more", later(lambda q, m, out: [out + b"x"]), 2), ("another offset", later(lambda q, m, out: [built(q, m.offset + 1, m.part)]), 2),
            ("another length", later(lambda q, m, out: [built(q, m.offset, m.part, length=len(raw) + 1)]), None), ("an empty part", later(lambda q, m, out: [built(q, m.offset, b"")]), 2), ("a new hash with an offset", later(lambda q, m, out: [built(q, m.offset, m.part, b"x" * 32)]), 2),
            ("always a new hash", lambda q, out: [built(q, 0, raw[:q.size - 50], os.urandom(32))], 4), ("a changed byte in the last part", later(lambda q, m, out: [out[:-1] + bytes([out[-1] ^ 1])] if m.offset + len(m.part) == len(raw) else [out]), None),
            ("length 187", lambda q, out: [built(q, 0, raw[:min(187, q.size - 50)], length=187)], None), ("length 0 with a hash", lambda q, out: [built(q, 0, b"", length=0)], 1), ("the greatest length", lambda q, out: [built(q, 0, raw[:q.size - 50], length=FAR)], 1),
            ("an answer twice", lambda q, out: [out, out], "update"), ("rubbish in front", lambda q, out: [os.urandom(100), b"", b"\1", out[:49], out], "update"), ("answers of the kind for names", lambda q, out: [names.reply(q.number, 0, digest, len(raw), raw[:200])], "silent")]
    for what, twist, want in rows:
        box.package, box.twist, box.questions = raw, twist, []
        p.go()
        t.wait(lambda: box.questions, 8, f"{what}: a question")
        time.sleep(1.4 if want != "silent" else 8)
        count = box.count()
        if want == "update":
            t.equal([e["created"] for e in p.of("update")], [stamp(now)], f"{what}: the update arrives once")
        else:
            t.equal(p.of("update"), [], f"{what}: no update")
            t.check(count == want if isinstance(want, int) else count <= 12, f"{what}: {count} different questions")
        t.equal(p.host.status()["state"], "running", f"{what}: the node runs")
        p.end()
    new = p.package(now + 1, config=p.settings() + "#" * 4000)

    def change(q, out):
        if len(box.questions) == 3:
            box.package = new
        return [updates.answer(box.package, box.questions[-1][2])]
    box.package, box.twist, box.questions = raw, change, []
    p.go()
    p.gets(now + 1, "a package that is replaced during the transfer")
    t.equal([e["created"] for e in p.of("update")], [stamp(now + 1)], "only the new one")
    p.end()


@test(secs=20, library=True)
def lossy(t):
    """20 percent loss in each direction: the package arrives nevertheless"""
    p = prepare(t, 3)
    now = int(time.time())
    for b in p.boxes:
        b.package, b.peer.loss = p.package(now), 0.2
    p.go()
    p.gets(now, "with 20% loss", 40)
    p.end()


# --- the two functions ---

@test(secs=16, library=True)
def calls(t):
    """bok_update_begin and bok_update_wait in every state of the node, wrong arguments, and several threads"""
    p = prepare(t)
    host, none, good = p.host, "no node with names is running", "2026-12-31T21:05:00Z"

    def begin(*args):
        return host.call("bok_update_begin", *args)
    t.equal(begin(None, None, 1, None, None), none, "begin without a node")
    t.equal(host.call("bok_update_wait"), None, "wait without a node returns at once")
    p.node.start()
    t.equal(begin(None, None, 1, None, None), none, "begin with a node of bok_start, which has no names")
    t.equal(host.begin_call("bok_update_wait").get(2), None, "wait with a node of bok_start returns at once")
    host.call("bok_stop")
    p.start()
    waiting = [host.begin_call("bok_update_wait") for _ in range(3)]
    time.sleep(1)
    t.equal([w.done() for w in waiting], [False] * 3, "before the first begin it only waits")
    for name, i in (("used", 0), ("seen", 1), ("problem_with", 4)):
        for text in ("yesterday", "2026-12-31", "2026-12-31 21:05:00", "2026-13-31T21:05:00Z", "1798738200", " " + good):
            args = [None, None, 1, "declined" if i == 4 else None, None]
            args[i] = text
            t.equal(begin(*args), f"{name}: not a time", f"{name} {text!r}")
    for word in ("off", "other_ca", "damaged", "settings", "Declined", "x", "1"):
        t.equal(begin(None, None, 1, word, good), "problem: unknown", f"problem {word!r}")
    t.equal(begin(None, None, 1, "declined", None), "problem: needs a time", "a problem without a time")
    t.equal(([w.done() for w in waiting], p.boxes[0].questions), ([False] * 3, []), "calls with errors begin nothing and ask nothing")
    p.boxes[0].package = p.package(int(time.time()))
    p.tell()
    t.wait(lambda: sum(w.done() for w in waiting) == 2, 6, "two events for three threads")
    time.sleep(0.5)

    def events(calls_):
        got = [json.loads(w.get(1)) for w in calls_ if w.done()]
        t.outputs[:] = [x for x in t.outputs if x[0] != "bok_update_wait"]    # they contain keys by purpose
        return sorted(e["event"] for e in got)
    t.equal(events(waiting), ["reached", "update"], "each event goes to one call")
    last = next(w for w in waiting if not w.done())
    p.stop()
    t.check(last.done(), "bok_update_wait has returned before bok_stop returns")
    t.equal(last.get(1), None, "with NULL")
    t.equal(begin(None, None, 1, None, None), none, "begin after the end")
    t.equal(host.call("bok_update_wait"), None, "wait after the end returns at once")
    # The node ends by itself.
    p.go(listen=False)
    a = host.begin_call("bok_wait")
    t.equal([p.next(8)["event"] for _ in range(2)], ["reached", "update"], "the events of the next run")
    b = host.begin_call("bok_update_wait")
    time.sleep(0.2)
    p.lab.ip("A", ["link del tun0"])
    t.check(a.get(10), "the node has ended by itself")
    t.check(b.done() and b.get(1) is None, "bok_update_wait has returned before bok_wait")


@test(secs=10, library=True)
def replaced_event(t):
    """An update that nobody has fetched is replaced by a newer one. reached is not lost"""
    p = prepare(t, 2, offset=0)
    now = int(time.time())
    p.boxes[0].package = p.package(now)
    p.go(listen=False)
    t.wait(lambda: p.node.grep("An update is available"), 8, "the first package is there")
    p.boxes[1].package = p.package(now + 5)
    time.sleep(0.5)
    p.jump(11 * 60)
    p.host.call("bok_rebind")
    t.wait(lambda: len(p.node.grep("An update is available")) == 2, 8, "the second one is there")
    p.listen()
    time.sleep(1)
    t.equal([(e["event"], e.get("created")) for _, e in p.events], [("reached", None), ("update", stamp(now + 5))], "the events that are left")
    p.end()


@test(secs=40, cost=2, library=True)
def update_stops(t):
    """Stops during a fetch, a silent question and after an event, and 15 more starts that leave no descriptor, thread or memory behind"""
    p = prepare(t, 4)
    now, seen, slowest = int(time.time()), [], 0
    raw = p.package(now, config=p.settings() + "#" * 20000)
    states = ("ordinary", "fetch", "silent", "nobody listens", "without begin")
    for i in range(20):
        what = states[i % len(states)]
        for b in p.boxes:
            b.package, b.delay, b.silent, b.questions = raw, 0.3 if what == "fetch" else 0, what == "silent", []
        if what == "without begin":
            p.start()
            p.listen()
        else:
            p.go(listen=what != "nobody listens")
        if what == "fetch":
            t.wait(lambda: any(len(b.questions) > 2 for b in p.boxes), 8, "a fetch in progress")
        elif what == "ordinary":
            p.gets(now, f"start {i + 1}")
        else:
            time.sleep(1.2 if what == "nobody listens" else 0.6)
        took = p.stop()
        slowest = max(slowest, took)
        t.check(took < 2, f"stop {i + 1}, {what}: {took:.1f} s")
        if what != "nobody listens":
            p.listener.join(2)
            t.check(not p.listener.is_alive(), f"stop {i + 1}, {what}: bok_update_wait has returned")
        seen.append(p.host.do("resources"))
    first, last = seen[4], seen[-1]
    t.note(slowest_stop=round(slowest, 2), fifth=first, last=last)
    t.equal(last["descriptors"], first["descriptors"], "open descriptors after 5 and after 20 runs")
    t.check(last["threads"] <= first["threads"] + 4, f"threads: {first['threads']} and {last['threads']}")
    t.check(last["memory"] < first["memory"] + 15, f"memory: {first['memory']:.0f} and {last['memory']:.0f} MiB")


@test(secs=14, library=True)
def without_begin(t):
    """An app that does not know updates: without bok_update_begin the library sends no question, with and without the section. A node of bok_start sends none either"""
    p = prepare(t, 2)
    for what, fetch in (("with fetch: true", True), ("without the section", None)):
        p.allow(fetch)
        p.start()
        t.wait(lambda: p.states() == ["current"] * 2, 6, f"{what}: the names arrive as before")
        time.sleep(1.5)
        p.stop()
        t.equal([len(b.questions) for b in p.boxes], [0, 0], f"{what}: questions")
    p.node.start()
    time.sleep(2)
    p.host.call("bok_stop")
    t.equal([len(b.questions) for b in p.boxes], [0, 0], "bok_start: questions")


@test(secs=20, library=True)
def own_phone(t):
    """The suite's own phone passes a check of its own, and a phone that believes a time without a signature is found"""
    t.libbok = f"{LIB}/model_phone.py"
    p, found = prepare(t, 6), {}
    now = int(time.time())
    for b in p.boxes[1:]:
        b.package = updates.header(x25519(p.private), now + 3600, CA.cert.fingerprint) + os.urandom(400)
    p.boxes[0].package, p.boxes[0].delay = p.package(now), 0.4     # the others are faster

    def attempt(fault):
        p.node.host, p.node.environment, p.t = None, {"BOK_MODEL_FAULTS": fault}, Judge(t)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.suppress(Abort), watched(t, p.node, fault or "no mistake", 25):
            p.go()
            p.gets(now, "the good package", 4)
            p.end()
        p.host.end()
        found[(fault or "none").replace(" ", "_")] = len(p.t.failures)
        return p.t.failures
    t.equal(attempt(""), [], "without a mistake")
    t.check(attempt("believes headers"), "the mistake is found")
    t.note(**found)
